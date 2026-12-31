//! Job reports. A GitLab, CircleCI, Buildkite or Bitbucket job that shares passes through the hosted service
//! sends cumulative counts and paired command clocks after each command, privately.
//! `STOOP_HISTORY=off` stops it; `private` or `public` asks for a report whether or not the job
//! shares. A GitHub job publishes through `ci-report` instead. Nothing here fails a command.

mod facts;

use super::send::{self, Response};
use crate::hosted::{Provider, REPORT_AUDIENCE};
use crate::ledger::Row;
use crate::run::{env_str, env_switch, safe};
use crate::summary::JobTotals;
use serde::Serialize;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const POST_BUDGET: Duration = Duration::from_secs(4);
const MAX_REPORT_BYTES: usize = 64 * 1024;
const MAX_COMMANDS: usize = 256;
const MAX_MS: u64 = 4_320_000_000_000;

fn facts_token(provider: Provider) -> Option<&'static str> {
    let [circleci, buildkite] = crate::HISTORY_TOKENS.get()?;
    match provider {
        Provider::CircleCi => circleci.as_deref(),
        Provider::Buildkite => buildkite.as_deref(),
        _ => None,
    }
}

#[derive(Serialize)]
struct Report<'a> {
    v: u8,
    mode: &'a str,
    seq: u64,
    shard: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha: Option<String>,
    totals: JobTotals,
    #[serde(flatten)]
    evidence: Option<Evidence>,
}

#[derive(Serialize)]
struct Evidence {
    started_at: u64,
    ref_kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pr: Option<u64>,
    comparison: Comparison,
    #[serde(skip_serializing_if = "Option::is_none")]
    commands: Option<Vec<Command>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<facts::Facts>,
}

#[derive(Default, Serialize)]
struct Comparison {
    without_ms: u64,
    with_ms: u64,
    matched: u64,
    unmatched: u64,
}

#[derive(Serialize)]
struct Command {
    cmd: String,
    decision: &'static str,
    ms: u64,
    lookup_ms: u64,
    prior_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    without_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    with_ms: Option<u64>,
}

fn provider_name(provider: Provider) -> &'static str {
    match provider {
        Provider::GitHub => "github",
        Provider::GitLab => "gitlab",
        Provider::CircleCi => "circleci",
        Provider::Buildkite => "buildkite",
        Provider::Bitbucket => "bitbucket",
    }
}

/// Accept only the report service's canonical project routes, never arbitrary server text.
fn report_url(provider: Provider, url: &str) -> bool {
    let Some((kind, path)) = url
        .strip_prefix("https://reports.stoop.build/-/")
        .and_then(|rest| rest.split_once('/'))
    else {
        return false;
    };
    if kind != provider_name(provider) || path.len() > 1024 {
        return false;
    }
    let uuid = |part: &str| {
        part.len() == 36
            && part.bytes().enumerate().all(|(i, byte)| match i {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
            })
    };
    let source = match provider {
        Provider::GitHub => return false,
        Provider::GitLab => path,
        Provider::CircleCi | Provider::Buildkite | Provider::Bitbucket => {
            let mut ids = path.splitn(3, '/');
            if !ids.next().is_some_and(uuid) || !ids.next().is_some_and(uuid) {
                return false;
            }
            if provider != Provider::CircleCi {
                return ids.next().is_none();
            }
            let Some(source) = ids.next().filter(|source| source.len() <= 512) else {
                return false;
            };
            source
        }
    };
    let Some((host, path)) = source.split_once('/') else {
        return false;
    };
    let host = match host.split_once(':') {
        None => host,
        Some((host, port))
            if port
                .parse::<u16>()
                .is_ok_and(|p| p > 0 && !port.starts_with('+')) =>
        {
            host
        }
        _ => return false,
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && path.len() <= 512
        && path.contains('/')
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with(['.', '-'])
                && part != "data.json"
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
}

/// Only the command digest depends on the local key. Never copy the ledger row into a report.
fn command_scope(provider: Provider) -> Option<String> {
    if env_str("STOOP_HISTORY_COMMANDS").as_deref() != Some("1") {
        return None;
    }
    let kind = provider_name(provider);
    let project = match provider {
        Provider::GitHub => return None,
        Provider::GitLab => format!(
            "{}:{}",
            env_str("CI_SERVER_HOST")?.to_ascii_lowercase(),
            env_str("CI_PROJECT_ID")?
        ),
        Provider::CircleCi => env_str("CIRCLE_PROJECT_ID")?,
        Provider::Buildkite => env_str("BUILDKITE_PIPELINE_ID")?,
        Provider::Bitbucket => env_str("BITBUCKET_REPO_UUID")?,
    };
    (!project.contains(['\r', '\n'])).then(|| format!("stoop job command v1\n{kind}\n{project}\n"))
}

impl Comparison {
    fn observe(&mut self, row: &Row, scope: Option<&str>, commands: &mut Vec<Command>) {
        let clocks = row.full_ms.zip(row.work_ms);
        let (decision, pair) = match row.decision.as_str() {
            "skipped" => ("skip", clocks.filter(|&(_, work)| work == 0)),
            "exited-early" => ("early", clocks.filter(|&(full, work)| work <= full)),
            // All other decisions executed the command. Plain runs and older ledgers
            // have only the execution clock, which counts equally on both sides.
            _ => {
                let ms = clocks
                    .filter(|&(full, work)| full == work)
                    .map_or(row.command_ms, |(_, work)| work);
                ("run", Some((ms, ms)))
            }
        };
        // A skip with no duration is unmatched even if saved_ms is nonzero.
        let pair = pair.filter(|&(full, _)| full <= MAX_MS - self.without_ms);
        if let Some((full, work)) = pair {
            self.without_ms += full;
            self.with_ms += work;
            self.matched += 1;
        } else {
            self.unmatched += 1;
        }
        let Some(scope) = scope.filter(|_| commands.len() < MAX_COMMANDS) else {
            return;
        };
        let mut hash = blake3::Hasher::new();
        hash.update(scope.as_bytes()).update(row.key.as_bytes());
        let without_ms = pair.map(|(full, _)| full);
        commands.push(Command {
            cmd: hash.finalize().to_hex()[..32].to_owned(),
            decision,
            ms: row.command_ms,
            lookup_ms: row.lookup_ms,
            prior_ms: if decision == "skip" { without_ms } else { None },
            without_ms,
            with_ms: pair.map(|(_, work)| work),
        });
    }
}

fn change_number(value: &str) -> Option<u64> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value
        .parse()
        .ok()
        .filter(|n| (1..=9_007_199_254_740_991).contains(n))
}

/// The token supplies the ref. The body describes only its kind and an unambiguous change number.
fn ref_kind(provider: Provider) -> (&'static str, Option<u64>) {
    let (tag, branch) = match provider {
        Provider::GitHub => return ("other", None),
        Provider::GitLab => ("CI_COMMIT_TAG", "CI_COMMIT_BRANCH"),
        Provider::CircleCi => ("CIRCLE_TAG", "CIRCLE_BRANCH"),
        Provider::Buildkite => ("BUILDKITE_TAG", "BUILDKITE_BRANCH"),
        Provider::Bitbucket => ("BITBUCKET_TAG", "BITBUCKET_BRANCH"),
    };
    if env_str(tag).is_some() {
        return ("tag", None);
    }
    let branch = env_str(branch);
    if let Some(queue) = branch
        .as_deref()
        .filter(|_| matches!(provider, Provider::CircleCi | Provider::Buildkite))
        .and_then(|b| b.strip_prefix("gh-readonly-queue/"))
    {
        let pr = queue
            .rsplit_once("/pr-")
            .and_then(|(_, suffix)| suffix.split_once('-'))
            .filter(|(_, hash)| !hash.is_empty() && hash.bytes().all(|b| b.is_ascii_alphanumeric()))
            .and_then(|(pr, _)| change_number(pr));
        return ("merge_queue", pr);
    }
    match provider {
        Provider::GitLab => {
            let iid = env_str("CI_MERGE_REQUEST_IID");
            let pr = iid.as_deref().and_then(change_number);
            if env_str("CI_MERGE_REQUEST_EVENT_TYPE").as_deref() == Some("merge_train") {
                return ("merge_queue", pr);
            }
            if iid.is_some()
                || env_str("CI_PIPELINE_SOURCE").as_deref() == Some("merge_request_event")
            {
                return ("pull_request", pr);
            }
        }
        Provider::CircleCi => {
            // CIRCLE_PULL_REQUEST picks one URL at random when there are several.
            if let Some(urls) =
                env_str("CIRCLE_PULL_REQUESTS").or_else(|| env_str("CIRCLE_PULL_REQUEST"))
            {
                let pr = urls
                    .trim_end_matches('/')
                    .rsplit_once('/')
                    .filter(|(prefix, _)| {
                        !urls.contains(',')
                            && (prefix.ends_with("/pull") || prefix.ends_with("/pull-requests"))
                    })
                    .and_then(|(_, id)| change_number(id));
                return ("pull_request", pr);
            }
        }
        Provider::Buildkite | Provider::Bitbucket => {
            let name = if provider == Provider::Buildkite {
                "BUILDKITE_PULL_REQUEST"
            } else {
                "BITBUCKET_PR_ID"
            };
            if let Some(pr) = env_str(name).filter(|value| value != "false") {
                return ("pull_request", change_number(&pr));
            }
        }
        Provider::GitHub => return ("other", None),
    }
    if branch.is_some() {
        ("branch", None)
    } else {
        ("other", None)
    }
}

fn runner_rate() -> Option<u64> {
    let raw = env_str("STOOP_HISTORY_USD_MICROS_PER_MINUTE")?;
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok().filter(|&rate| rate <= 10_000_000)
}

impl Report<'_> {
    fn body(&mut self, limit: usize) -> Option<String> {
        let mut body = serde_json::to_string(self).ok()?;
        if body.len() > limit {
            // A partial array would lie about the listed prefix. Keep the comparison over all rows.
            self.evidence.as_mut()?.commands.take()?;
            body = serde_json::to_string(self).ok()?;
        }
        (body.len() <= limit).then_some(body)
    }

    fn deliver(mut self, url: &str, loopback: bool, token: &str) -> Option<(Response, Vec<u8>)> {
        let body = self.body(MAX_REPORT_BYTES)?;
        let deadline = Instant::now() + POST_BUDGET;
        let post = |body: &str| send::post_for_body(url, loopback, body, token, deadline);
        let mut answer = post(&body);
        if answer.0.retryable() || answer.0 == Response::Http(503) {
            // Reuse the same token and cumulative sequence, never retry a refusal.
            answer = post(&body);
        }
        if answer.0 == Response::Http(400) {
            // A v1-only collector rejects the new shape before it writes anything.
            self.v = 1;
            self.evidence = None;
            answer = post(&self.body(16 * 1024)?);
        }
        Some(answer)
    }
}

/// What this job was already told, and whether the service will never take its report.
struct Job<'a> {
    directory: &'a Path,
    quiet: bool,
}

impl Job<'_> {
    /// Create a marker file; `false` when it was already there.
    fn mark(&self, name: &str) -> bool {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.directory.join(name))
            .map_or_else(
                |error| error.kind() != std::io::ErrorKind::AlreadyExists,
                |_| true,
            )
    }

    /// One line per message per job, however many commands meet it.
    fn say(&self, message: &str) {
        let name = format!(
            "history-said-{}",
            &blake3::hash(message.as_bytes()).to_hex()[..16]
        );
        if !self.quiet && self.mark(&name) {
            eprintln!("stoop: {}", safe(message));
        }
    }
}

pub(crate) fn publish(quiet: bool) {
    let set = env_str("STOOP_HISTORY").filter(|value| !value.is_empty());
    // A report nobody asked for by name says nothing when it cannot be sent.
    let (mode, asked) = match set.as_deref() {
        Some("off") => return,
        Some(mode) => (mode, true),
        None if crate::hosted::sealed() => ("private", false),
        None => return,
    };
    if env_switch("DO_NOT_TRACK", true) {
        return;
    }
    // Outside CI there is no job to report.
    let Some(provider) = crate::hosted::provider() else {
        return;
    };
    if provider == Provider::GitHub && !asked {
        return;
    }
    // A job that runs someone else's code gets no token, asked or not.
    let untrusted = crate::hosted::untrusted(provider, true);
    let Some(directory) = crate::ledger::directory() else {
        return;
    };
    let job = Job {
        directory: &directory,
        quiet,
    };
    if !matches!(mode, "private" | "public") {
        return job.say("job history off: STOOP_HISTORY must be off, private or public");
    }
    if provider == Provider::GitHub {
        return job.say("job history off: GitHub jobs publish with jwaldrip/stoop/ci-report");
    }
    if let Some(reason) = untrusted {
        if asked {
            job.say(&format!("job history off: {reason}"));
        }
        return;
    }
    let refused = directory.join(format!("history-off-{mode}"));
    if refused.exists() {
        return;
    }
    let (url, loopback) = match env_str("STOOP_TEST_HISTORY_URL").filter(|_| cfg!(debug_assertions))
    {
        Some(url) => match send::valid_url(&url) {
            Some(loopback) => (url, loopback),
            None => return,
        },
        None => (REPORT_AUDIENCE.to_owned(), false),
    };
    let scope = command_scope(provider);
    let mut commands = Vec::new();
    let mut comparison = Comparison::default();
    let mut started_at = None::<u64>;
    let totals = crate::summary::job_totals(|row| {
        if let Some(at) = row.started_at.filter(|&at| at > 0) {
            started_at = Some(started_at.map_or(at, |first| first.min(at)));
        }
        comparison.observe(row, scope.as_deref(), &mut commands);
    });
    let Some(started_at) = started_at else {
        return;
    };
    let token = match crate::hosted::job_token(REPORT_AUDIENCE) {
        Ok(token) => token,
        Err(reason) => {
            if asked {
                job.say(&format!("job history not published: {reason}"));
            }
            return;
        }
    };
    let (ref_kind, pr) = ref_kind(provider);
    let report = Report {
        v: 2,
        mode,
        // The ledger only grows, so more commands always means newer totals.
        seq: totals.commands,
        // CircleCI's parallel nodes share one job ID.
        shard: (provider == Provider::CircleCi)
            .then(|| env_str("CIRCLE_NODE_INDEX"))
            .flatten()
            .and_then(|index| index.parse().ok())
            .unwrap_or(0),
        source: (provider == Provider::Buildkite)
            .then(|| env_str("BUILDKITE_REPO"))
            .flatten()
            .map(|remote| {
                // A query or fragment may hold credentials just like the URL's userinfo.
                crate::hosted::repository_path(remote.split(['?', '#']).next().unwrap_or_default())
            })
            .filter(|source| source.len() <= 512 && !source.contains(['@', '\\'])),
        // Only CircleCI's token names no commit.
        sha: (provider == Provider::CircleCi)
            .then(|| env_str("CIRCLE_SHA1"))
            .flatten()
            .filter(|sha| {
                sha.len() == 40 && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            }),
        totals,
        evidence: Some(Evidence {
            started_at,
            ref_kind,
            pr,
            comparison,
            commands: scope.map(|_| commands),
            rate: runner_rate(),
            facts: if mode == "private" {
                facts::snapshot(provider)
            } else {
                None
            },
        }),
    };
    let Some((response, answer)) = report.deliver(&url, loopback, &token) else {
        return;
    };
    let field = |name: &str| {
        serde_json::from_slice::<serde_json::Value>(&answer)
            .ok()?
            .get(name)?
            .as_str()
            .map(str::to_owned)
    };
    // A refusal stands for the whole job; do not ask again after every command.
    let permanent = matches!(response, Response::Http(400 | 401 | 403 | 404 | 410 | 422));
    let reason = match response {
        Response::Http(200) => {
            let message = if asked {
                "job history sent to reports.stoop.build"
            } else {
                "job history sent to reports.stoop.build (STOOP_HISTORY=off stops it)"
            };
            return match field("url").filter(|url| report_url(provider, url)) {
                Some(url) => job.say(&format!("{message}: {url}")),
                None => job.say(message),
            };
        }
        Response::Http(403) => match field("refusal").as_deref() {
            Some("untrusted") => "the report service does not trust this job".to_owned(),
            Some("tenant") => "this project is not admitted to the report service".to_owned(),
            Some("visibility") => {
                "public history needs a project the job token calls public".to_owned()
            }
            Some("source") => "the report service refused this repository".to_owned(),
            _ => "the report service refused this job".to_owned(),
        },
        Response::Http(410) => "job reports are off at the report service".to_owned(),
        Response::Http(401) => "the report service refused the job token".to_owned(),
        other => other.reason(),
    };
    if permanent {
        job.mark(&format!("history-off-{mode}"));
    }
    if asked {
        job.say(&format!("job history not published: {reason}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_project_links_for_this_provider_can_reach_logs() {
        let root = "https://reports.stoop.build/-";
        let ids = "11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222";
        for (provider, path) in [
            (
                Provider::GitLab,
                "gitlab/gitlab.example:8443/group/sub/app".to_owned(),
            ),
            (
                Provider::CircleCi,
                format!("circleci/{ids}/github.com/org/app"),
            ),
            (Provider::Buildkite, format!("buildkite/{ids}")),
            (Provider::Bitbucket, format!("bitbucket/{ids}")),
        ] {
            let url = format!("{root}/{path}");
            assert!(report_url(provider, &url));
            for suffix in [
                "/",
                "/../secret",
                "/data.json",
                "#private",
                "?token=secret",
                "\n",
            ] {
                assert!(!report_url(provider, &format!("{url}{suffix}")));
            }
        }
        for path in [
            "gitlab/gitlab.com/group/../../../a",
            "gitlab/gitlab.com/group/%2e%2e",
            "gitlab/gitlab.com/group/a\\b",
            "gitlab/gitlab.com/group/@name",
            "gitlab/gitlab.com/group/é",
            "gitlab/gitlab.com/group/app/-/runs/17",
            "gitlab/gitlab.com/group",
        ] {
            assert!(!report_url(Provider::GitLab, &format!("{root}/{path}")));
        }
        assert!(!report_url(
            Provider::Buildkite,
            &format!("{root}/bitbucket/{ids}")
        ));
        assert!(!report_url(
            Provider::GitLab,
            "https://user@reports.stoop.build/-/gitlab/gitlab.com/group/app"
        ));
    }

    #[test]
    fn a_report_over_budget_keeps_the_comparison_and_drops_the_entire_list() {
        let mut totals = JobTotals::default();
        totals.commands = 1;
        let mut report = Report {
            v: 2,
            mode: "private",
            seq: 1,
            shard: 0,
            source: None,
            sha: None,
            totals,
            evidence: Some(Evidence {
                started_at: 100,
                ref_kind: "branch",
                pr: None,
                comparison: Comparison {
                    matched: 1,
                    without_ms: 30,
                    ..Comparison::default()
                },
                rate: Some(0),
                facts: None,
                commands: Some(vec![Command {
                    cmd: "a".repeat(32),
                    decision: "skip",
                    ms: 0,
                    lookup_ms: 0,
                    prior_ms: Some(30),
                    without_ms: Some(30),
                    with_ms: Some(0),
                }]),
            }),
        };
        let original = report.body(MAX_REPORT_BYTES).unwrap();
        let mut expected: serde_json::Value = serde_json::from_str(&original).unwrap();
        assert!(expected
            .as_object_mut()
            .unwrap()
            .remove("commands")
            .is_some());
        let smaller = report.body(original.len() - 1).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&smaller).unwrap(),
            expected
        );
        assert!(report.body(smaller.len() - 1).is_none());
    }
}

//! Optional provider observations, made inside the trusted private job. Only the
//! closed summary below can enter the report or the job-local memo.

use super::MAX_MS;
use crate::hosted::Provider;
use crate::http::{self, Body, Request};
use crate::run::env_str;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_BYTES: u64 = 512 * 1024;
const TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Facts {
    conclusion: Conclusion,
    jobs: Jobs,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Conclusion {
    Running,
    ActionRequired,
    Success,
    Failure,
    Cancelled,
    Skipped,
    StartupFailure,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Jobs {
    total: u32,
    not_run: u32,
    pending: u32,
    failed: u32,
    runner_ms: Option<u64>,
    truncated: bool,
}

pub(super) fn snapshot(provider: Provider) -> Option<Facts> {
    // Captured and removed from the environment before any child was started.
    let token = super::facts_token(provider)?;
    collect(
        provider,
        token,
        env_str,
        &crate::ledger::directory()?,
        http::request,
    )
}

fn collect(
    provider: Provider,
    token: &str,
    env: impl Fn(&str) -> Option<String>,
    directory: &Path,
    mut request: impl FnMut(Request<'_>, &mut Vec<u8>) -> Result<u16, &'static str>,
) -> Option<Facts> {
    if token.is_empty() || token.len() > 4096 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let bearer;
    let header = match provider {
        Provider::CircleCi => ("Circle-Token", token),
        Provider::Buildkite => {
            bearer = format!("Bearer {token}");
            ("Authorization", bearer.as_str())
        }
        _ => return None,
    };
    // One budget across the entire snapshot. The normal HTTP helper feeds curl
    // via stdin, disables curlrc and redirects, and bounds both pipes and time.
    let deadline = Instant::now() + TIMEOUT;
    let mut remaining = MAX_BYTES;
    let mut get = |url: &str| {
        if remaining == 0 {
            return None;
        }
        let mut bytes = Vec::new();
        let code = request(
            Request {
                executable: Path::new("/usr/bin/curl"),
                method: "GET",
                url,
                headers: &[header, ("Accept", "application/json")],
                body: Body::Empty,
                max_response: remaining,
                deadline,
            },
            &mut bytes,
        )
        .ok()?;
        remaining = remaining.checked_sub(bytes.len() as u64)?;
        (code == 200).then_some(bytes)
    };
    let id = |name| env(name).filter(|s| uuid(s));
    match provider {
        Provider::CircleCi => {
            let workflow = id("CIRCLE_WORKFLOW_ID")?;
            let project = id("CIRCLE_PROJECT_ID")?;
            let job = id("CIRCLE_WORKFLOW_JOB_ID")?;
            let key = format!("circleci/{project}/{workflow}/{job}");
            memo(directory, &key, || circle(&project, &workflow, &job, get))
        }
        Provider::Buildkite => {
            let org = env("BUILDKITE_ORGANIZATION_SLUG").filter(|s| slug(s))?;
            let slug = env("BUILDKITE_PIPELINE_SLUG").filter(|s| slug(s))?;
            let number = env("BUILDKITE_BUILD_NUMBER")?
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)?;
            let pipeline = id("BUILDKITE_PIPELINE_ID")?;
            let build = id("BUILDKITE_BUILD_ID")?;
            let job = id("BUILDKITE_JOB_ID")?;
            let key = format!("buildkite/{org}/{slug}/{pipeline}/{number}/{build}/{job}");
            memo(directory, &key, || {
                let url = format!("https://api.buildkite.com/v2/organizations/{org}/pipelines/{slug}/builds/{number}?include_retried_jobs=true");
                buildkite(&pipeline, &build, number, &job, &get(&url)?)
            })
        }
        _ => None,
    }
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn slug(s: &str) -> bool {
    (1..=255).contains(&s.len())
        && !matches!(s, "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Each command starts a new process. Claim this job's single observation before
/// calling the provider: a refusal or timeout leaves an empty negative memo.
fn memo(directory: &Path, key: &str, fetch: impl FnOnce() -> Option<Facts>) -> Option<Facts> {
    let digest = blake3::hash(key.as_bytes()).to_hex();
    let path = directory.join(format!("history-facts-{}", &digest[..32]));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(file) => {
            let facts = fetch()?;
            let _ = serde_json::to_writer(file, &facts);
            Some(facts)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .ok()?;
            if !file.metadata().ok()?.is_file() {
                return None;
            }
            let facts: Facts = serde_json::from_reader(file.take(512)).ok()?;
            let j = &facts.jobs;
            ((1..=10_000).contains(&j.total)
                && j.not_run.checked_add(j.pending)?.checked_add(j.failed)? <= j.total
                && j.runner_ms.is_none_or(|ms| ms <= MAX_MS))
            .then_some(facts)
        }
        Err(_) => None,
    }
}

// /workflow/{id} returns opaque project slugs, not project IDs. Bind it via the
// current job's /jobs/{id} response, which does carry project and workflow IDs.
fn circle(
    project: &str,
    workflow: &str,
    job: &str,
    mut get: impl FnMut(&str) -> Option<Vec<u8>>,
) -> Option<Facts> {
    #[derive(Deserialize)]
    struct Current {
        id: String,
        project_id: String,
        workflow_id: String,
        pipeline_id: String,
    }
    #[derive(Deserialize)]
    struct Workflow {
        id: String,
        pipeline_id: String,
        project_slug: String,
        status: String,
        stopped_at: Option<String>,
    }
    #[derive(Deserialize)]
    struct Page {
        items: Vec<Job>,
        next_page_token: serde_json::Value,
    }
    let current: Current =
        serde_json::from_slice(&get(&format!("https://circleci.com/api/v2/jobs/{job}"))?).ok()?;
    if current.id != job || current.project_id != project || current.workflow_id != workflow {
        return None;
    }
    let url = format!("https://circleci.com/api/v2/workflow/{workflow}");
    let run: Workflow = serde_json::from_slice(&get(&url)?).ok()?;
    if run.id != workflow
        || !uuid(&run.pipeline_id)
        || run.pipeline_id != current.pipeline_id
        || run.project_slug.is_empty()
    {
        return None;
    }
    let conclusion = match run.status.as_str() {
        "running" | "failing" | "queued" => Conclusion::Running,
        "on_hold" => Conclusion::ActionRequired,
        "success" => Conclusion::Success,
        "failed" | "unauthorized" => Conclusion::Failure,
        "error" => Conclusion::StartupFailure,
        "canceled" => Conclusion::Cancelled,
        "not_run" => Conclusion::Skipped,
        _ => return None,
    };
    // One page only: don't let an optional observation fan out on a large workflow.
    let page: Page = serde_json::from_slice(&get(&format!("{url}/job"))?).ok()?;
    let more = match page.next_page_token {
        serde_json::Value::Null => false,
        serde_json::Value::String(s) => !s.is_empty(),
        _ => return None,
    };
    if page
        .items
        .iter()
        .any(|j| j.project_slug.as_deref() != Some(&run.project_slug))
    {
        return None;
    }
    summarize(
        &page.items,
        job,
        more,
        conclusion,
        run.stopped_at.as_deref(),
        |j| {
            let runner = match j.kind.as_str() {
                "build" => true,
                "approval" => false,
                _ => return None,
            };
            let state = match j.status.as_str() {
                "running" | "queued" | "not_running" | "on_hold" | "blocked" => State::Pending,
                "failed"
                | "infrastructure_fail"
                | "timedout"
                | "terminated-unknown"
                | "unauthorized" => State::Failed,
                "not_run" => State::NotRun,
                "canceled" if matches!(j.started_at, Start::NotStarted) => State::NotRun,
                "success" | "retried" | "canceled" => State::Finished,
                _ => return None,
            };
            Some((runner, state))
        },
    )
}

fn buildkite(pipeline: &str, build: &str, number: u64, job: &str, bytes: &[u8]) -> Option<Facts> {
    #[derive(Deserialize)]
    struct Pipeline {
        id: String,
    }
    #[derive(Deserialize)]
    struct Counts {
        total: usize,
    }
    #[derive(Deserialize)]
    struct Build {
        id: String,
        number: u64,
        pipeline: Pipeline,
        state: String,
        blocked: bool,
        finished_at: Option<String>,
        jobs: Vec<Job>,
        job_state_counts: Option<Counts>,
    }
    let run: Build = serde_json::from_slice(bytes).ok()?;
    if run.id != build || run.number != number || run.pipeline.id != pipeline {
        return None;
    }
    // A blocked build can still say "passed": state retains its previous value.
    let conclusion = match run.state.as_str() {
        _ if run.blocked => Conclusion::ActionRequired,
        "blocked" => Conclusion::ActionRequired,
        "creating" | "scheduled" | "waiting" | "running" | "failing" | "canceling" => {
            Conclusion::Running
        }
        "passed" => Conclusion::Success,
        "failed" | "waiting_failed" => Conclusion::Failure,
        "canceled" => Conclusion::Cancelled,
        "skipped" | "not_run" => Conclusion::Skipped,
        _ => return None,
    };
    let total = run.job_state_counts.map_or(run.jobs.len(), |c| c.total);
    if total < run.jobs.len() {
        return None;
    }
    summarize(
        &run.jobs,
        job,
        total > run.jobs.len(),
        conclusion,
        run.finished_at.as_deref(),
        |j| {
            let runner = match j.kind.as_str() {
                "script" => true,
                "waiter" | "manual" | "trigger" => false,
                _ => return None,
            };
            let state = match j.status.as_str() {
                "pending" | "waiting" | "blocked" | "limiting" | "limited" | "scheduled"
                | "reserved" | "assigned" | "accepted" | "running" | "canceling" | "timing_out"
                | "platform_limiting" | "platform_limited" => State::Pending,
                "failed" | "timed_out" => State::Failed,
                "skipped" | "broken" | "expired" | "waiting_failed" | "blocked_failed"
                | "unblocked_failed" => State::NotRun,
                "canceled" if matches!(j.started_at, Start::NotStarted) => State::NotRun,
                "passed" | "unblocked" | "canceled" => State::Finished,
                _ => return None,
            };
            Some((runner, state))
        },
    )
}

#[derive(Deserialize)]
struct Job {
    id: String,
    project_slug: Option<String>,
    #[serde(rename = "type")]
    kind: String,
    #[serde(alias = "state")]
    status: String,
    #[serde(default)]
    started_at: Start,
    #[serde(alias = "finished_at")]
    stopped_at: Option<String>,
}

// A cancellation with an explicit null start never launched. An omitted start
// carries no such evidence and leaves the measured time incomplete.
#[derive(Default, Deserialize)]
#[serde(untagged)]
enum Start {
    At(String),
    NotStarted,
    #[default]
    #[serde(skip)]
    Missing,
}

enum State {
    Pending,
    Failed,
    NotRun,
    Finished,
}

fn summarize(
    items: &[Job],
    current: &str,
    more: bool,
    mut conclusion: Conclusion,
    finished: Option<&str>,
    classify: impl Fn(&Job) -> Option<(bool, State)>,
) -> Option<Facts> {
    if !(1..=10_000).contains(&items.len()) {
        return None;
    }
    let mut jobs = Jobs {
        total: items.len() as u32,
        truncated: more,
        ..Jobs::default()
    };
    let mut seen = HashSet::with_capacity(items.len());
    for j in items {
        if !uuid(&j.id) || !seen.insert(j.id.as_str()) {
            return None;
        }
        let (runner, state) = classify(j)?;
        match state {
            State::Pending => {
                jobs.pending += 1;
                continue;
            }
            State::NotRun => {
                jobs.not_run += 1;
                continue;
            }
            State::Failed => jobs.failed += 1,
            State::Finished => {}
        }
        if !runner {
            continue;
        }
        // No queue time, approvals, waiting on child builds, predicted time or
        // inferred CircleCI parallelism. Sum only observed, ended job intervals.
        let start = match &j.started_at {
            Start::At(value) => timestamp(value),
            _ => None,
        };
        let stop = j.stopped_at.as_deref().and_then(timestamp);
        if let Some(elapsed) = start.zip(stop).and_then(|(a, b)| b.checked_sub(a)) {
            let ms = u64::try_from(elapsed.as_millis()).ok()?;
            let total = jobs.runner_ms.unwrap_or(0).checked_add(ms)?;
            if total > MAX_MS {
                return None;
            }
            jobs.runner_ms = Some(total);
        } else {
            jobs.truncated = true;
        }
    }
    if !more && !seen.contains(current) {
        return None;
    }
    if !matches!(conclusion, Conclusion::ActionRequired)
        && (jobs.truncated || jobs.pending > 0 || finished.and_then(timestamp).is_none())
    {
        conclusion = Conclusion::Running;
    }
    Some(Facts { conclusion, jobs })
}

/// Both APIs use RFC 3339. Reuse TOML's calendar validation, offset and fractional
/// second parser. Only differences are used, so the epoch is a March-based year 0.
fn timestamp(value: &str) -> Option<Duration> {
    let t = value.parse::<toml::value::Datetime>().ok()?;
    let date = t.date?;
    let time = t.time?;
    let offset = match t.offset? {
        toml::value::Offset::Z => 0,
        toml::value::Offset::Custom { minutes } => i64::from(minutes),
    };
    if date.year < 1970 || time.second > 59 || value.as_bytes().get(16) != Some(&b':') {
        return None;
    }
    let y = i64::from(date.year) - i64::from(date.month <= 2);
    let m = (i64::from(date.month) + 9) % 12;
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + i64::from(date.day);
    let minutes = (days * 24 + i64::from(time.hour)) * 60 + i64::from(time.minute) - offset;
    Some(Duration::new(
        (minutes * 60) as u64 + u64::from(time.second),
        time.nanosecond,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::path::PathBuf;

    const PROJECT: &str = "11111111-1111-4111-8111-111111111111";
    const RUN: &str = "22222222-2222-4222-8222-222222222222";
    const JOB: &str = "33333333-3333-4333-8333-333333333333";
    const OTHER: &str = "44444444-4444-4444-8444-444444444444";
    const TOKEN: &str = "not-a-real-credential";
    const START: &str = "2024-02-29T23:59:59.875Z";
    const STOP: &str = "2024-03-01T01:00:00.025+01:00";

    fn vars(name: &str) -> Option<String> {
        Some(
            match name {
                "CIRCLE_PROJECT_ID" | "BUILDKITE_PIPELINE_ID" => PROJECT,
                "CIRCLE_WORKFLOW_ID" | "BUILDKITE_BUILD_ID" => RUN,
                "CIRCLE_WORKFLOW_JOB_ID" | "BUILDKITE_JOB_ID" => JOB,
                "BUILDKITE_BUILD_NUMBER" => "73",
                "BUILDKITE_ORGANIZATION_SLUG" => "example",
                "BUILDKITE_PIPELINE_SLUG" => "main-build",
                _ => return None,
            }
            .to_owned(),
        )
    }

    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("stoop-facts-{name}-{}", std::process::id()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn circle_pages() -> [Value; 3] {
        [
            json!({"id":JOB,"project_id":PROJECT,"workflow_id":RUN,"pipeline_id":OTHER}),
            json!({"id":RUN,"pipeline_id":OTHER,"project_slug":"circleci/opaque/project",
                "status":"failing","stopped_at":null}),
            json!({"items":[
                {"id":JOB,"type":"build","project_slug":"circleci/opaque/project","status":"running","started_at":START},
                {"id":OTHER,"type":"build","project_slug":"circleci/opaque/project","status":"failed","started_at":START,"stopped_at":STOP},
                {"id":PROJECT,"type":"approval","project_slug":"circleci/opaque/project","status":"success","started_at":START,"stopped_at":STOP},
                {"id":RUN,"type":"build","project_slug":"circleci/opaque/project","status":"not_run","started_at":null}
            ],"next_page_token":"opaque-page"}),
        ]
    }

    #[test]
    fn circle_binds_workflow_and_job_and_marks_a_partial_page() {
        let dir = Temp::new("circle");
        let mut pages = circle_pages().into_iter();
        let mut urls = [
            format!("https://circleci.com/api/v2/jobs/{JOB}"),
            format!("https://circleci.com/api/v2/workflow/{RUN}"),
            format!("https://circleci.com/api/v2/workflow/{RUN}/job"),
        ]
        .into_iter();
        let mut limit = MAX_BYTES;
        let mut deadline = None;
        let facts = collect(Provider::CircleCi, TOKEN, vars, &dir.0, |req, out| {
            assert_eq!(req.url, urls.next().unwrap());
            assert!(req.headers.contains(&("Circle-Token", TOKEN)));
            assert_eq!(req.method, "GET");
            assert_eq!(req.deadline, *deadline.get_or_insert(req.deadline));
            assert_eq!(req.max_response, limit);
            serde_json::to_writer(&mut *out, &pages.next().unwrap()).unwrap();
            limit -= out.len() as u64;
            Ok(200)
        })
        .unwrap();
        assert_eq!(
            json!(facts),
            json!({"conclusion":"running","jobs":{
                "total":4,"failed":1,"pending":1,"not_run":1,"runner_ms":150,"truncated":true
            }})
        );
        let mut pages = circle_pages();
        for field in ["project_id", "workflow_id", "id"] {
            let saved = pages[0][field].take();
            pages[0][field] = json!(OTHER);
            assert!(circle_from(&pages).is_none());
            pages[0][field] = saved;
        }
        pages[2]["items"][0]["project_slug"] = json!("wrong");
        assert!(circle_from(&pages).is_none());
    }

    fn circle_from(pages: &[Value]) -> Option<Facts> {
        let mut iter = pages.iter();
        circle(PROJECT, RUN, JOB, |_| serde_json::to_vec(iter.next()?).ok())
    }

    fn build() -> Value {
        json!({"id":RUN,"number":73,"pipeline":{"id":PROJECT},"state":"passed","blocked":false,
        "finished_at":STOP,"job_state_counts":{"total":4},"jobs":[
            {"id":JOB,"type":"script","state":"passed","started_at":START,"finished_at":STOP,
                "scheduled_at":"2020-01-01T00:00:00Z","command":"private script","env":{"key":TOKEN}},
            {"id":OTHER,"type":"script","state":"timed_out","started_at":START,"finished_at":STOP,"retried":true},
            {"id":PROJECT,"type":"script","state":"expired","started_at":null,"finished_at":STOP},
            {"id":RUN,"type":"trigger","state":"passed","started_at":START,"finished_at":STOP}
        ]})
    }

    #[test]
    fn buildkite_uses_native_number_and_keeps_only_the_measured_summary() {
        let dir = Temp::new("buildkite");
        let facts = collect(Provider::Buildkite, TOKEN, vars, &dir.0, |req, out| {
            assert_eq!(req.url, "https://api.buildkite.com/v2/organizations/example/pipelines/main-build/builds/73?include_retried_jobs=true");
            assert!(req.headers.contains(&("Authorization", format!("Bearer {TOKEN}").as_str())));
            serde_json::to_writer(out, &build()).unwrap();
            Ok(200)
        }).unwrap();
        let expected = json!({"conclusion":"success","jobs":{
            "total":4,"failed":1,"pending":0,"not_run":1,"runner_ms":300,"truncated":false
        }});
        assert_eq!(json!(facts), expected);
        let again = collect(Provider::Buildkite, TOKEN, vars, &dir.0, |_, _| {
            panic!("repeated lookup")
        });
        assert_eq!(json!(again), expected);
        let file = std::fs::read_dir(&dir.0)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let saved: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        assert_eq!(saved, expected);
    }

    #[test]
    fn unfinished_or_partial_builds_never_claim_final_success() {
        let read = |v: &Value| buildkite(PROJECT, RUN, 73, JOB, &serde_json::to_vec(v).unwrap());
        let mut v = build();
        v["blocked"] = json!(true);
        assert_eq!(json!(read(&v))["conclusion"], "action_required");
        v["blocked"] = json!(false);
        v["finished_at"] = Value::Null;
        assert_eq!(json!(read(&v))["conclusion"], "running");
        v["finished_at"] = json!(STOP);
        v["jobs"][0]["state"] = json!("accepted");
        v["jobs"][1]["started_at"] = json!("2024-02-30T00:00:00Z");
        assert_eq!(
            json!(read(&v)),
            json!({"conclusion":"running","jobs":{
                "total":4,"failed":1,"pending":1,"not_run":1,"runner_ms":null,"truncated":true
            }})
        );
        for (path, bad) in [
            ("/pipeline/id", json!(OTHER)),
            ("/id", json!(OTHER)),
            ("/number", json!(74)),
            ("/jobs/0/id", json!(OTHER)),
            ("/jobs/0/state", json!("new-state")),
        ] {
            let mut v = build();
            *v.pointer_mut(path).unwrap() = bad;
            assert!(read(&v).is_none(), "{path}");
        }
    }

    #[test]
    fn cancellations_require_explicit_evidence_and_zero_time_is_measured() {
        let mut pages = circle_pages();
        pages[2]["next_page_token"] = Value::Null;
        let item = &mut pages[2]["items"][0];
        item["status"] = json!("canceled");
        item["started_at"] = Value::Null;
        pages[2]["items"][1]["started_at"] = json!(STOP);
        let measured = json!(circle_from(&pages));
        assert_eq!(measured["jobs"]["not_run"], 2);
        assert_eq!(measured["jobs"]["runner_ms"], 0);
        assert_eq!(measured["jobs"]["truncated"], false);
        pages[2]["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("started_at");
        let partial = json!(circle_from(&pages));
        assert_eq!(partial["jobs"]["not_run"], 1);
        assert_eq!(partial["jobs"]["truncated"], true);
    }

    #[test]
    fn disabled_unsafe_and_refused_observations_do_not_retry_or_fabricate_facts() {
        let dir = Temp::new("refusal");
        for token in ["", "bad\nheader"] {
            assert!(collect(Provider::CircleCi, token, vars, &dir.0, |_, _| panic!()).is_none());
        }
        let bad = |name: &str| {
            if name == "BUILDKITE_PIPELINE_SLUG" {
                Some("../evil".into())
            } else {
                vars(name)
            }
        };
        assert!(collect(Provider::Buildkite, TOKEN, bad, &dir.0, |_, _| panic!()).is_none());
        assert!(collect(Provider::Buildkite, TOKEN, vars, &dir.0, |_, out| {
            serde_json::to_writer(out, &build()).unwrap();
            Ok(403)
        })
        .is_none());
        assert!(collect(Provider::Buildkite, TOKEN, vars, &dir.0, |_, _| panic!()).is_none());
        assert!(collect(Provider::CircleCi, TOKEN, vars, &dir.0, |_, out| {
            out.extend_from_slice(b"{bad json");
            Ok(200)
        })
        .is_none());
    }
}

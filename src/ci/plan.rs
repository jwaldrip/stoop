//! Actions receipts name candidate command proofs. A log is neither a pass
//! nor a substitute for checking the command's actual inputs at this commit.
use super::{
    history::{self, PastJob},
    model::{self, Entry, Leg},
};
use crate::{
    gha::{
        context::GhCtx,
        workflow::{self, Workflow},
    },
    gittree::GitTree,
    job::{JobRecord, JobStore, RecordStatus, StepHow, StepRecord},
    outputs_relay::{Batch, Client},
    plan::{
        eval::{self, PlanCtx, Prefilter},
        spec::{JobSpec, StepSpec, Unverified},
    },
    proof::{self, Store},
    run,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::Write,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

const HELP: &str = "stoop plan --ci [--workflow PATH] [--plan-job ID] [--matrix JOB=FILE]... [--runner LABEL=PLATFORM]... [--neutral-setup ID]... [--setup-input PATH]... [--budget SECS] [--max-age DUR] [--format text|json|github] [--output FILE]\nOnly a verified prior run with matching command proofs and an available job log can skip. Declare tracked setup files or directories with --setup-input for jobs using --neutral-setup.";
const PREFIX: &str = "stoop: ci-pass-v1 ";
const PREFIX_V2: &str = "stoop: ci-pass-v2 ";
const FAIL_PREFIX: &str = "stoop: ci-fail-v1 ";
const MAX_OUTPUT: usize = 450 * 1024;

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Never print the invocation, identity variables, matrix or proof body.
pub(crate) fn receipt(outcome: &run::Outcome) {
    let run::How::Recorded { proof } = &outcome.how else {
        return;
    };
    let (Some(job), Some(sha)) = (run::env_str("GITHUB_JOB"), run::env_str("GITHUB_SHA")) else {
        return;
    };
    if model::valid_id(&job)
        && hex(&sha, 40)
        && outcome.key.strip_prefix("sh-").is_some_and(|s| hex(s, 20))
        && proof.strip_prefix("p-").is_some_and(|s| hex(s, 32))
    {
        let matrix = run::env_str("STOOP_MATRIX_CONTEXT")
            .filter(|s| s.len() <= 64 * 1024)
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .filter(Value::is_object);
        if let Some(matrix) = matrix {
            eprintln!(
                "{PREFIX_V2}{job} {sha} {} {proof} {}",
                outcome.key,
                model::leg_digest(&matrix)
            );
        } else {
            eprintln!("{PREFIX}{job} {sha} {} {proof}", outcome.key);
        }
    }
}

/// Constructed only after native job success, an identical workflow blob,
/// successful named steps, a verified log and matching proof fingerprints.
pub(crate) struct VerifiedJob(JobRecord);
impl VerifiedJob {
    pub(crate) fn record(&self) -> &JobRecord {
        &self.0
    }
}

fn receipts(
    job: &PastJob,
    id: &str,
    keys: &[String],
    log: &str,
    leg_digest: Option<&str>,
) -> Option<Vec<StepRecord>> {
    let mut steps = Vec::new();
    for line in log.lines() {
        let Some((stamp, text)) = line.split_once(' ') else {
            continue;
        };
        let receipt = if let Some(receipt) = text.strip_prefix(PREFIX_V2) {
            leg_digest?;
            receipt
        } else if let Some(receipt) = text.strip_prefix(PREFIX) {
            if leg_digest.is_some() {
                return None;
            }
            receipt
        } else {
            continue;
        };
        if !stamp.ends_with('Z') || !stamp.contains('T') {
            return None;
        }
        let mut parts = receipt.split_ascii_whitespace();
        if parts.next()? != id
            || parts.next()? != job.sha
            || keys.get(steps.len())? != parts.next()?
        {
            return None;
        }
        let digest = parts.next()?;
        if !digest.strip_prefix("p-").is_some_and(|s| hex(s, 32)) {
            return None;
        }
        if let Some(expected) = leg_digest {
            if parts.next() != Some(expected) {
                return None;
            }
        }
        if parts.next().is_some() {
            return None;
        }
        steps.push(StepRecord {
            key: keys[steps.len()].clone(),
            proof: digest.to_owned(),
            how: StepHow::Ran,
        });
    }
    (!steps.is_empty() && steps.len() == keys.len()).then_some(steps)
}

#[derive(Default)]
struct Options {
    workflow: Option<String>,
    plan: String,
    matrices: BTreeMap<String, Value>,
    format: String,
    output: Option<PathBuf>,
    max_age: u64,
    budget: u64,
    runners: BTreeMap<String, String>,
    neutral: BTreeSet<String>,
    setup_inputs: BTreeSet<String>,
    argv: Vec<String>,
}

fn options(args: &[OsString]) -> Result<Options, String> {
    let mut opts = Options {
        plan: run::env_str("GITHUB_JOB").unwrap_or_else(|| "stoop-plan".into()),
        format: if std::env::var_os("GITHUB_OUTPUT").is_some() {
            "github"
        } else {
            "text"
        }
        .into(),
        max_age: run::DEFAULT_MAX_AGE,
        budget: 60,
        argv: args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect(),
        ..Default::default()
    };
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut next = || {
            args.next()
                .and_then(|s| s.to_str())
                .ok_or("expected a UTF-8 option value")
        };
        match arg.to_str() {
            Some("--workflow") => opts.workflow = Some(next()?.into()),
            Some("--plan-job") => opts.plan = next()?.into(),
            Some("--format") => opts.format = next()?.into(),
            Some("--output") => opts.output = Some(next()?.into()),
            Some("--max-age") => opts.max_age = run::parse_age(next()?)?,
            Some("--budget") => opts.budget = next()?.parse().map_err(|_| "invalid budget")?,
            Some("--runner") => model::add_runner(&mut opts.runners, next()?)?,
            Some("--neutral-setup") => {
                let id = next()?;
                if !model::valid_id(id) || !opts.neutral.insert(id.to_owned()) {
                    return Err("invalid or duplicate neutral setup job".into());
                }
            }
            Some("--setup-input") => {
                let path = next()?;
                if !valid_setup_input(path) || !opts.setup_inputs.insert(path.to_owned()) {
                    return Err("expected a unique repository-relative setup path".into());
                }
            }
            Some("--matrix") => {
                model::add_matrix(&mut opts.matrices, next()?)?;
            }
            _ => return Err(HELP.into()),
        }
    }
    if let Some(age) = run::env_str("STOOP_MAX_AGE") {
        opts.max_age = opts.max_age.min(run::parse_age(&age)?);
    }
    if !matches!(opts.format.as_str(), "text" | "json" | "github")
        || !model::valid_id(&opts.plan)
        || !(1..=run::DEFAULT_MAX_AGE).contains(&opts.max_age)
        || !(1..=600).contains(&opts.budget)
    {
        return Err(HELP.into());
    }
    Ok(opts)
}

fn workflow_path(repo: &str) -> Option<String> {
    let reference = run::env_str("GITHUB_WORKFLOW_REF")?;
    let (path, _) = reference
        .strip_prefix(repo)?
        .strip_prefix('/')?
        .split_once('@')?;
    Some(path.to_owned())
}

fn valid_path(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|s| {
        (s.ends_with(".yml") || s.ends_with(".yaml"))
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    })
}

fn valid_setup_input(path: &str) -> bool {
    path.split('/').all(|part| {
        !matches!(part, "" | "." | ".." | ".git")
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    })
}

// A setup script can change the result without the traced command opening it.
// Compare the committed paths, modes and blob/tree IDs. Missing entries or
// objects in a partial checkout must never look like an unchanged setup.
fn setup_tree(rev: &str, paths: &BTreeSet<String>) -> Option<Vec<u8>> {
    if paths.is_empty() || !hex(rev, 40) {
        return None;
    }
    let out = Command::new("git")
        .args([
            "--no-replace-objects",
            "--literal-pathspecs",
            "ls-tree",
            "-z",
            "--full-tree",
            rev,
            "--",
        ])
        .args(paths)
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut found = BTreeSet::new();
    for row in out.stdout.strip_suffix(&[0])?.split(|b| *b == 0) {
        let (entry, path) = std::str::from_utf8(row).ok()?.split_once('\t')?;
        if !(entry.starts_with("100644 blob ")
            || entry.starts_with("100755 blob ")
            || entry.starts_with("040000 tree "))
            || !paths.contains(path)
            || !found.insert(path)
        {
            return None;
        }
    }
    (found.len() == paths.len()).then_some(out.stdout)
}

fn same_workflow(path: &str, current: &str, earlier: &str) -> bool {
    if !hex(current, 40) || !hex(earlier, 40) || !valid_path(path) {
        return false;
    }
    let Ok(output) = Command::new("git")
        .args([
            "--no-replace-objects",
            "rev-parse",
            "--revs-only",
            &format!("{current}:{path}"),
            &format!("{earlier}:{path}"),
        ])
        .env("GIT_NO_LAZY_FETCH", "1")
        .output()
    else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&output.stdout) else {
        return false;
    };
    let mut ids = s.lines();
    let first = ids.next();
    output.status.success()
        && first.is_some_and(|s| hex(s, 40))
        && first == ids.next()
        && ids.next().is_none()
}

fn wired(w: &Workflow, entries: &[Entry], plan: &str, argv: &[String]) -> bool {
    let job = &w.root["jobs"][plan];
    if job["outputs"]["skip"] != "${{ steps.plan.outputs.skip }}" {
        return false;
    }
    let Some(steps) = job["steps"].as_array() else {
        return false;
    };
    let Some(last) = steps.last() else {
        return false;
    };
    if argv.len() < 2 || argv[0] != "--format" || argv[1] != "github" {
        return false;
    }
    let mut expected = vec!["stoop", "plan", "--ci"];
    expected.extend(argv.iter().map(String::as_str));
    let mut iter = argv.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "--format" if iter.next() == Some("github") => {}
            "--budget"
                if iter
                    .next()
                    .is_some_and(|v| v.bytes().all(|c| c.is_ascii_digit())) => {}
            "--neutral-setup" if iter.next().is_some_and(model::valid_id) => {}
            "--setup-input" if iter.next().is_some_and(valid_setup_input) => {}
            "--runner"
                if iter.next().is_some_and(|v| {
                    v.split_once('=').is_some_and(|(label, platform)| {
                        !label.is_empty()
                            && label.bytes().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
                            })
                            && matches!(platform, "linux/x86_64" | "linux/aarch64")
                    })
                }) => {}
            "--matrix"
                if iter.next().is_some_and(|v| {
                    v.split_once('=').is_some_and(|(id, path)| {
                        model::valid_id(id)
                            && !path.is_empty()
                            && !path.contains("..")
                            && !path.starts_with('/')
                            && path.bytes().all(|c| {
                                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'/' | b'-')
                            })
                    })
                }) => {}
            _ => return false,
        }
    }
    if last["id"] != "plan"
        || last["run"].as_str() != Some(expected.join(" ").as_str())
        || last["shell"] != "bash"
        || last.get("if").is_some()
        || last.get("continue-on-error").is_some()
    {
        return false;
    }
    if steps.iter().filter(|s| s["id"] == "plan").count() != 1 {
        return false;
    }
    for entry in entries {
        let other = &w.root["jobs"][&entry.id];
        if entry.gated && entry.matrix.is_some() {
            let output = format!("matrix-{}", entry.id);
            if job["outputs"][&output] != format!("${{{{ steps.plan.outputs.{output} }}}}")
                || !other["strategy"]["matrix"].is_string()
                || (entry.transport == "dynamic"
                    && job["outputs"]["report"] != "${{ steps.plan.outputs.report }}")
            {
                return false;
            }
        }
    }
    true
}

struct Sources<'a> {
    repo: &'a str,
    workflow: &'a Workflow,
    history: &'a [PastJob],
    relay: Option<Client>,
    managed: Option<crate::pass::Client>,
    managed_candidates: BTreeMap<String, Vec<crate::pass::Candidate>>,
    candidate_failures: CandidateFailures,
    github: history::Budget,
    managed_blobs: BTreeMap<String, Option<proof::Proof>>,
    source_matches: BTreeMap<(String, bool), bool>,
    scope: String,
    deadline: Instant,
    neutral: &'a BTreeSet<String>,
    setup_inputs: &'a BTreeSet<String>,
    current_setup: Option<Vec<u8>>,
    ctx: PlanCtx<'a>,
}

// A malformed page or an overfull index concerns one command. Only an
// explicit service throttle stops requests for other keys.
#[derive(Default)]
struct CandidateFailures {
    throttled: bool,
    refused: BTreeSet<String>,
}

impl CandidateFailures {
    fn blocks(&self, key: &str) -> bool {
        self.throttled || self.refused.contains(key)
    }

    fn record(&mut self, key: &str, error: &crate::pass::CallError) {
        if error.code == "rate_limited" {
            self.throttled = true;
        } else {
            self.refused.insert(key.to_owned());
        }
    }
}

struct Proven {
    url: String,
    // In command order. Missing duration is different from a measured zero.
    durations: Vec<Option<u64>>,
    managed: Vec<ManagedSelection>,
    // Revalidate these receipts for conflicts, but never count them as used.
    later_managed: Vec<ManagedSelection>,
}

struct ManagedSelection {
    key: String,
    run_id: String,
    attempt: u64,
    checkout: Option<crate::pass::PrCheckout>,
    signature: String,
    pathset: crate::pass::PathsetRef,
    content: String,
    hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LaterOutcome {
    Unknown,
    Unbound,
    Skipped,
    Passed(String),
    Failed(String),
}

type LaterJob<'a> = (Cow<'a, PastJob>, BTreeMap<String, Vec<LaterOutcome>>);

fn failure_block(signature: &str, expected: &str, changed_input: bool) -> Option<&'static str> {
    if signature == expected {
        Some("pass-contradicted")
    } else if !changed_input {
        Some("later-outcome-unknown")
    } else {
        None
    }
}

fn complete_outcome(
    outcomes: &mut BTreeMap<String, Vec<LaterOutcome>>,
    key: &str,
    outcome: LaterOutcome,
) {
    let entries = outcomes.entry(key.to_owned()).or_default();
    if matches!(entries.last(), Some(LaterOutcome::Unknown)) {
        *entries.last_mut().unwrap() = outcome;
    } else {
        entries.push(outcome);
    }
}

// Log lines are only hints. A pass receipt is authenticated against its source
// proof before it can resolve a prior run marker.
fn later_outcomes(
    log: &str,
    job: &PastJob,
    id: &str,
    keys: &[String],
) -> Result<BTreeMap<String, Vec<LaterOutcome>>, String> {
    let mut outcomes: BTreeMap<String, Vec<LaterOutcome>> = BTreeMap::new();
    for line in log.lines() {
        let Some((stamp, text)) = line.split_once(' ') else {
            continue;
        };
        if !stamp.ends_with('Z') || !stamp.contains('T') {
            continue;
        }
        if let Some(value) = text.strip_prefix(FAIL_PREFIX) {
            let v: Value = serde_json::from_str(value).map_err(|_| "malformed failure receipt")?;
            let object = v.as_object().ok_or("malformed failure receipt")?;
            let key = v
                .get("key")
                .and_then(Value::as_str)
                .ok_or("malformed failure receipt")?;
            if !keys.iter().any(|k| k == key) {
                continue;
            }
            let signature = v
                .get("signature")
                .and_then(Value::as_str)
                .ok_or("malformed failure receipt")?;
            if object.len() != 2
                || !key.strip_prefix("sh-").is_some_and(|s| hex(s, 20))
                || !signature.strip_prefix("s-").is_some_and(|s| hex(s, 64))
            {
                return Err("malformed failure receipt".into());
            }
            complete_outcome(
                &mut outcomes,
                key,
                LaterOutcome::Failed(signature.to_owned()),
            );
        } else if let Some(rest) = text.strip_prefix("stoop: run ") {
            let rest = rest.strip_prefix("full ").unwrap_or(rest);
            if rest.starts_with("(STOOP_OFF):") {
                for key in keys {
                    outcomes
                        .entry(key.clone())
                        .or_default()
                        .push(LaterOutcome::Unbound);
                }
                continue;
            }
            let key = rest
                .split(|c: char| c == ':' || c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if keys.iter().any(|k| k == key) {
                outcomes
                    .entry(key.to_owned())
                    .or_default()
                    .push(LaterOutcome::Unknown);
            }
        } else if let Some(rest) = text.strip_prefix("stoop: skip ") {
            let key = rest.split(':').next().unwrap_or("");
            if keys.iter().any(|k| k == key) {
                outcomes
                    .entry(key.to_owned())
                    .or_default()
                    .push(LaterOutcome::Skipped);
            }
        } else if let Some(rest) = text
            .strip_prefix(PREFIX_V2)
            .or_else(|| text.strip_prefix(PREFIX))
        {
            let mut parts = rest.split_ascii_whitespace();
            let (Some(job_id), Some(sha), Some(key), Some(digest)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if keys.iter().any(|k| k == key) {
                let outcome = if job_id == id
                    && sha == job.sha
                    && digest.strip_prefix("p-").is_some_and(|s| hex(s, 32))
                {
                    LaterOutcome::Passed(digest.to_owned())
                } else {
                    LaterOutcome::Unknown
                };
                complete_outcome(&mut outcomes, key, outcome);
            }
        }
    }
    Ok(outcomes)
}

// A GitHub PR run lists the contributor's HEAD, but Actions normally tested
// a synthetic merge. Only the service's authenticated check can identify it.
// A log line, even a valid receipt, is never the source of this SHA.
fn checked_merge<'a>(
    candidates: &'a [crate::pass::Candidate],
    run: &'a str,
    attempt: u64,
    job_id: &str,
) -> Option<&'a str> {
    let mut sha = None;
    for candidate in candidates {
        if candidates.iter().any(|other| {
            other.pass.signature == candidate.pass.signature && other.pass.contested_by.is_some()
        }) {
            continue;
        }
        for (_, checkout) in candidate.evidence_for(run, attempt) {
            let Some(checkout) = checkout.filter(|c| c.job_id == job_id) else {
                continue;
            };
            if sha.is_some_and(|previous| previous != checkout.sha) {
                return None;
            }
            sha = Some(checkout.sha.as_str());
        }
    }
    sha
}

impl Sources<'_> {
    // A cache hit has no new producer. An intervening job can therefore
    // have receipts for only part of the leg. The selected source still
    // needs an exact producer and a verified proof for every command.
    fn bound_job<'a>(
        job: &'a PastJob,
        commands: &[String],
        candidates: &BTreeMap<String, Vec<crate::pass::Candidate>>,
    ) -> Cow<'a, PastJob> {
        let Some(head) = &job.pr_head else {
            return Cow::Borrowed(job);
        };
        let run = job.run_id.to_string();
        let check = job.job_id.to_string();
        let mut sha = None;
        for key in commands {
            let Some(commit) = candidates
                .get(key)
                .and_then(|rows| checked_merge(rows, &run, job.attempt, &check))
            else {
                continue;
            };
            if commit == head || sha.is_some_and(|previous| previous != commit) {
                return Cow::Borrowed(job);
            }
            sha = Some(commit);
        }
        let mut bound = Cow::Borrowed(job);
        if let Some(commit) = sha {
            bound.to_mut().sha = commit.to_owned();
        }
        bound
    }

    fn source_matches(&mut self, id: &str, job: &PastJob) -> bool {
        let neutral = self.neutral.contains(id);
        let cache_key = (job.sha.clone(), neutral);
        if let Some(matched) = self.source_matches.get(&cache_key) {
            return *matched;
        }
        let current = self.ctx.tree.commit();
        let available = hex(&job.sha, 40)
            && Command::new("git")
                .args([
                    "--no-replace-objects",
                    "cat-file",
                    "-e",
                    &format!("{}^{{commit}}", job.sha),
                ])
                .env("GIT_NO_LAZY_FETCH", "1")
                .output()
                .is_ok_and(|output| output.status.success());
        let matched = if neutral && self.current_setup.is_none() {
            false
        } else if available {
            same_workflow(&self.workflow.path, current, &job.sha)
                && (!neutral
                    || self.current_setup.as_deref().is_some_and(|setup| {
                        setup_tree(&job.sha, self.setup_inputs).as_deref() == Some(setup)
                    }))
        } else if hex(&job.sha, 40) {
            let empty = BTreeSet::new();
            history::source_matches(
                self.repo,
                &job.sha,
                &self.workflow.path,
                if neutral { self.setup_inputs } else { &empty },
                current,
                self.deadline,
                &self.github,
            )
        } else {
            false
        };
        self.source_matches.insert(cache_key, matched);
        matched
    }

    fn load_managed_pass(
        &mut self,
        id: &str,
        leg: &Leg,
        job: &PastJob,
        i: usize,
        digest: &str,
        selected: &mut Vec<ManagedSelection>,
    ) -> Result<proof::Proof, String> {
        let key = &leg.commands[i];
        let client = self
            .managed
            .as_ref()
            .ok_or("hosted pass service unavailable")?;
        // The source precheck loaded every command in this leg into the index.
        let candidates = self
            .managed_candidates
            .get(key)
            .ok_or("no hosted candidate")?;
        let producer = proof::actions_source(self.repo, job.run_id, job.attempt, id, &job.sha);
        let run_id = job.run_id.to_string();
        let expected = job.pr_head.as_ref().map(|_| crate::pass::PrCheckout {
            sha: job.sha.clone(),
            job_id: job.job_id.to_string(),
        });
        for candidate in candidates {
            if candidate.pass.contested_by.is_some()
                || candidates.iter().any(|other| {
                    other.pass.signature == candidate.pass.signature
                        && other.pass.contested_by.is_some()
                })
            {
                continue;
            }
            for (hash, checkout) in candidate.evidence_for(&run_id, job.attempt) {
                if checkout != expected.as_ref() {
                    continue;
                }
                if !self.managed_blobs.contains_key(hash) {
                    let mut bytes = Vec::new();
                    let decoded = if client
                        .get_blob(hash, &mut bytes, Some(self.deadline))
                        .is_ok()
                    {
                        proof::Proof::from_shared(&bytes).and_then(|shared| {
                            shared.encoded_argv.is_none().then_some(shared.proof)
                        })
                    } else {
                        None
                    };
                    self.managed_blobs.insert(hash.to_owned(), decoded);
                }
                let Some(p) = self.managed_blobs[hash].as_ref() else {
                    continue;
                };
                let Some(identity) = p.shell_identity.as_ref() else {
                    continue;
                };
                if p.digest() != digest
                    || p.signature(key) != candidate.pass.signature
                    || p.actions_source.as_ref() != Some(&producer)
                    || p.scope.as_deref() != Some(&self.scope)
                    || p.cwd.as_ref() != Some(&leg.directories[i])
                    || identity.matrix != leg.identities[i]
                    || !identity.matches(key, &leg.directories[i], Some(&self.scope), &p.argv)
                    || p.command_identity.is_some()
                    || p.view.is_none()
                    || p.shared_index().is_none_or(|(pathset, content)| {
                        pathset.id != candidate.pathset.id || content != candidate.content
                    })
                    || self.ctx.proofs.is_refused(key).unwrap_or(true)
                {
                    continue;
                }
                self.ctx
                    .proofs
                    .import_verified(key, p.clone())
                    .map_err(|_| "unreadable proof")?;
                selected.push(ManagedSelection {
                    key: key.clone(),
                    run_id: run_id.clone(),
                    attempt: job.attempt,
                    checkout: checkout.cloned(),
                    signature: candidate.pass.signature.clone(),
                    pathset: candidate.pathset.clone(),
                    content: candidate.content.clone(),
                    hash: hash.to_owned(),
                });
                return Ok(p.clone());
            }
        }
        Err("recorded proof unavailable".into())
    }

    // A command with no usable candidate rules out the whole search. A
    // producer mismatch only rules out this particular run.
    fn has_producer(&mut self, leg: &Leg, job: &PastJob) -> Result<bool, String> {
        let Some(client) = self.managed.as_ref() else {
            return Ok(true);
        };
        let run_id = job.run_id.to_string();
        for key in &leg.commands {
            if Instant::now() >= self.deadline {
                return Err("budget exhausted".into());
            }
            if self.candidate_failures.blocks(key) {
                return Err("hosted pass service unavailable".into());
            }
            if !self.managed_candidates.contains_key(key) {
                let candidates = client
                    .candidates(key, Some(self.deadline))
                    .map_err(|error| {
                        self.candidate_failures.record(key, &error);
                        if Instant::now() >= self.deadline {
                            "budget exhausted"
                        } else {
                            "hosted pass service unavailable"
                        }
                    })?;
                self.managed_candidates.insert(key.clone(), candidates);
            }
            let candidates = &self.managed_candidates[key];
            let mut usable = false;
            let found = candidates.iter().any(|candidate| {
                if candidate.pass.contested_by.is_some()
                    || candidates.iter().any(|other| {
                        other.pass.signature == candidate.pass.signature
                            && other.pass.contested_by.is_some()
                    })
                {
                    return false;
                }
                usable = true;
                candidate
                    .evidence_for(&run_id, job.attempt)
                    .next()
                    .is_some()
            });
            if !usable {
                return Err("no candidate: no usable hosted pass".into());
            }
            if !found {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn check(&mut self, id: &str, leg: &Leg) -> Result<Proven, String> {
        if self.github.exhausted() {
            return Err("GitHub request budget exhausted".into());
        }
        let mut jobs = self
            .history
            .iter()
            .filter(|job| job.name == leg.name)
            .peekable();
        let mut later = Vec::new();
        let mut pending = Vec::new();
        let mut reason = "no matching recording".to_owned();
        while let Some(job) = jobs.next() {
            if Instant::now() >= self.deadline {
                return Err("budget exhausted".into());
            }
            // Rows in each attempt are contiguous. Never look past a proven
            // recording to an older collision, even for the same job name.
            if jobs.peek().is_some_and(|next| next.run_id == job.run_id) {
                return Err("Ambiguous GitHub job names".into());
            }
            if reason == "no matching recording" {
                reason = "no candidate: no successful prior job".into();
            }
            if job.inert {
                continue;
            }
            pending.push(job);
            if !job.success {
                continue;
            }
            if leg
                .steps
                .iter()
                .any(|name| job.steps.iter().filter(|n| *n == name).count() != 1)
            {
                reason = "primary step missing or ambiguous".into();
                continue;
            }
            // PRs need the service first. Push and queue commits can still
            // rule out incompatible workflows before a network lookup.
            if job.pr_head.is_some() && !self.has_producer(leg, job)? {
                reason = "pull request checkout unattested".into();
                continue;
            }
            let source = Self::bound_job(job, &leg.commands, &self.managed_candidates);
            if source.sha.is_empty() {
                reason = "pull request checkout unattested".into();
                continue;
            }
            if !self.source_matches(id, &source) {
                if self.github.exhausted() {
                    return Err("GitHub request budget exhausted".into());
                }
                reason = if self.neutral.contains(id) {
                    "setup changed or source unavailable"
                } else {
                    "workflow changed or source unavailable"
                }
                .into();
                continue;
            }
            if job.pr_head.is_none() && !self.has_producer(leg, job)? {
                reason = "no candidate: no hosted pass from a prior run of this job".into();
                continue;
            }

            // Only a possible recording needs logs. Before accepting it, read
            // every intervening outcome, including failed or changed jobs.
            for current in pending.drain(..) {
                if Instant::now() >= self.deadline {
                    return Err("budget exhausted".into());
                }
                let log = history::job_log(self.repo, current.job_id, self.deadline, &self.github)
                    .map_err(str::to_owned)?;
                let current = Self::bound_job(current, &leg.commands, &self.managed_candidates);
                let outcomes = later_outcomes(&log, &current, id, &leg.commands)?;
                if current.job_id == job.job_id && current.run_id == job.run_id {
                    match self.check_recording(id, leg, &source, &log, &later) {
                        Ok(proven) => return Ok(proven),
                        Err(err)
                            if matches!(
                                err.as_str(),
                                "budget exhausted"
                                    | "command pass refused"
                                    | "unreadable proof"
                                    | "proof relay unavailable"
                                    | "pass-contradicted"
                                    | "later-outcome-unknown"
                            ) =>
                        {
                            return Err(err)
                        }
                        Err(err) => reason = err,
                    }
                }
                later.push((current, outcomes));
            }
        }
        Err(reason)
    }

    fn load_pass(
        &mut self,
        id: &str,
        leg: &Leg,
        job: &PastJob,
        i: usize,
        digest: &str,
        selected: &mut Vec<ManagedSelection>,
    ) -> Result<proof::Proof, String> {
        let key = &leg.commands[i];
        if self.ctx.proofs.is_refused(key).unwrap_or(true) {
            return Err("command pass refused".into());
        }
        if self.managed.is_some() {
            return self.load_managed_pass(id, leg, job, i, digest, selected);
        }
        let producer = proof::actions_source(self.repo, job.run_id, job.attempt, id, &job.sha);
        let arch =
            if leg.platform.as_deref() == Some("linux/aarch64") || leg.runner.ends_with("-arm") {
                "ARM64"
            } else {
                "X64"
            };
        let mut more = Some(false);
        loop {
            if Instant::now() >= self.deadline {
                return Err("budget exhausted".into());
            }
            let stored = self
                .ctx
                .proofs
                .load_checked(key)
                .map_err(|_| "unreadable proof")?;
            if let Some(p) = stored.into_iter().find(|p| p.digest() == digest) {
                let identity = p.shell_identity.as_ref().ok_or("no shell identity")?;
                if p.actions_source.as_ref() != Some(&producer)
                    || p.scope.as_deref() != Some(&self.scope)
                    || p.cwd.as_ref() != Some(&leg.directories[i])
                    || identity.matrix != leg.identities[i]
                    || !identity.matches(key, &leg.directories[i], Some(&self.scope), &p.argv)
                    || p.command_identity.is_some()
                    || p.view.is_none()
                    || self.ctx.proofs.is_refused(key).unwrap_or(true)
                {
                    return Err("command proof identity mismatch".into());
                }
                return Ok(p);
            }
            let continuation = more.take().ok_or("recorded proof unavailable")?;
            let batch = self
                .relay
                .as_ref()
                .ok_or("proof relay unavailable")?
                .find_recorded_pass(key, continuation, self.deadline, job.run_id, arch)
                .map_err(|_| "proof relay unavailable")?;
            if matches!(
                batch,
                Batch::Imported { more: true } | Batch::Miss { more: true }
            ) {
                more = Some(true);
            }
        }
    }

    fn check_recording(
        &mut self,
        id: &str,
        leg: &Leg,
        job: &PastJob,
        log: &str,
        later: &[LaterJob<'_>],
    ) -> Result<Proven, String> {
        let keys = &leg.commands;
        let steps = receipts(job, id, keys, log, leg.digest.as_deref()).ok_or_else(|| {
            if leg.digest.is_some() {
                "leg value changed"
            } else {
                "no exact recorded step receipts"
            }
            .to_owned()
        })?;
        let mut created = u64::MAX;
        let mut durations = Vec::with_capacity(steps.len());
        let mut signatures = Vec::with_capacity(steps.len());
        let mut passes = Vec::with_capacity(steps.len());
        let mut managed_selected = Vec::new();
        for (i, step) in steps.iter().enumerate() {
            let p = self.load_pass(id, leg, job, i, &step.proof, &mut managed_selected)?;
            let signature = p.signature(&step.key);
            created = created.min(p.created);
            durations.push(p.duration_ms);
            signatures.push(signature);
            passes.push(p);
        }
        let spec = JobSpec {
            workflow: self.workflow.name.clone(),
            path: self.workflow.path.clone(),
            job: id.to_owned(),
            leg: leg.dimension.clone(),
            key: Some(leg.key.clone()),
            runs_on: json!(match leg.platform.as_deref() {
                Some("linux/aarch64") => "ubuntu-24.04-arm",
                Some("linux/x86_64") => "ubuntu-latest",
                _ => &leg.runner,
            }),
            needs: Vec::new(),
            if_text: None,
            steps: keys
                .iter()
                .enumerate()
                .map(|(i, key)| StepSpec::Traced {
                    index: i + 1,
                    key: key.clone(),
                    max_age: leg.max_ages[i],
                    ignore: leg.ignores[i].clone(),
                })
                .collect(),
            blocked: None,
            actions: Vec::new(),
            images: Vec::new(),
        };
        let source = VerifiedJob(JobRecord {
            created,
            started: 0,
            status: Some(RecordStatus::Passed),
            failed: None,
            actions: BTreeMap::new(),
            commit: Some(job.sha.clone()),
            host: BTreeMap::new(),
            event_path: self.ctx.event_path.clone(),
            run: Some(format!("{}/{}", job.run_id, job.attempt)),
            steps,
            attest: None,
            workflow_ref: None,
            job_workflow_ref: None,
        });
        let verdict = eval::with_job_log(&spec, &mut self.ctx, &source);
        if !verdict.skip {
            return Err(serde_json::to_value(verdict.code)
                .unwrap_or_default()
                .as_str()
                .unwrap_or("proof refused")
                .to_owned());
        }
        if self.managed.is_none() && std::env::var("STOOP_PASS_MODE").as_deref() == Ok("on") {
            let client =
                crate::pass::Client::configured().ok_or("hosted pass service unavailable")?;
            for (i, key) in keys.iter().enumerate() {
                if !self.managed_candidates.contains_key(key) {
                    let candidates = client
                        .candidates(key, Some(self.deadline))
                        .map_err(|_| "hosted pass service unavailable")?;
                    self.managed_candidates.insert(key.clone(), candidates);
                }
                let found = self.managed_candidates[key].iter().any(|candidate| {
                    candidate.pass.signature == signatures[i]
                        && candidate.pass.contested_by.is_none()
                });
                if !found
                    || self.managed_candidates[key].iter().any(|candidate| {
                        candidate.pass.signature == signatures[i]
                            && candidate.pass.contested_by.is_some()
                    })
                {
                    return Err("hosted pass unavailable or contested".into());
                }
            }
        }
        let mut later_managed = Vec::new();
        for (newer, outcomes) in later {
            for (i, key) in keys.iter().enumerate() {
                for outcome in outcomes.get(key).into_iter().flatten() {
                    match outcome {
                        LaterOutcome::Unknown | LaterOutcome::Unbound => {
                            return Err("later-outcome-unknown".into())
                        }
                        LaterOutcome::Failed(signature) => {
                            let changed = signature != &signatures[i]
                                && self.changed_tracked_input(id, newer, &passes[i]);
                            if let Some(reason) = failure_block(signature, &signatures[i], changed)
                            {
                                return Err(reason.into());
                            }
                        }
                        LaterOutcome::Passed(digest) => {
                            if self
                                .load_pass(id, leg, newer, i, digest, &mut later_managed)
                                .is_err()
                            {
                                return Err("later-outcome-unknown".into());
                            }
                        }
                        LaterOutcome::Skipped => {}
                    }
                }
            }
        }
        if Instant::now() >= self.deadline {
            return Err("budget exhausted".into());
        }
        Ok(Proven {
            url: job.url.clone(),
            durations,
            managed: managed_selected,
            later_managed,
        })
    }

    // Read the service only after every job's input and later-outcome checks.
    fn revalidate_managed(
        &mut self,
        proven: &Proven,
        refreshed: &mut BTreeMap<String, Result<Vec<crate::pass::Candidate>, String>>,
    ) -> Result<(), String> {
        let client = self
            .managed
            .as_ref()
            .ok_or("hosted pass service unavailable")?;
        for selection in proven.managed.iter().chain(&proven.later_managed) {
            let key = &selection.key;
            if self.candidate_failures.blocks(key) {
                return Err("hosted pass service unavailable".into());
            }
            let candidates = refreshed
                .entry(key.clone())
                .or_insert_with(|| {
                    client
                        .candidates(key, Some(self.deadline))
                        .map_err(|error| {
                            self.candidate_failures.record(key, &error);
                            "hosted pass service unavailable".to_owned()
                        })
                })
                .as_ref()
                .map_err(Clone::clone)?;
            if let Some(checkout) = &selection.checkout {
                if checked_merge(
                    candidates,
                    &selection.run_id,
                    selection.attempt,
                    &checkout.job_id,
                ) != Some(checkout.sha.as_str())
                {
                    return Err("pull request checkout unattested".into());
                }
            }
            if !candidates.iter().any(|candidate| {
                candidate.pass.signature == selection.signature
                    && candidate.pathset == selection.pathset
                    && candidate.content == selection.content
                    && candidate.pass.contested_by.is_none()
                    && candidate
                        .evidence_for(&selection.run_id, selection.attempt)
                        .any(|(found, checkout)| {
                            found == selection.hash && checkout == selection.checkout.as_ref()
                        })
            }) || candidates.iter().any(|candidate| {
                candidate.pass.signature == selection.signature
                    && candidate.pass.contested_by.is_some()
            }) {
                return Err("hosted pass unavailable or contested".into());
            }
        }
        if Instant::now() >= self.deadline {
            return Err("budget exhausted".into());
        }
        Ok(())
    }

    // A content-hashed regular-file read from the verified pass must differ
    // at the failed checkout. An unequal failure signature alone proves nothing.
    fn changed_tracked_input(&mut self, id: &str, job: &PastJob, pass: &proof::Proof) -> bool {
        if job.sha.is_empty()
            || !same_workflow(&self.workflow.path, self.ctx.tree.commit(), &job.sha)
        {
            return false;
        }
        if self.neutral.contains(id) {
            let Some(current) = self.current_setup.as_deref() else {
                return false;
            };
            if setup_tree(&job.sha, self.setup_inputs).as_deref() != Some(current) {
                return false;
            }
        }
        let Ok(mut failed) = GitTree::load(self.ctx.tree.root(), &job.sha) else {
            return false;
        };
        for input in &pass.inputs {
            let Some(expected) = input
                .id
                .strip_prefix("f:")
                .or_else(|| input.id.strip_prefix("x:"))
            else {
                continue;
            };
            if !hex(expected, 64)
                || !eval::valid_path(&input.path)
                || self.ctx.tree.conversion_local(&input.path).ok() != Some(None)
                || failed.conversion_local(&input.path).ok() != Some(None)
            {
                continue;
            }
            let Some(crate::gittree::Entry::Blob { oid, .. }) = failed.entry(&input.path) else {
                continue;
            };
            let oid = oid.clone();
            let Ok(bytes) = failed.blob_bounded(&oid, 1024 * 1024) else {
                continue;
            };
            if blake3::hash(&bytes).to_hex().as_str() != expected {
                return true;
            }
        }
        false
    }
}

struct Plan {
    report: Value,
    outputs: String,
    summary: String,
    log: Vec<Value>,
    used: BTreeSet<(String, String, String)>,
}

// Keep the original literal universe unless at least one leg has a positive
// decision. GitHub evaluates the job condition before evaluating its matrix.
fn select(entries: &[Entry], mut check: impl FnMut(&str, &Leg) -> Result<Proven, String>) -> Plan {
    let mut jobs = Vec::new();
    let mut logs = Vec::new();
    let mut used = BTreeSet::new();
    let mut skip = String::from(",");
    let mut outputs = String::new();
    let mut summary = String::from("### Stoop job plan\n\n");
    let mut potential_ms = Some(0_u64);
    let mut planned_commands = 0;
    for job in entries {
        let mut run = Vec::new();
        let mut rows = Vec::new();
        for leg in &job.legs {
            let mut result = match (&job.reason, &leg.unresolved) {
                (Some(reason), _) | (_, Some(reason)) => Err(reason.clone()),
                _ if !job.gated => Err("not gated".into()),
                _ => check(&job.id, leg),
            };
            let omit = match &mut result {
                Ok(pass) if job.gated => {
                    for selected in pass.managed.drain(..) {
                        used.insert((selected.key, selected.signature, selected.hash));
                    }
                    true
                }
                _ => {
                    run.push(&leg.value);
                    false
                }
            };
            let action = if omit { "skip" } else { "run" };
            let reason = result.as_ref().err().map_or("proved", String::as_str);
            let source = result.as_ref().ok().map(|pass| pass.url.as_str());
            let measurements = if let Ok(pass) = &result {
                let total = pass
                    .durations
                    .iter()
                    .try_fold(0_u64, |sum, ms| sum.checked_add((*ms)?));
                planned_commands += leg.commands.len();
                potential_ms = potential_ms.and_then(|sum| sum.checked_add(total?));
                let recorded = total
                    .map(|ms| format!(", recorded {}", crate::metrics::format::fmt_duration(ms)))
                    .unwrap_or_default();
                summary.push_str(&format!(
                    "* `{}` `{}`: skip, [original job log]({}){recorded}\n",
                    job.id, leg.key, pass.url
                ));
                // The log is evidence for the final report, not an addition
                // to the bounded matrix and required-check job outputs.
                Some(
                    leg.commands
                        .iter()
                        .zip(&pass.durations)
                        .map(|(key, ms)| json!({"key":key,"ms":ms}))
                        .collect::<Vec<_>>(),
                )
            } else {
                summary.push_str(&format!(
                    "* `{}` `{}`: run ({})\n",
                    job.id,
                    leg.key,
                    crate::plan::output::escape(reason)
                ));
                None
            };
            rows.push(json!({"name":leg.name,"key":leg.key,"digest":leg.digest,"commands":leg.commands,"decision":action,"would_skip":result.is_ok(),"reason":reason,"log":source}));
            let runner_class = model::runner_labels(&leg.runner)
                .and_then(|labels| crate::report::price::classify(&labels, None, false));
            logs.push(json!({"what_if":false,"entry":{"job":job.id,"name":leg.name,"key":leg.key,"decision":action,"would_skip":result.is_ok(),"reason":reason,"log":source,"commands":measurements,"runner_class":runner_class}}));
        }
        let mut emitted = None;
        if job.gated && !job.legs.is_empty() {
            if run.is_empty() {
                skip.push_str(&job.id);
                skip.push(',');
            } else if job.matrix.is_some()
                && (job.transport == "dynamic" || run.len() < job.legs.len())
            {
                let matrix = json!({"include":run}).to_string();
                emitted = Some(model::emitted_digest(&matrix));
                outputs.push_str(&format!("matrix-{}={matrix}\n", job.id));
            }
        }
        if job.legs.is_empty() {
            summary.push_str(&format!("* `{}`: run (not statically plannable)\n", job.id));
        }
        let digests: Option<Vec<String>> = job.legs.iter().map(|l| l.digest.clone()).collect();
        let universe = if job.transport == "dynamic" {
            digests.map(|d| model::universe_digest(&d))
        } else {
            None
        };
        jobs.push(json!({"id":job.id,"gated":job.gated,"transport":job.transport,"transport_ready":job.gated,"reason":job.reason,"universe_digest":universe,"emitted_digest":emitted,"legs":rows}));
    }
    outputs.push_str(&format!("skip={skip}\n"));
    if planned_commands > 0 {
        let estimate = potential_ms
            .map(crate::metrics::format::fmt_duration)
            .unwrap_or_else(|| "unknown (missing recorded durations)".into());
        summary.push_str(&format!(
            "\nPlanned savings: **{estimate}** across {planned_commands} commands. The final CI report checks which commands actually ran before counting savings.\n"
        ));
    }
    Plan {
        report: json!({"schema":"stoop.ci.plan/2", "what_if":false, "skip":skip, "jobs":jobs}),
        outputs,
        summary,
        log: logs,
        used,
    }
}

// Preserve per-scope Action overrides. A nontrivial mode can change which
// checks are forced or observed, so the runner must make that decision.
fn mode_allows_planning(bound: bool, mode: Result<String, std::env::VarError>) -> bool {
    match mode {
        Ok(value) => matches!(value.trim(), "" | "on"),
        Err(std::env::VarError::NotPresent) => !bound,
        Err(std::env::VarError::NotUnicode(_)) => false,
    }
}

fn execute(o: &Options) -> Result<Plan, String> {
    let repo = run::env_str("GITHUB_REPOSITORY").unwrap_or_default();
    let running = workflow_path(&repo);
    let path = o
        .workflow
        .as_ref()
        .or(running.as_ref())
        .filter(|s| valid_path(s))
        .ok_or("a .github/workflows path is required")?;
    let text = fs::read_to_string(path).map_err(|_| "cannot read workflow")?;
    super::edit::validate_yaml(&text)?;
    let workflow = workflow::parse(path, &text)?;
    let root = std::env::current_dir().map_err(|_| "working directory unavailable")?;
    let dir = run::env_str("STOOP_STORE").map(PathBuf::from);
    let scope = dir.as_deref().and_then(|d| run::shared_scope(&root, d));
    let entries = model::planning_inventory(
        &workflow,
        &o.plan,
        &o.matrices,
        scope.as_deref(),
        &o.runners,
        &o.neutral,
    )?;
    let run_all = |reason: &str| select(&entries, |_, _| Err(reason.to_owned()));
    let result = (|| -> Result<Plan, String> {
        let mode_bound = workflow.root["jobs"][&o.plan]["steps"]
            .as_array()
            .is_some_and(|steps| {
                steps.iter().any(|step| {
                    step["id"] == "plan"
                        && step["env"]["STOOP_PLANNER_MODE"] == "${{ vars.STOOP_MODE }}"
                })
            });
        if !mode_allows_planning(mode_bound, std::env::var("STOOP_PLANNER_MODE")) {
            return Ok(run_all("runner mode override"));
        }
        if ["STOOP_FULL", "STOOP_OFF", "STOOP_SHADOW"]
            .iter()
            .any(|k| run::env_switch(k, true))
            || run::env_str("GITHUB_EVENT_NAME").as_deref() == Some("schedule")
        {
            return Ok(run_all("full run"));
        }
        if !run::env_switch("GITHUB_ACTIONS", true)
            || running.as_ref() != Some(path)
            || run::env_str("GITHUB_JOB").as_deref() != Some(&o.plan)
            || run::env_str("GITHUB_SERVER_URL").as_deref() != Some("https://github.com")
            || !wired(&workflow, &entries, &o.plan, &o.argv)
        {
            return Ok(run_all("not the running planner workflow"));
        }
        let sealed = run::env_str("STOOP_PASS_SEALED").as_deref() == Some("1");
        let managed = (sealed && run::env_str("STOOP_PASS_MODE").as_deref() == Some("on"))
            .then(crate::pass::Client::configured)
            .flatten();
        let relay = if sealed { None } else { Client::peer() };
        if (sealed && managed.is_none()) || (!sealed && relay.is_none()) {
            return Ok(run_all("pass relay unavailable"));
        }
        let mut tree =
            GitTree::load(&root, "HEAD").map_err(|_| "committed checkout unavailable")?;
        let sha = tree.commit();
        if run::env_str("GITHUB_SHA").as_deref() != Some(sha)
            || run::env_str("GITHUB_WORKFLOW_SHA").as_deref() != Some(sha)
        {
            return Ok(run_all("checkout differs from workflow revision"));
        }
        let committed = Command::new("git")
            .args(["--no-replace-objects", "show", &format!("{sha}:{path}")])
            .output()
            .map_err(|_| "cannot read committed workflow")?;
        if !committed.status.success() || committed.stdout != text.as_bytes() {
            return Ok(run_all("uncommitted workflow"));
        }
        let dir = dir.ok_or("missing Action proof store")?;
        let scope = scope.ok_or("missing repository scope")?;
        let current = run::env_str("GITHUB_RUN_ID")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|id| *id > 0)
            .ok_or("invalid run id")?;
        let _attempt = run::env_str("GITHUB_RUN_ATTEMPT")
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|attempt| *attempt > 0)
            .ok_or("invalid run attempt")?;
        let deadline = Instant::now() + Duration::from_secs(o.budget);
        let github = history::Budget::new(managed.is_some(), deadline)?;
        let history = match history::recent(&repo, path, current, o.max_age, deadline, &github) {
            Ok(history) => history,
            Err(reason) => return Ok(run_all(&reason)),
        };
        let gh = GhCtx::from_env()?;
        let proofs = Store::new(dir.clone());
        let jobs = JobStore::new(dir);
        let current_setup = setup_tree(sha, &o.setup_inputs);
        let ctx = PlanCtx {
            tree: &mut tree,
            proofs: &proofs,
            jobs: &jobs,
            check: &Unverified,
            now: proof::now(),
            max_age: o.max_age,
            github_vars: gh.verified_vars(&o.plan),
            salt: run::env_salt(),
            event_path: run::env_str("GITHUB_EVENT_PATH"),
            event: gh.event_id(),
            explain: false,
            prefilter: Prefilter::On,
        };
        let mut sources = Sources {
            repo: &repo,
            workflow: &workflow,
            history: &history,
            relay,
            managed,
            managed_candidates: BTreeMap::new(),
            candidate_failures: CandidateFailures::default(),
            github,
            managed_blobs: BTreeMap::new(),
            source_matches: BTreeMap::new(),
            scope,
            deadline,
            neutral: &o.neutral,
            setup_inputs: &o.setup_inputs,
            current_setup,
            ctx,
        };
        if sources.managed.is_none() {
            return Ok(select(&entries, |id, leg| sources.check(id, leg)));
        }
        let mut decisions = Vec::new();
        for job in &entries {
            for leg in &job.legs {
                if job.reason.is_none() && leg.unresolved.is_none() && job.gated {
                    decisions.push(sources.check(&job.id, leg));
                }
            }
        }
        let mut refreshed = BTreeMap::new();
        for decision in &mut decisions {
            if let Ok(proven) = decision {
                if let Err(reason) = sources.revalidate_managed(proven, &mut refreshed) {
                    *decision = Err(reason);
                }
            }
        }
        let mut decisions = decisions.into_iter();
        Ok(select(&entries, |_, _| {
            decisions.next().expect("one decision per eligible leg")
        }))
    })();
    let mut plan = result.unwrap_or_else(|reason| run_all(&reason));
    plan.report["repository"] = json!(repo);
    plan.report["workflow"] = json!(path);
    plan.report["sha"] = json!(run::env_str("GITHUB_SHA"));
    plan.report["run_id"] =
        json!(run::env_str("GITHUB_RUN_ID").and_then(|s| s.parse::<u64>().ok()));
    plan.report["run_attempt"] =
        json!(run::env_str("GITHUB_RUN_ATTEMPT").and_then(|s| s.parse::<u64>().ok()));
    plan.report["plan_job"] = json!(o.plan);
    Ok(plan)
}

fn append(name: &str, text: &str) -> Result<(), String> {
    let dest = std::env::var_os(name).ok_or_else(|| format!("missing {name}"))?;
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dest)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|_| format!("cannot write {name}"))
}

fn publish(o: &Options, plan: &Plan) -> Result<(), String> {
    if let Some(path) = &o.output {
        let bytes = serde_json::to_vec_pretty(&plan.report).map_err(|_| "cannot serialize plan")?;
        fs::write(path, bytes).map_err(|_| "cannot write plan")?;
    }
    let mut report = plan.report.clone();
    if let Some(jobs) = report["jobs"].as_array_mut() {
        for job in jobs {
            if let Some(legs) = job["legs"].as_array_mut() {
                for leg in legs {
                    if let Some(obj) = leg.as_object_mut() {
                        obj.remove("commands");
                    }
                }
            }
        }
    }
    match o.format.as_str() {
        "json" => println!("{report}"),
        "github" => {
            let output = format!("{}report={}\n", plan.outputs, report);
            if output.len() > MAX_OUTPUT || plan.summary.len() > 1024 * 1024 {
                return Err("plan exceeds GitHub output budget".into());
            }
            append("GITHUB_STEP_SUMMARY", &plan.summary)?;
            append("GITHUB_OUTPUT", &output)?;
            for entry in &plan.log {
                let safe = entry
                    .to_string()
                    .replace("##[", "#\\u0023[")
                    .replace("::", "\\u003a\\u003a");
                eprintln!("stoop: ci-plan-v1 {safe}");
            }
        }
        _ => print!("{}", plan.summary),
    }
    Ok(())
}

pub(crate) fn cmd(args: &[OsString]) -> i32 {
    if args.iter().any(|s| s == "--help" || s == "-h") {
        println!("{HELP}");
        return 0;
    }
    let o = match options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("stoop plan --ci: {}", run::safe(&e));
            return if args.iter().any(|arg| arg == "--matrix") {
                1
            } else {
                2
            };
        }
    };
    let use_deadline = Instant::now() + Duration::from_secs(o.budget);
    let plan = match execute(&o) {
        Ok(plan) => plan,
        Err(message) => {
            eprintln!("stoop plan --ci: {}; no plan emitted", run::safe(&message));
            return 1;
        }
    };
    // A failed write may have emitted only part of a matrix. Consumers
    // ignore *all* outputs when the producer didn't finish successfully.
    if let Err(message) = publish(&o, &plan) {
        eprintln!("stoop plan --ci: {}", run::safe(&message));
        return 1;
    }
    // Only a committed GitHub omission used a pass. Spend at most the
    // remaining planning budget on best-effort local relay notifications.
    if o.format != "github" || plan.used.is_empty() {
        return 0;
    }
    if let Some(client) = crate::pass::Client::configured() {
        for (key, signature, hash) in plan.used {
            if Instant::now() >= use_deadline {
                break;
            }
            let _ = client.record_use(&key, &signature, &hash);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stepkey;
    use std::collections::BTreeSet;

    #[test]
    fn removed_what_if_option_is_rejected() {
        assert!(options(&[OsString::from("--what-if")]).is_err());
    }

    #[test]
    fn mode_overrides_never_hide_a_runner_decision() {
        use std::env::VarError::NotPresent;
        assert!(mode_allows_planning(false, Err(NotPresent)));
        assert!(!mode_allows_planning(true, Err(NotPresent)));
        for mode in ["", "on"] {
            assert!(mode_allows_planning(true, Ok(mode.into())));
        }
        for mode in ["off", "shadow", "on, lint=shadow", "invalid"] {
            assert!(!mode_allows_planning(true, Ok(mode.into())));
        }
    }

    fn inventory() -> Vec<Entry> {
        let text = r#"name: CI
on: push
jobs:
  test:
    name: Part ${{ matrix.n }}
    runs-on: ubuntu-24.04
    strategy:
      matrix:
        n: [1, 2, 3, 4, 5]
    env:
      SHARD: ${{ matrix.n }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Check
        run: cargo test
"#;
        let plan = "stoop-plan";
        let w = workflow::parse(".github/workflows/ci.yml", text).unwrap();
        let declared = ["SHARD".to_owned()];
        let optional = BTreeSet::from(["test".to_owned()]);
        let before =
            model::inventory_with(&w, plan, &declared, &BTreeMap::new(), None, &optional).unwrap();
        let rendered = super::super::edit::render(
            &w.path,
            text,
            &before,
            &super::super::edit::Config {
                plan,
                runner: "ubuntu-latest",
                pin: &"a".repeat(40),
                version: None,
                identity_env: &declared,
                supplied: &BTreeMap::new(),
                managed: false,
            },
        )
        .unwrap();
        let w = workflow::parse(&w.path, &rendered).unwrap();
        let entries =
            model::inventory_with(&w, plan, &[], &BTreeMap::new(), None, &BTreeSet::new()).unwrap();
        assert!(wired(
            &w,
            &entries,
            plan,
            &["--format".into(), "github".into()]
        ));
        assert_eq!(entries[0].legs.len(), 5);
        assert_eq!(
            entries[0]
                .legs
                .iter()
                .map(|l| &l.commands[0])
                .collect::<BTreeSet<_>>()
                .len(),
            5
        );
        for (i, leg) in entries[0].legs.iter().enumerate() {
            let n = (i + 1).to_string();
            let id = stepkey::identity_matrix(
                Some(&format!("{{\"n\":{n}}}")),
                &BTreeMap::from([("SHARD".to_owned(), Some(n))]),
            )
            .unwrap();
            assert_eq!(
                leg.commands[0],
                stepkey::sh_key(b"cargo test", "", &[], id.as_deref())
            );
            assert_eq!(leg.commands, before[0].legs[i].commands);
        }
        entries
    }

    fn timed(url: &str, leg: &Leg) -> Proven {
        Proven {
            url: url.to_owned(),
            durations: vec![Some(1_200); leg.commands.len()],
            managed: Vec::new(),
            later_managed: Vec::new(),
        }
    }

    #[test]
    fn planner_timing_is_provisional_and_only_comes_from_the_matched_pass() {
        let mut entries = inventory();
        entries[0].legs[0].commands.push("sh-second".into());
        let url = "https://github.com/example/project/actions/runs/10/job/20";
        let evidence = |_: &str, leg: &Leg| {
            if leg.value["n"] == 1 {
                Ok(Proven {
                    url: url.into(),
                    durations: vec![Some(0), None],
                    managed: Vec::new(),
                    later_managed: Vec::new(),
                })
            } else {
                Err("budget exhausted".into())
            }
        };
        let active = select(&entries, evidence);
        assert_eq!(
            active.log[0]["entry"]["commands"],
            json!([
                {"key": entries[0].legs[0].commands[0], "ms":0},
                {"key":"sh-second","ms":null}
            ])
        );
        assert!(active.log[1]["entry"]["commands"].is_null());
        assert!(active
            .summary
            .contains("unknown (missing recorded durations)"));
        assert!(!active.summary.contains(", recorded "));
        assert!(!active.outputs.contains("\"ms\""));
        assert_eq!(active.log[0]["entry"]["decision"], "skip");
        assert_eq!(active.log[0]["entry"]["runner_class"], "github-linux-x64");
        assert!(active.log[0]["entry"].get("runs_on").is_none());
        assert_eq!(active.report["what_if"], false);
        assert_eq!(active.log[0]["what_if"], false);
    }

    #[test]
    fn a_partial_plan_preserves_only_unproven_legs_and_links_each_proof() {
        let entries = inventory();
        let url = "https://github.com/example/project/actions/runs/10/job/20";
        let partial = select(&entries, |_, leg| {
            if leg.value["n"] == 2 || leg.value["n"] == 4 {
                Err("original log unavailable".into())
            } else {
                Ok(timed(url, leg))
            }
        });
        assert_eq!(
            partial.outputs,
            "matrix-test={\"include\":[{\"n\":2},{\"n\":4}]}\nskip=,\n"
        );
        assert_eq!(partial.summary.matches(url).count(), 3);
        assert!(partial
            .summary
            .contains("Planned savings: **3s** across 3 commands"));
        assert_eq!(partial.log[0]["entry"]["commands"][0]["ms"], 1200);
        assert_eq!(partial.report["jobs"][0]["legs"][1]["decision"], "run");
        assert_eq!(partial.report["jobs"][0]["legs"][0]["log"], url);
        let all = select(&entries, |_, leg| Ok(timed(url, leg)));
        assert_eq!(all.outputs, "skip=,test,\n");
        let none = select(&entries, |_, _| Err("inputs changed".into()));
        assert_eq!(none.outputs, "skip=,\n");
        assert!(!none.summary.contains(url));
    }

    #[test]
    fn candidate_refusals_are_per_command_except_explicit_throttles() {
        let mut failures = CandidateFailures::default();
        for code in ["too_large", "unavailable", "invalid"] {
            failures.record(
                "busy",
                &crate::pass::CallError {
                    code: code.into(),
                    message: String::new(),
                },
            );
            assert!(failures.blocks("busy"));
            assert!(!failures.blocks("independent"));
        }
        failures.record(
            "third",
            &crate::pass::CallError {
                code: "rate_limited".into(),
                message: String::new(),
            },
        );
        assert!(failures.blocks("independent"));
    }

    #[test]
    fn pr_checkout_requires_agreement_for_the_exact_attempt_and_check() {
        let row = |sha: &str, job_id: &str| {
            serde_json::from_value::<crate::pass::Candidate>(json!({
                "signature": format!("s-{}", "1".repeat(64)),
                "origin": {"run_id":"10", "run_attempt":1},
                "proof_hash": "2".repeat(64),
                "contested_by": null,
                "pathset": {"id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)},
                "content": format!("c-{}", "4".repeat(64)),
                "pr_checkout":{"sha":sha,"job_id":job_id}
            }))
            .unwrap()
        };
        let merge = "a".repeat(40);
        let other = "b".repeat(40);
        let mut rows = vec![row(&merge, "20"), row(&other, "21")];
        let job = PastJob {
            run_id: 10,
            attempt: 1,
            job_id: 20,
            sha: String::new(),
            pr_head: Some("c".repeat(40)),
            name: "mixed".into(),
            url: String::new(),
            success: true,
            inert: false,
            steps: Vec::new(),
        };
        let keys = ["sh-first".to_owned(), "sh-cached".to_owned()];
        let mut index = BTreeMap::from([(keys[0].clone(), rows.clone())]);
        let bound = Sources::bound_job(&job, &keys, &index);
        let digest = format!("p-{}", "d".repeat(32));
        let log = format!(
            "2026-01-01T00:00:00Z {PREFIX}test {merge} sh-first {digest}\n2026-01-01T00:00:01Z stoop: skip sh-cached: unchanged\n"
        );
        let outcomes = later_outcomes(&log, &bound, "test", &keys).unwrap();
        assert_eq!(outcomes["sh-first"], [LaterOutcome::Passed(digest)]);
        assert_eq!(outcomes["sh-cached"], [LaterOutcome::Skipped]);
        assert!(receipts(&bound, "test", &keys, &log, None).is_none());
        index.insert(keys[1].clone(), vec![row(&other, "20")]);
        assert!(Sources::bound_job(&job, &keys, &index).sha.is_empty());
        assert_eq!(checked_merge(&rows, "10", 1, "20"), Some(merge.as_str()));
        assert_eq!(checked_merge(&rows, "10", 2, "20"), None);
        assert_eq!(checked_merge(&rows, "11", 1, "20"), None);
        rows.push(row(&other, "20"));
        assert_eq!(checked_merge(&rows, "10", 1, "20"), None);
        rows.pop();
        rows[0].pass.contested_by = Some(rows[1].pass.origin.clone());
        assert_eq!(checked_merge(&rows, "10", 1, "20"), None);
    }

    #[test]
    fn later_failures_are_scoped_to_the_command_and_signature() {
        let job = PastJob {
            run_id: 11,
            attempt: 1,
            job_id: 21,
            pr_head: None,
            sha: "a".repeat(40),
            name: "test".into(),
            url: String::new(),
            success: false,
            inert: false,
            steps: Vec::new(),
        };
        let key = format!("sh-{}", "1".repeat(20));
        let other = format!("sh-{}", "2".repeat(20));
        let signature = format!("s-{}", "a".repeat(64));
        let different = format!("s-{}", "b".repeat(64));
        let line = |s: &str| format!("2026-01-01T00:00:00Z {s}\n");
        let fail = |k: &str, s: &str| {
            format!("stoop: ci-fail-v1 {{\"key\":\"{k}\",\"signature\":\"{s}\"}}")
        };
        let keys = vec![key.clone()];
        let outcomes = later_outcomes(
            &(line(&format!("stoop: run {key}: no pass")) + &line(&fail(&key, &signature))),
            &job,
            "test",
            &keys,
        )
        .unwrap();
        assert_eq!(
            outcomes[&key],
            vec![LaterOutcome::Failed(signature.clone())]
        );
        assert_eq!(
            failure_block(&signature, &signature, false),
            Some("pass-contradicted")
        );
        assert_eq!(
            failure_block(&signature, &different, false),
            Some("later-outcome-unknown")
        );
        assert_eq!(failure_block(&signature, &different, true), None);
        let outcomes =
            later_outcomes(&line(&fail(&other, &signature)), &job, "test", &keys).unwrap();
        assert!(outcomes.is_empty());
        let outcomes = later_outcomes(
            &line(&format!("stoop: run {key}: no pass")),
            &job,
            "test",
            &keys,
        )
        .unwrap();
        assert_eq!(outcomes[&key], vec![LaterOutcome::Unknown]);
        let retried = line(&fail(&key, &signature)) + &line(&format!("stoop: run {key}: retry"));
        let outcomes = later_outcomes(&retried, &job, "test", &keys).unwrap();
        assert_eq!(
            outcomes[&key],
            vec![
                LaterOutcome::Failed(signature.clone()),
                LaterOutcome::Unknown
            ]
        );
        assert!(later_outcomes(&line(&fail(&key, "invalid")), &job, "test", &keys).is_err());
    }

    #[test]
    fn receipt_set_binds_each_command_in_order_to_the_prior_checkout() {
        let job = PastJob {
            run_id: 10,
            attempt: 1,
            job_id: 20,
            pr_head: None,
            sha: "a".repeat(40),
            name: "Check".into(),
            url: String::new(),
            success: true,
            inert: false,
            steps: vec!["test".into()],
        };
        let keys = vec!["sh-one".into(), "sh-two".into()];
        let receipt = |key: &str| {
            format!(
                "2026-01-01T00:00:00.000Z {PREFIX}test {} {key} p-{}\n",
                job.sha,
                "b".repeat(32)
            )
        };
        let log = receipt("sh-one") + &receipt("sh-two");
        assert!(receipts(&job, "test", &keys, &log, None).is_some());
        for bad in [
            String::new(),
            receipt("sh-one"),
            receipt("sh-two") + &receipt("sh-one"),
            log.replace("sh-two", "sh-one"),
            log.replace(&job.sha, &"c".repeat(40)),
            log.clone() + &log,
        ] {
            assert!(receipts(&job, "test", &keys, &bad, None).is_none());
        }
        assert!(receipts(&job, "lint", &keys, &log, None).is_none());

        let digest = model::leg_digest(&json!({"leg":{"id":"one","flags":["a"]}}));
        let v2 = log
            .replace(PREFIX, PREFIX_V2)
            .lines()
            .map(|line| format!("{line} {digest}\n"))
            .collect::<String>();
        assert!(receipts(&job, "test", &keys, &v2, Some(&digest)).is_some());
        assert!(receipts(&job, "test", &keys, &log, Some(&digest)).is_none());
        assert!(receipts(&job, "test", &keys, &v2, None).is_none());
        let changed = model::leg_digest(&json!({"leg":{"id":"one","flags":["b"]}}));
        assert!(receipts(&job, "test", &keys, &v2, Some(&changed)).is_none());
    }

    #[test]
    fn dynamic_plans_emit_full_or_partial_universe_and_per_leg_reasons() {
        let mut entries = inventory();
        let entry = &mut entries[0];
        entry.transport = "dynamic".into();
        for leg in &mut entry.legs {
            leg.digest = Some(model::leg_digest(&leg.value));
        }
        entry.legs[1].unresolved = Some("command arguments must be expanded on the runner".into());
        let url = "https://github.com/example/project/actions/runs/10/job/20";
        let partial = select(&entries, |_, leg| {
            if leg.value["n"] == 3 {
                Err("original log unavailable".into())
            } else {
                Ok(timed(url, leg))
            }
        });
        let matrix_line = partial
            .outputs
            .lines()
            .find(|s| s.starts_with("matrix-test="))
            .unwrap();
        let matrix: Value = serde_json::from_str(matrix_line.split_once('=').unwrap().1).unwrap();
        assert_eq!(matrix["include"], json!([{"n":2},{"n":3}]));
        assert_eq!(partial.report["jobs"][0]["legs"][1]["decision"], "run");
        assert_eq!(
            partial.report["jobs"][0]["legs"][2]["reason"],
            "original log unavailable"
        );
        assert_eq!(partial.report["jobs"][0]["legs"][0]["log"], url);
        assert_eq!(
            partial.report["jobs"][0]["emitted_digest"],
            model::emitted_digest(matrix_line.split_once('=').unwrap().1)
        );
        let fallback = select(&entries, |_, _| Err("history unavailable".into()));
        let matrix_line = fallback
            .outputs
            .lines()
            .find(|s| s.starts_with("matrix-test="))
            .unwrap();
        let matrix: Value = serde_json::from_str(matrix_line.split_once('=').unwrap().1).unwrap();
        assert_eq!(matrix["include"].as_array().unwrap().len(), 5);
        assert_eq!(fallback.report["skip"], ",");
        entries[0].legs[1].unresolved = None;
        let all = select(&entries, |_, leg| Ok(timed(url, leg)));
        assert_eq!(all.report["skip"], ",test,");
        assert!(!all.outputs.contains("matrix-test="));
    }
}

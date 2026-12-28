//! Actions receipts name candidate command proofs. A log is neither a pass
//! nor a substitute for checking the command's actual inputs at this commit.
use super::{
    discovery::{BatchClient, Lookup},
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
        spec::{Code, JobSpec, StepSpec, Unverified},
    },
    proof::{self, Store},
    run,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, VecDeque},
    ffi::OsString,
    fs,
    io::Write,
    path::PathBuf,
    process::Command,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

const HELP: &str = "stoop plan --ci [--workflow PATH] [--plan-job ID] [--matrix JOB=FILE]... [--runner LABEL=PLATFORM]... [--neutral-setup ID]... [--setup-input PATH]... [--budget SECS] [--max-age DUR] [--format text|json|github] [--output FILE]\nOnly a verified prior run with matching command proofs and evidence can skip. Declare tracked setup files or directories with --setup-input for jobs using --neutral-setup.";
const PREFIX: &str = "stoop: ci-pass-v1 ";
const PREFIX_V2: &str = "stoop: ci-pass-v2 ";
// This opt-in diagnostic names only files already tracked in this checkout.
// Normal planner output never exposes paths, including protected or local inputs.
fn mismatch_diagnostic(
    run: u64,
    mismatch: Option<&(usize, String, String)>,
    tracked: impl FnOnce(&str) -> bool,
) -> Option<Value> {
    let (step, path, _) = mismatch?;
    let path = (eval::valid_path(path)
        && path != "."
        && !crate::capture_guard::protected_input(path)
        && tracked(path))
    .then_some(path);
    Some(json!({ "run": run, "step": step, "input": path }))
}

fn tracked_input(path: &str) -> bool {
    Command::new("git")
        .args([
            "ls-files",
            "--error-unmatch",
            "--",
            &format!(":(literal){path}"),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}
const REUSE_PREFIX: &str = "stoop: ci-reuse-v1 ";
const FAIL_PREFIX: &str = "stoop: ci-fail-v1 ";
const MAX_OUTPUT: usize = 450 * 1024;

fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Never print the invocation, identity variables, matrix or proof body.
pub(crate) fn receipt(outcome: &run::Outcome) {
    let (proof, reused) = if let Some(proof) = &outcome.report.replayed {
        (proof, true)
    } else if let run::How::Recorded { proof } = &outcome.how {
        (proof, false)
    } else {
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
        if reused {
            let digest = matrix.as_ref().map(model::leg_digest);
            eprintln!(
                "{REUSE_PREFIX}{job} {sha} {} {proof} {}",
                outcome.key,
                digest.as_deref().unwrap_or("-")
            );
        } else if let Some(matrix) = matrix {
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
/// successful named steps, verified receipts and matching proof fingerprints.
pub(crate) struct VerifiedJob(JobRecord, pub(crate) bool);
impl VerifiedJob {
    pub(crate) fn record(&self) -> &JobRecord {
        &self.0
    }
}

// Both a source and an intervening pass must identify this exact check and
// matrix value. A different receipt cannot clear an unresolved run marker.
fn pass_receipt<'a>(
    job: &PastJob,
    id: &str,
    text: &'a str,
    leg_digest: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    let prefix = if leg_digest.is_some() {
        PREFIX_V2
    } else {
        PREFIX
    };
    let mut parts = text.strip_prefix(prefix)?.split_ascii_whitespace();
    if parts.next()? != id || parts.next()? != job.sha {
        return None;
    }
    let (key, digest) = (parts.next()?, parts.next()?);
    if !digest.strip_prefix("p-").is_some_and(|s| hex(s, 32))
        || parts.next() != leg_digest
        || parts.next().is_some()
    {
        return None;
    }
    Some((key, digest))
}

fn reuse_receipt<'a>(
    job: &PastJob,
    id: &str,
    text: &'a str,
    leg_digest: Option<&str>,
) -> Option<(&'a str, &'a str)> {
    let mut parts = text.strip_prefix(REUSE_PREFIX)?.split_ascii_whitespace();
    if parts.next()? != id || parts.next()? != job.sha {
        return None;
    }
    let (key, digest) = (parts.next()?, parts.next()?);
    if !digest.strip_prefix("p-").is_some_and(|s| hex(s, 32))
        || parts.next()? != leg_digest.unwrap_or("-")
        || parts.next().is_some()
    {
        return None;
    }
    Some((key, digest))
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
        let reused = text.starts_with(REUSE_PREFIX);
        if !reused && !text.starts_with(PREFIX_V2) && !text.starts_with(PREFIX) {
            continue;
        }
        let (key, digest) = if reused {
            reuse_receipt(job, id, text, leg_digest)?
        } else {
            pass_receipt(job, id, text, leg_digest)?
        };
        if !stamp.ends_with('Z') || !stamp.contains('T') || keys.get(steps.len())? != key {
            return None;
        }
        steps.push(StepRecord {
            key: key.to_owned(),
            proof: digest.to_owned(),
            how: if reused {
                StepHow::Skipped
            } else {
                StepHow::Ran
            },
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

// The current checkout must supply every declared path, mode and object ID.
// A setup input may be a directory; the workflow must be a regular file.
struct SourceTree<'a> {
    paths: &'a BTreeSet<String>,
    current: Option<Vec<u8>>,
}

fn current_tree(
    rev: &str,
    paths: &BTreeSet<String>,
    allow_dirs: bool,
    deadline: Instant,
) -> Option<Vec<u8>> {
    if paths.is_empty() || !hex(rev, 40) {
        return None;
    }
    let bytes = history::local_source_tree(rev, paths, deadline)?;
    let mut found = BTreeSet::new();
    for row in bytes.strip_suffix(&[0])?.split(|b| *b == 0) {
        let (entry, path) = std::str::from_utf8(row).ok()?.split_once('\t')?;
        let (kind, oid) = entry.rsplit_once(' ')?;
        if !(matches!(kind, "100644 blob" | "100755 blob") || allow_dirs && kind == "040000 tree")
            || !hex(oid, 40)
            || !paths.contains(path)
            || !found.insert(path)
        {
            return None;
        }
    }
    (found.len() == paths.len()).then_some(bytes)
}

// None permits a verified remote comparison only when historical objects
// are unreadable. A successful partial listing proves a path is missing.
fn compare_trees(
    workflow: &SourceTree<'_>,
    setup: Option<&SourceTree<'_>>,
    mut read: impl FnMut(&BTreeSet<String>) -> Option<Vec<u8>>,
) -> Option<bool> {
    let mut complete = true;
    for tree in std::iter::once(workflow).chain(setup) {
        let Some(current) = &tree.current else {
            return Some(false);
        };
        match read(tree.paths) {
            Some(earlier) if &earlier != current => return Some(false),
            None => complete = false,
            _ => {}
        }
    }
    complete.then_some(true)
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

fn eligible_legs(entries: &[Entry]) -> impl Iterator<Item = (&str, &Leg)> {
    entries
        .iter()
        .filter(|job| job.gated && job.reason.is_none())
        .flat_map(|job| {
            job.legs
                .iter()
                .filter(|leg| leg.unresolved.is_none())
                .map(move |leg| (job.id.as_str(), leg))
        })
}

// Stop opening discovery reads early. Time left after settling timely replies
// belongs to the independent, fresh check of every selected pass.
fn plan_deadlines(start: Instant, budget: Duration, managed: bool) -> (Instant, Instant) {
    let end = start + budget;
    (if managed { end - budget / 4 } else { end }, end)
}

// How often one kind of work ran in a plan, and how long it took in all. A
// count and a sum cannot name a key, a path, a job or a URL.
#[derive(Debug, Default)]
struct Tally {
    calls: u64,
    spent: Duration,
}

impl Tally {
    // The clock is a parameter so a test can drive it. A call that fails
    // still took time, so the count and the sum include it.
    fn measure<T>(&mut self, now: impl Fn() -> Instant, work: impl FnOnce() -> T) -> T {
        let start = now();
        let result = work();
        self.calls += 1;
        self.spent = self
            .spent
            .saturating_add(now().saturating_duration_since(start));
        result
    }
}

// Lookup times candidate pages. Receipt batches have their own clock.
// Overlapping proof downloads contribute their combined wall time once.
struct Timing {
    started: Instant,
    // Proof blobs downloaded from the hosted service. A blob that is already in
    // memory is not downloaded again and does not count.
    blob: Tally,
    // A history or source comparison can issue several GitHub requests.
    github: Tally,
    downloads: Vec<(Instant, Instant)>,
}

impl Timing {
    fn new(started: Instant) -> Self {
        Self {
            started,
            blob: Tally::default(),
            github: Tally::default(),
            downloads: Vec::new(),
        }
    }

    fn finish_downloads(&mut self) {
        self.blob.calls += self.downloads.len() as u64;
        self.blob.spent += occupied(&mut self.downloads);
    }

    // `now` is when the last decision was made. The lookup timed its own
    // candidate reads, in discovery and again in revalidation.
    fn line(&self, now: Instant, lookup: &Lookup<'_>) -> TimingLine {
        let (discovery, revalidation) = lookup.time();
        TimingLine {
            window_ms: millis(now.saturating_duration_since(self.started)),
            discovery_ms: millis(discovery),
            revalidation_ms: millis(revalidation),
            blob_gets: self.blob.calls,
            blob_ms: millis(self.blob.spent),
            github_calls: self.github.calls,
            github_ms: millis(self.github.spent),
        }
    }
}

fn millis(spent: Duration) -> u64 {
    u64::try_from(spent.as_millis()).unwrap_or(u64::MAX)
}

// `stoop: ci-plan-timing-v1 {...}`. Counts and whole milliseconds (rounded
// down) only. Every value is an integer, so the text needs no escaping, and
// the order of the fields belongs to the format.
#[derive(Debug, PartialEq, Eq)]
struct TimingLine {
    window_ms: u64,
    discovery_ms: u64,
    revalidation_ms: u64,
    blob_gets: u64,
    blob_ms: u64,
    github_calls: u64,
    github_ms: u64,
}

impl std::fmt::Display for TimingLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{{\"window_ms\":{},\"discovery_ms\":{},\"revalidation_ms\":{},\"blob_gets\":{},\"blob_ms\":{},\"github_calls\":{},\"github_ms\":{}}}",
            self.window_ms,
            self.discovery_ms,
            self.revalidation_ms,
            self.blob_gets,
            self.blob_ms,
            self.github_calls,
            self.github_ms
        )
    }
}

fn occupied(spans: &mut Vec<(Instant, Instant)>) -> Duration {
    spans.sort_unstable();
    let Some(&(mut through, _)) = spans.first() else {
        return Duration::ZERO;
    };
    let mut total = Duration::ZERO;
    for (start, end) in spans.drain(..) {
        total += end.saturating_duration_since(start.max(through));
        through = through.max(end);
    }
    total
}

struct Visit<'a> {
    index: usize,
    job: &'a str,
    leg: &'a Leg,
    seconds: Option<u64>,
}

// History is newest first. A missing clock on the latest success stays
// unknown. The clock only changes which legs get first use of a scarce budget.
fn managed_order<'a>(entries: &'a [Entry], history: &[PastJob]) -> Vec<Visit<'a>> {
    let mut latest = BTreeMap::new();
    for job in history.iter().filter(|job| job.success) {
        latest.entry(job.name.as_str()).or_insert(job.elapsed);
    }
    let mut order: Vec<_> = eligible_legs(entries)
        .enumerate()
        .map(|(index, (job, leg))| Visit {
            index,
            job,
            leg,
            seconds: latest.get(leg.name.as_str()).copied().flatten(),
        })
        .collect();
    order.sort_unstable_by_key(|v| (std::cmp::Reverse(v.seconds), v.index));
    order
}

fn managed_lookup<'a>(order: impl IntoIterator<Item = &'a Leg>) -> Lookup<'a> {
    Lookup::new(
        order
            .into_iter()
            .flat_map(|leg| leg.commands.iter().map(String::as_str)),
    )
}

const PROOF_WINDOW: usize = 8;
type Decision = Result<Proven, String>;

enum Gate {
    Local,
    Reserved,
    Index,
    Proof,
}

// Only the proof gate can produce a positive decision. Deferral carries
// work, never a reason that could accidentally appear in a receipt.
enum Stop<'a> {
    Index,
    Evidence(Vec<&'a PastJob>, Option<usize>),
    Refused(String),
}

impl From<String> for Stop<'_> {
    fn from(reason: String) -> Self {
        Self::Refused(reason)
    }
}

impl From<&str> for Stop<'_> {
    fn from(reason: &str) -> Self {
        Self::Refused(reason.to_owned())
    }
}

// Yield only after finishing a candidate and all its intervening outcomes. An
// older recording still has to answer every later outcome seen so far.
#[derive(Default)]
struct Walk<'s> {
    consumed: usize,
    later: Vec<LaterJob<'s>>,
    veto: LaterVeto,
    reason: Rejection,
    // A verified path list containing a protected name always needs disk,
    // even if an older recording has different bytes for that name.
    checkout_only: BTreeSet<String>,
}

impl Walk<'_> {
    fn older(&self) -> bool {
        self.consumed != 0 || !self.checkout_only.is_empty()
    }
}

type Queue<'v, 's> = VecDeque<(&'v Visit<'s>, Walk<'s>)>;

struct Admitted<'v, 's> {
    visit: &'v Visit<'s>,
    // Newest first, ending with the only possible producer on this turn.
    pending: Vec<&'s PastJob>,
    resume: Option<usize>,
    walk: Walk<'s>,
}

#[derive(Default, serde::Serialize)]
struct Unreached {
    wall: usize,
    github_requests: usize,
    service: usize,
}

#[derive(Default, serde::Serialize)]
struct Counts {
    eligible: usize,
    reached: usize,
    refused_local: usize,
    refused_index: usize,
    refused_proof: usize,
    proven: usize,
    unreached: Unreached,
}

impl Counts {
    fn record(&mut self, n: usize, gate: &Gate, decision: &Decision) {
        self.eligible += n;
        match decision.as_ref().err().map(String::as_str) {
            Some("budget exhausted") => self.unreached.wall += n,
            Some("GitHub request budget exhausted") => self.unreached.github_requests += n,
            Some(reason) if reason.starts_with(CandidateFailures::UNAVAILABLE) => {
                self.unreached.service += n
            }
            refusal => {
                self.reached += n;
                match (refusal, gate) {
                    (None, _) => self.proven += n,
                    (_, Gate::Local) => self.refused_local += n,
                    (_, Gate::Index | Gate::Reserved) => self.refused_index += n,
                    (_, Gate::Proof) => self.refused_proof += n,
                }
            }
        }
    }
}

#[derive(Default, serde::Serialize)]
struct FirstPass {
    legs: usize,
    commands: usize,
}

#[derive(Default)]
struct Reach {
    first_pass: FirstPass,
    legs: Counts,
    commands: Counts,
    local: Duration,
    admission: Duration,
    proof: Duration,
    older: usize,
    older_unreached: usize,
}

impl Reach {
    // A failed history read prevents even local classification. There is
    // no candidate/timing report on this path. Do not lose the denominator
    // or invent a GitHub allowance if the rate-limit read itself failed.
    fn no_history(
        entries: &[Entry],
        reason: &str,
        deadline: Instant,
        github: Option<&history::Budget>,
    ) -> Value {
        let mut legs = 0;
        let mut commands = 0;
        for (_, leg) in eligible_legs(entries) {
            legs += 1;
            commands += leg.commands.len();
        }
        let expired = Instant::now() >= deadline;
        let counts = |eligible| {
            let mut row = Counts {
                eligible,
                ..Counts::default()
            };
            if expired {
                row.unreached.wall = eligible;
            } else if reason == "GitHub request budget exhausted" {
                row.unreached.github_requests = eligible;
            } else {
                row.unreached.service = eligible;
            }
            row
        };
        let mut line = json!({
            "legs":counts(legs), "commands":counts(commands), "keys":Lookup::default().reach(),
            "receipts":{"requests":0,"jobs":0,"found":0,"absent":0,"unreadable":0},
            "ms":{"receipts":0},
            "first_pass":FirstPass::default(),
            "second_pass":{"legs":0,"unreached":0},
            "revalidation":{"legs":0,"kept":0,"stopped":0,"vetoed":0,"omitted_commands":0},
        });
        if let Some(budget) = github {
            line["github"] = budget.usage();
        }
        line
    }

    fn record(
        &mut self,
        visit: &Visit<'_>,
        gate: Gate,
        decision: Decision,
        older: bool,
    ) -> Option<Decision> {
        let reached = self.legs.reached;
        self.legs.record(1, &gate, &decision);
        let settled = self.legs.reached != reached;
        let commands = visit.leg.commands.len();
        // Each leg settles once. Looking for an older source means the first
        // pass finished, even when its continuation ran out of requests.
        if older || settled {
            self.first_pass.legs += 1;
            self.first_pass.commands += commands;
        }
        if older {
            self.older += 1;
            self.older_unreached += usize::from(!settled);
        }
        self.commands.record(commands, &gate, &decision);
        Some(decision)
    }
}

struct Sources<'a> {
    repo: &'a str,
    workflow: &'a Workflow,
    history: &'a [PastJob],
    relay: Option<Client>,
    managed: Option<crate::pass::Client>,
    receipts: Option<&'a history::ReceiptCache>,
    lookup: Lookup<'a>,
    managed_candidates: BTreeMap<String, Vec<crate::pass::Candidate>>,
    candidate_failures: CandidateFailures,
    github: &'a history::Budget,
    timing: Timing,
    managed_blobs: BTreeMap<String, Arc<Blob>>,
    source_matches: BTreeMap<(String, bool), bool>,
    scope: String,
    deadline: Instant,
    final_deadline: Instant,
    neutral: &'a BTreeSet<String>,
    workflow_tree: SourceTree<'a>,
    setup_tree: SourceTree<'a>,
    ctx: PlanCtx<'a>,
}

// A key refusal or an overfull index concerns one command. A malformed
// reply invalidates its request. Only a throttle stops further lookups.
#[derive(Default)]
struct CandidateFailures {
    throttled: bool,
    discovery_throttled: bool,
    refused: BTreeSet<String>,
}

impl CandidateFailures {
    const UNAVAILABLE: &'static str = "hosted pass service unavailable";
    const THROTTLED: &'static str =
        "hosted pass service unavailable: rate limited earlier in this plan";

    fn blocked(&self, key: &str) -> Option<&'static str> {
        if self.refused.contains(key) {
            return Some(Self::UNAVAILABLE);
        }
        self.throttled.then_some(Self::THROTTLED)
    }

    fn reason(error: &crate::pass::CallError) -> &'static str {
        if error.code == "rate_limited" {
            "hosted pass service unavailable: rate limited"
        } else {
            Self::UNAVAILABLE
        }
    }

    fn record(&mut self, key: &str, error: &crate::pass::CallError) -> &'static str {
        if error.code == "rate_limited" {
            self.throttled = true;
        } else {
            self.refused.insert(key.to_owned());
        }
        Self::reason(error)
    }
}

struct Proven {
    url: String,
    source: Option<(u64, u64)>,
    managed_source: bool,
    reused: Vec<String>,
    // In command order. Missing duration is different from a measured zero.
    durations: Vec<Option<u64>>,
    managed: Vec<ManagedSelection>,
    // Revalidate these receipts for conflicts, but never count them as used.
    later_managed: Vec<ManagedSelection>,
}

impl Proven {
    fn selections(&self) -> impl Iterator<Item = &ManagedSelection> {
        self.managed.iter().chain(&self.later_managed)
    }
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
    reuse: Option<(
        crate::pass::PrCheckout,
        crate::pass::Origin,
        crate::pass::PrCheckout,
    )>,
}

// History is newest first. Only a strictly later stage can replace the
// diagnostic; an older candidate must not obscure a more useful refusal.
#[derive(Debug, Default, PartialEq, Eq)]
enum Rejection {
    #[default]
    NoRecording,
    NoSuccess,
    MissingStep,
    Unattested,
    ChangedSource {
        setup: bool,
    },
    NoProducer,
    KnownChangedSource {
        setup: bool,
    },
    Recording(String),
}

impl Rejection {
    fn ranked(&self) -> (u8, &str) {
        match self {
            Self::NoRecording => (0, "no matching recording"),
            Self::NoSuccess => (1, "no candidate: no successful prior job"),
            Self::MissingStep => (2, "primary step missing or ambiguous"),
            Self::Unattested => (3, "pull request checkout unattested"),
            Self::ChangedSource { setup: true } => (4, "setup changed or source unavailable"),
            Self::ChangedSource { setup: false } => (4, "workflow changed or source unavailable"),
            Self::NoProducer => (
                5,
                "no candidate: no hosted pass from a prior run of this job",
            ),
            Self::KnownChangedSource { setup: true } => {
                (6, "pass found, but setup changed or source unavailable")
            }
            Self::KnownChangedSource { setup: false } => {
                (6, "pass found, but workflow changed or source unavailable")
            }
            Self::Recording(error) => (7, error),
        }
    }

    fn note(&mut self, next: Self) {
        if next.ranked().0 > self.ranked().0 {
            *self = next;
        }
    }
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

// Only a uniquely matched, completed blocking command in a job that succeeded, in the
// identical workflow, can clear a missing receipt. A rerun may conceal an older failure.
fn successful_steps(job: &PastJob, leg: &Leg) -> Option<ParsedLog> {
    if !job.job_success
        || job.attempt != 1
        || leg.steps.len() != leg.commands.len()
        || leg.steps.is_empty()
    {
        return None;
    }
    let mut outcomes = BTreeMap::new();
    for (name, key) in leg.steps.iter().zip(&leg.commands) {
        let mut matching = job.step_conclusions.iter().filter(|(step, _)| step == name);
        let (_, conclusion) = matching.next()?;
        if matching.next().is_some() || !matches!(conclusion.as_str(), "success" | "skipped") {
            return None;
        }
        outcomes.insert(key.clone(), vec![LaterOutcome::Skipped]);
    }
    Some(ParsedLog {
        outcomes,
        steps: None,
    })
}

// A later job that succeeded or was cancelled, with no failed step, reported no
// verdict that could contradict a pass. Its missing or unreadable evidence
// cannot veto, and neither can the commands a cancellation never finished.
// Stoop contests a pass whose inputs fail, and contested passes are refused.
// A recorded failure, and a readable successful job, are checked as before.
fn verdict_free(job: &PastJob, keys: &[String], parsed: &Result<ParsedLog, String>) -> bool {
    job.job_id != 0
        && (job.job_success || job.job_cancelled)
        // A job with no reported steps may have run unobserved.
        && !job.step_conclusions.is_empty()
        && job
            .step_conclusions
            .iter()
            .all(|(_, conclusion)| !matches!(conclusion.as_str(), "failure" | "timed_out"))
        && parsed.as_ref().map_or(true, |parsed| {
            let recorded = || parsed.outcomes.values().flatten();
            job.job_cancelled
                && !recorded().any(|outcome| matches!(outcome, LaterOutcome::Failed(_)))
                && (keys
                    .iter()
                    .any(|key| parsed.outcomes.get(key).is_none_or(Vec::is_empty))
                    || recorded().any(|outcome| {
                        matches!(outcome, LaterOutcome::Unknown | LaterOutcome::Unbound)
                    }))
        })
}

#[derive(Debug, Default, PartialEq, Eq)]
enum LaterVeto {
    #[default]
    Clear,
    CompareFailure,
    Unknown,
}

// Follow check_recording's command and receipt order. An earlier failure
// needs the candidate's signature and inputs before we can name the refusal.
fn later_veto(
    keys: &[String],
    outcomes: &BTreeMap<String, Vec<LaterOutcome>>,
    missing_producer: impl Fn(&str) -> bool,
) -> LaterVeto {
    for key in keys {
        for outcome in outcomes.get(key).into_iter().flatten() {
            match outcome {
                LaterOutcome::Failed(_) => return LaterVeto::CompareFailure,
                LaterOutcome::Unknown | LaterOutcome::Unbound => return LaterVeto::Unknown,
                LaterOutcome::Passed(_) if missing_producer(key) => return LaterVeto::Unknown,
                LaterOutcome::Passed(_) | LaterOutcome::Skipped => {}
            }
        }
    }
    LaterVeto::Clear
}

// History is newest first. Each reused command has its own original boundary;
// if that run is outside the retained window, inspect the entire remaining
// window instead. An ambiguous attempt or an original newer than its replay
// is not evidence of the interval.
fn replay_outcomes(
    mut outcomes: BTreeMap<String, Vec<LaterOutcome>>,
    keys: &[String],
    indices: &[usize],
) -> Result<BTreeMap<String, Vec<LaterOutcome>>, &'static str> {
    let active: BTreeSet<_> = indices.iter().map(|i| keys[*i].as_str()).collect();
    outcomes.retain(|key, _| active.contains(key.as_str()));
    if active
        .iter()
        .any(|key| outcomes.get(*key).is_none_or(Vec::is_empty))
    {
        return Err("later-outcome-unknown");
    }
    Ok(outcomes)
}

fn replay_interval(
    history: &[PastJob],
    replay: &PastJob,
    selections: &[ManagedSelection],
    current_run: u64,
) -> Result<Vec<(PastJob, Vec<usize>)>, &'static str> {
    let jobs: Vec<_> = history
        .iter()
        .filter(|job| job.name == replay.name)
        .collect();
    let position = jobs
        .iter()
        .position(|job| {
            job.run_id == replay.run_id
                && job.attempt == replay.attempt
                && job.job_id == replay.job_id
        })
        .ok_or("later-outcome-unknown")?;
    let mut ends = Vec::new();
    for (i, selection) in selections.iter().enumerate() {
        let Some((_, origin, _)) = &selection.reuse else {
            continue;
        };
        let run = origin
            .run_id
            .parse::<u64>()
            .map_err(|_| "later-outcome-unknown")?;
        if run == 0
            || run == current_run
            || run == replay.run_id
            || run.to_string() != origin.run_id
        {
            return Err("later-outcome-unknown");
        }
        let matching: Vec<_> = jobs
            .iter()
            .enumerate()
            .filter(|(_, job)| job.run_id == run)
            .collect();
        let end = if matching.is_empty() {
            jobs.len()
        } else {
            let origins: Vec<_> = matching
                .iter()
                .filter(|(_, job)| job.attempt == origin.run_attempt && job.job_id != 0)
                .collect();
            match origins.as_slice() {
                [(index, _)] if *index > position => *index,
                _ => return Err("later-outcome-unknown"),
            }
        };
        ends.push((i, end));
    }
    let mut interval = Vec::new();
    for (index, job) in jobs.iter().enumerate().skip(position + 1) {
        let active: Vec<_> = ends
            .iter()
            .filter_map(|(i, end)| (index < *end).then_some(*i))
            .collect();
        if active.is_empty() {
            break;
        }
        if job.job_id == 0 {
            return Err("later-outcome-unknown");
        }
        if jobs
            .get(index + 1)
            .is_some_and(|next| (next.run_id, next.attempt) == (job.run_id, job.attempt))
        {
            return Err("later-outcome-unknown");
        }
        if !job.inert {
            interval.push(((*job).clone(), active));
        }
    }
    Ok(interval)
}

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
    leg_digest: Option<&str>,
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
        } else if let Some(rest) = text.strip_prefix(REUSE_PREFIX) {
            // A replay is never evidence that a newer execution succeeded.
            // In particular it must not clear a prior unknown or failure.
            if let Some(key) = rest.split_ascii_whitespace().nth(2) {
                if keys.iter().any(|k| k == key)
                    && reuse_receipt(job, id, text, leg_digest).is_none()
                {
                    outcomes
                        .entry(key.to_owned())
                        .or_default()
                        .push(LaterOutcome::Unknown);
                }
            }
        } else if let Some(rest) = text
            .strip_prefix(PREFIX_V2)
            .or_else(|| text.strip_prefix(PREFIX))
        {
            let Some(key) = rest.split_ascii_whitespace().nth(2) else {
                continue;
            };
            if keys.iter().any(|k| k == key) {
                let outcome = pass_receipt(job, id, text, leg_digest)
                    .map(|(_, digest)| LaterOutcome::Passed(digest.to_owned()))
                    .unwrap_or(LaterOutcome::Unknown);
                complete_outcome(&mut outcomes, key, outcome);
            }
        }
    }
    Ok(outcomes)
}

fn uncontested(
    candidates: &[crate::pass::Candidate],
) -> impl Iterator<Item = &crate::pass::Candidate> {
    let contested = candidates.iter().any(|c| c.pass.contested_by.is_some());
    candidates.iter().filter(move |candidate| {
        !contested
            || !candidates.iter().any(|other| {
                other.pass.signature == candidate.pass.signature
                    && other.pass.contested_by.is_some()
            })
    })
}

fn expected_checkout(job: &PastJob) -> Option<crate::pass::PrCheckout> {
    job.pr_head.as_ref().map(|_| crate::pass::PrCheckout {
        sha: job.sha.clone(),
        job_id: job.job_id.to_string(),
    })
}

// An empty iterator rules out a managed receipt without downloading a blob.
// A match still needs every check in load_managed_pass.
fn producer_evidence<'a>(
    rows: &'a [crate::pass::Candidate],
    run_id: &'a str,
    attempt: u64,
    expected: Option<&'a crate::pass::PrCheckout>,
) -> impl Iterator<Item = (&'a crate::pass::Candidate, &'a str)> {
    uncontested(rows).flat_map(move |candidate| {
        candidate
            .evidence_for(run_id, attempt)
            .filter_map(move |(hash, checkout)| (checkout == expected).then_some((candidate, hash)))
    })
}

// A GitHub PR run lists the contributor's HEAD, but Actions normally tested
// a synthetic merge. Only the service's authenticated check can identify it.
// A log line, even a valid receipt, is never the source of this SHA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EvidenceKind {
    Recorded,
    Reused,
}

fn replay_original_run(origin: &crate::pass::Origin) -> Option<u64> {
    let run = origin.run_id.parse::<u64>().ok()?;
    // A pass recorded by a rerun attempt is as good as any other; the interval back to it still judges every
    // later attempt. Refusing it would leave that command running until its inputs change.
    (run != 0 && run.to_string() == origin.run_id && origin.run_attempt != 0).then_some(run)
}

fn matching_evidence<'a>(
    rows: &'a [crate::pass::Candidate],
    run_id: &'a str,
    attempt: u64,
    recorded_checkout: Option<&'a crate::pass::PrCheckout>,
    replay_checkout: &'a crate::pass::PrCheckout,
    allow_reuse: bool,
) -> impl Iterator<Item = (&'a crate::pass::Candidate, &'a str, EvidenceKind)> {
    uncontested(rows).flat_map(move |candidate| {
        let recorded =
            candidate
                .evidence_for(run_id, attempt)
                .filter_map(move |(hash, expected)| {
                    (expected == recorded_checkout).then_some((
                        candidate,
                        hash,
                        EvidenceKind::Recorded,
                    ))
                });
        let reused = candidate.reuses.iter().filter_map(move |reuse| {
            (allow_reuse
                && reuse.origin.run_id == run_id
                && reuse.origin.run_attempt == attempt
                && &reuse.checkout == replay_checkout
                && reuse.proof_hash == candidate.pass.proof_hash)
                .then_some((candidate, reuse.proof_hash.as_str(), EvidenceKind::Reused))
        });
        recorded.chain(reused)
    })
}

fn checked_merge<'a>(
    commands: impl IntoIterator<Item = &'a [crate::pass::Candidate]>,
    run: &'a str,
    attempt: u64,
    job_id: &str,
) -> Result<&'a str, Rejection> {
    let mut sha = None;
    let mut missing = Rejection::NoProducer;
    // Check agreement across the entire job. A conflict within one command
    // cannot be treated as a cache hit just because another command agrees.
    for candidate in commands.into_iter().flat_map(uncontested) {
        for checkout in candidate
            .evidence_for(run, attempt)
            .map(|(_, checkout)| checkout)
            .chain(candidate.reuses.iter().filter_map(|reuse| {
                (reuse.origin.run_id == run
                    && reuse.origin.run_attempt == attempt
                    && reuse.proof_hash == candidate.pass.proof_hash)
                    .then_some(Some(&reuse.checkout))
            }))
        {
            missing = Rejection::Unattested;
            let Some(checkout) = checkout.filter(|c| c.job_id == job_id) else {
                continue;
            };
            if sha.is_some_and(|previous| previous != checkout.sha) {
                return Err(Rejection::Unattested);
            }
            sha = Some(checkout.sha.as_str());
        }
    }
    sha.ok_or(missing)
}

impl ManagedSelection {
    fn revalidate(&self, candidates: &[crate::pass::Candidate]) -> Result<(), &'static str> {
        const UNAVAILABLE: &str = "hosted pass unavailable or contested";
        if let Some(checkout) = &self.checkout {
            match checked_merge([candidates], &self.run_id, self.attempt, &checkout.job_id) {
                Ok(sha) if sha == checkout.sha => {}
                Err(Rejection::NoProducer) => return Err(UNAVAILABLE),
                _ => return Err("pull request checkout unattested"),
            }
        }
        if !uncontested(candidates).any(|candidate| {
            candidate.pass.signature == self.signature
                && candidate.pathset == self.pathset
                && candidate.content == self.content
                && match &self.reuse {
                    Some((checkout, origin, original)) => {
                        candidate.pass.origin == *origin
                            && candidate.recorded_checkout.as_ref() == Some(original)
                            && candidate.pass.proof_hash == self.hash
                            && candidate.reuses.iter().any(|reuse| {
                                reuse.origin.run_id == self.run_id
                                    && reuse.origin.run_attempt == self.attempt
                                    && reuse.checkout == *checkout
                                    && reuse.proof_hash == self.hash
                            })
                    }
                    None => candidate.evidence_for(&self.run_id, self.attempt).any(
                        |(hash, checkout)| hash == self.hash && checkout == self.checkout.as_ref(),
                    ),
                }
        }) {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }
}

fn verify_command(
    p: &proof::Proof,
    producer: &str,
    scope: &str,
    leg: &Leg,
    i: usize,
) -> Result<(), &'static str> {
    let identity = p.shell_identity.as_ref().ok_or("no shell identity")?;
    if p.actions_source.as_deref() != Some(producer)
        || p.scope.as_deref() != Some(scope)
        || p.cwd.as_ref() != Some(&leg.directories[i])
        || identity.matrix != leg.identities[i]
        || !identity.matches(&leg.commands[i], &leg.directories[i], Some(scope), &p.argv)
        || p.command_identity.is_some()
        || p.view.is_none()
    {
        return Err("command proof identity mismatch");
    }
    Ok(())
}

// The first exact receipt and the serial fallback share the same slot. Two
// legs naming one hash must also share a failed transfer, never retry it.
type Blob = OnceLock<Result<Option<proof::Proof>, &'static str>>;

fn blob_slot<'a>(cache: &'a mut BTreeMap<String, Arc<Blob>>, hash: &str) -> &'a Arc<Blob> {
    if !cache.contains_key(hash) {
        cache.insert(hash.to_owned(), Arc::default());
    }
    &cache[hash]
}

fn fetch_blob(
    client: &crate::pass::Client,
    hash: &str,
    deadline: Instant,
    record: impl FnOnce(Instant, Instant),
) -> Result<Option<proof::Proof>, &'static str> {
    let start = Instant::now();
    if start >= deadline {
        return Err("budget exhausted");
    }
    let mut bytes = Vec::new();
    let fetched = client.get_blob(hash, &mut bytes, Some(deadline));
    let end = Instant::now();
    record(start, end);
    if end >= deadline {
        return Err("budget exhausted");
    }
    Ok(fetched
        .ok()
        .and_then(|_| proof::Proof::from_shared(&bytes))
        .and_then(|shared| shared.encoded_argv.is_none().then_some(shared.proof)))
}

struct LogTarget<'s, 'v> {
    job: Cow<'s, PastJob>,
    id: &'v str,
    leg: &'v Leg,
    producer: bool,
}

struct ParsedLog {
    outcomes: BTreeMap<String, Vec<LaterOutcome>>,
    steps: Option<Vec<StepRecord>>,
}

// A receipt is only an ordered account of what ran. It is not a hosted pass:
// the caller still binds every recorded proof to an independently verified
// producer, and treats missing outcomes as unknown.
fn managed_receipt(
    receipt: &crate::pass::JobReceipt,
    keys: &[String],
    producer: bool,
) -> Result<ParsedLog, String> {
    use crate::pass::ReceiptOutcome;
    let mut outcomes = BTreeMap::new();
    let mut steps = Vec::new();
    let mut complete = true;
    for outcome in &receipt.outcomes {
        let key = outcome.key();
        if !keys.iter().any(|expected| expected == key) {
            return Err("managed receipt unavailable".into());
        }
        match outcome {
            ReceiptOutcome::Recorded { proof, .. } => {
                outcomes
                    .entry(key.to_owned())
                    .or_insert_with(Vec::new)
                    .push(LaterOutcome::Passed(proof.clone()));
                steps.push(StepRecord {
                    key: key.to_owned(),
                    proof: proof.clone(),
                    how: StepHow::Ran,
                });
            }
            ReceiptOutcome::Replayed { proof, .. } => {
                outcomes
                    .entry(key.to_owned())
                    .or_insert_with(Vec::new)
                    .push(LaterOutcome::Skipped);
                steps.push(StepRecord {
                    key: key.to_owned(),
                    proof: proof.clone(),
                    how: StepHow::Skipped,
                });
            }
            ReceiptOutcome::Failed { signature, .. } => {
                outcomes
                    .entry(key.to_owned())
                    .or_insert_with(Vec::new)
                    .push(LaterOutcome::Failed(signature.clone()));
                complete = false;
            }
            ReceiptOutcome::Unknown { .. } => {
                outcomes
                    .entry(key.to_owned())
                    .or_insert_with(Vec::new)
                    .push(LaterOutcome::Unknown);
                complete = false;
            }
        }
    }
    for key in keys {
        if !outcomes.contains_key(key) {
            outcomes.insert(key.clone(), vec![LaterOutcome::Unknown]);
            complete = false;
        }
    }
    let exact = complete
        && steps.len() == keys.len()
        && steps.iter().zip(keys).all(|(step, key)| &step.key == key);
    if producer && !exact {
        return Err("managed receipt unavailable".into());
    }
    Ok(ParsedLog {
        outcomes,
        steps: (producer && exact).then_some(steps),
    })
}

impl LogTarget<'_, '_> {
    fn parse(&self, log: &str) -> Result<ParsedLog, String> {
        let keys = &self.leg.commands;
        let digest = self.leg.digest.as_deref();
        let outcomes = later_outcomes(log, &self.job, self.id, keys, digest)?;
        let steps = if self.producer {
            receipts(&self.job, self.id, keys, log, digest)
        } else {
            None
        };
        Ok(ParsedLog { outcomes, steps })
    }
}

impl<'s> Sources<'s> {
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
        let rows = commands
            .iter()
            .filter_map(|key| candidates.get(key).map(Vec::as_slice));
        let mut bound = Cow::Borrowed(job);
        if let Ok(commit) = checked_merge(rows, &run, job.attempt, &check) {
            if commit != head {
                bound.to_mut().sha = commit.to_owned();
            }
        }
        bound
    }

    fn local_source_matches(&self, id: &str, job: &PastJob) -> Option<bool> {
        if !hex(&job.sha, 40) {
            return Some(false);
        }
        let rev = format!("{}^{{commit}}", job.sha);
        compare_trees(
            &self.workflow_tree,
            self.neutral.contains(id).then_some(&self.setup_tree),
            |paths| history::local_source_tree(&rev, paths, self.deadline),
        )
    }

    fn source_matches(&mut self, id: &str, job: &PastJob, gate: &Gate) -> Result<bool, Stop<'s>> {
        let neutral = self.neutral.contains(id);
        let cache_key = (job.sha.clone(), neutral);
        if let Some(matched) = self.source_matches.get(&cache_key) {
            return Ok(*matched);
        }
        let matched = if let Some(matched) = self.local_source_matches(id, job) {
            matched
        } else {
            if matches!(gate, Gate::Local | Gate::Reserved) {
                return Err(Stop::Index);
            }
            if Instant::now() >= self.deadline {
                return Err("budget exhausted".into());
            }
            if self.github.exhausted() {
                return Err("GitHub request budget exhausted".into());
            }
            let empty = BTreeSet::new();
            self.timing.github.measure(Instant::now, || {
                history::source_matches(
                    self.repo,
                    &job.sha,
                    &self.workflow.path,
                    if neutral {
                        self.setup_tree.paths
                    } else {
                        &empty
                    },
                    self.ctx.tree.commit(),
                    self.deadline,
                    self.github,
                )
            })
        };
        if !matched && !matches!(gate, Gate::Local) && self.github.exhausted() {
            return Err("GitHub request budget exhausted".into());
        }
        self.source_matches.insert(cache_key, matched);
        Ok(matched)
    }

    fn load_managed_pass(
        &mut self,
        id: &str,
        leg: &Leg,
        job: &PastJob,
        i: usize,
        (digest, how): (&str, &StepHow),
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
        let run_id = job.run_id.to_string();
        let expected = expected_checkout(job);
        let replay_checkout = crate::pass::PrCheckout {
            sha: job.sha.clone(),
            job_id: job.job_id.to_string(),
        };
        for (candidate, hash, kind) in matching_evidence(
            candidates,
            &run_id,
            job.attempt,
            expected.as_ref(),
            &replay_checkout,
            *how == StepHow::Skipped,
        )
        .filter(|(_, _, kind)| (*kind == EvidenceKind::Reused) == (*how == StepHow::Skipped))
        {
            let (producer, reuse) = if kind == EvidenceKind::Reused {
                let Some(original) = candidate.recorded_checkout.as_ref() else {
                    continue;
                };
                let Some(run) = replay_original_run(&candidate.pass.origin) else {
                    continue;
                };
                // The source hash includes the exact logical YAML job ID.
                // Renamed jobs cannot inherit reuse, even if their commands match.
                let current = run::env_str("GITHUB_RUN_ID")
                    .and_then(|value| value.parse::<u64>().ok())
                    .filter(|value| *value > 0);
                if current.is_none_or(|current| current == run) || run == job.run_id {
                    continue;
                }
                (
                    proof::actions_source(
                        self.repo,
                        run,
                        candidate.pass.origin.run_attempt,
                        id,
                        &original.sha,
                    ),
                    Some((
                        replay_checkout.clone(),
                        candidate.pass.origin.clone(),
                        original.clone(),
                    )),
                )
            } else {
                (
                    proof::actions_source(self.repo, job.run_id, job.attempt, id, &job.sha),
                    None,
                )
            };
            let slot = blob_slot(&mut self.managed_blobs, hash);
            let value = slot.get_or_init(|| {
                fetch_blob(client, hash, self.deadline, |start, end| {
                    self.timing.downloads.push((start, end));
                })
            });
            let Some(p) = value.as_ref().map_err(|e| *e)? else {
                continue;
            };
            if p.digest() != digest
                || (kind == EvidenceKind::Reused && p.log.is_none())
                || p.signature(key) != candidate.pass.signature
                || verify_command(p, &producer, &self.scope, leg, i).is_err()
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
                checkout: expected.clone(),
                signature: candidate.pass.signature.clone(),
                pathset: candidate.pathset.clone(),
                content: candidate.content.clone(),
                hash: hash.to_owned(),
                reuse,
            });
            return Ok(p.clone());
        }
        Err("recorded proof unavailable".into())
    }

    fn index_refusal(&self, leg: &Leg) -> Option<&'static str> {
        leg.commands.iter().find_map(|key| {
            self.candidate_failures.blocked(key).or_else(|| {
                let rows = self.managed_candidates.get(key)?;
                uncontested(rows)
                    .next()
                    .is_none()
                    .then_some("no candidate: no usable hosted pass")
            })
        })
    }

    fn index(&mut self, leg: &Leg) -> Result<(), &'static str> {
        let client = self
            .managed
            .as_ref()
            .ok_or(CandidateFailures::UNAVAILABLE)?;
        let (rows, status) = self.lookup.complete(
            client,
            leg.commands.iter().map(String::as_str),
            self.deadline,
            |key, result| {
                leg.commands.iter().any(|command| command == key)
                    && !result
                        .as_ref()
                        .is_ok_and(|rows| uncontested(rows).next().is_some())
            },
        );
        for (name, result) in rows {
            match result {
                Ok(rows) => {
                    self.managed_candidates.insert(name, rows);
                }
                Err(error) => {
                    let reason = self.candidate_failures.record(&name, &error);
                    if self.candidate_failures.throttled {
                        return Err(reason);
                    }
                }
            }
        }
        status
    }

    // A command with no usable candidate rules out the whole search. A
    // producer mismatch only rules out this particular run.
    fn has_producer(
        &self,
        leg: &Leg,
        job: &PastJob,
        gate: &Gate,
        walk: &Walk<'_>,
    ) -> Result<bool, Stop<'s>> {
        if self.managed.is_none() {
            return Ok(true);
        }
        if matches!(gate, Gate::Local) {
            return Err(Stop::Index);
        }
        let run_id = job.run_id.to_string();
        for key in &leg.commands {
            if let Some(reason) = self.candidate_failures.blocked(key) {
                return Err(reason.into());
            }
            let rows = self.managed_candidates.get(key).ok_or("budget exhausted")?;
            let mut usable = uncontested(rows).peekable();
            if usable.peek().is_none() {
                return Err("no candidate: no usable hosted pass".into());
            }
            if !usable.any(|c| {
                (c.evidence_for(&run_id, job.attempt).next().is_some()
                    || c.reuses.iter().any(|reuse| {
                        reuse.origin.run_id == run_id
                            && reuse.origin.run_attempt == job.attempt
                            && reuse.checkout.job_id == job.job_id.to_string()
                            && reuse.proof_hash == c.pass.proof_hash
                    }))
                    && !walk.checkout_only.contains(&c.pathset.id)
            }) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn has_exact_producer(&self, leg: &Leg, job: &PastJob, walk: &Walk<'_>) -> bool {
        if self.managed.is_none() {
            return true;
        }
        let run_id = job.run_id.to_string();
        let expected = expected_checkout(job);
        let replay_checkout = crate::pass::PrCheckout {
            sha: job.sha.clone(),
            job_id: job.job_id.to_string(),
        };
        leg.commands.iter().all(|key| {
            self.managed_candidates.get(key).is_some_and(|rows| {
                matching_evidence(
                    rows,
                    &run_id,
                    job.attempt,
                    expected.as_ref(),
                    &replay_checkout,
                    true,
                )
                .any(|(candidate, _, _)| !walk.checkout_only.contains(&candidate.pathset.id))
            })
        })
    }

    fn check(
        &mut self,
        id: &str,
        leg: &Leg,
        gate: Gate,
        walk: &mut Walk<'s>,
    ) -> Result<Proven, Stop<'s>> {
        let mut jobs = self
            .history
            .iter()
            .filter(|job| job.name == leg.name)
            .enumerate()
            .skip(walk.consumed)
            .peekable();
        let mut pending = Vec::new();
        while let Some((_, job)) = jobs.next() {
            let end = if matches!(gate, Gate::Proof) {
                self.final_deadline
            } else {
                self.deadline
            };
            if Instant::now() >= end {
                return Err("budget exhausted".into());
            }
            // Rows in each attempt are contiguous. Never look past a proven
            // recording to an older collision, even for the same job name.
            if jobs
                .peek()
                .is_some_and(|(_, next)| (next.run_id, next.attempt) == (job.run_id, job.attempt))
            {
                return Err("Ambiguous GitHub job names".into());
            }
            walk.reason.note(Rejection::NoSuccess);
            if job.job_id == 0 || (job.attempt != 1 && self.managed.is_none()) {
                return Err("later-outcome-unknown".into());
            }
            if job.inert {
                continue;
            }
            // Even a source that needs disk can veto a different, older
            // recording. Keep its outcome pending until we know there is none.
            pending.push(job);
            if !job.success || job.attempt != 1 {
                continue;
            }
            if leg
                .steps
                .iter()
                .any(|name| job.steps.iter().filter(|n| *n == name).count() != 1)
            {
                walk.reason.note(Rejection::MissingStep);
                continue;
            }
            // PRs need the service first. Push and queue commits can still
            // rule out incompatible workflows before a network lookup.
            if job.pr_head.is_some() && !self.has_producer(leg, job, &gate, walk)? {
                walk.reason.note(Rejection::NoProducer);
                continue;
            }
            let source = Self::bound_job(job, &leg.commands, &self.managed_candidates);
            if source.sha.is_empty() {
                walk.reason.note(Rejection::Unattested);
                continue;
            }
            if !self.source_matches(id, &source, &gate)? {
                let setup = self.neutral.contains(id);
                if self.managed.is_some() && self.has_exact_producer(leg, &source, walk) {
                    walk.reason.note(Rejection::KnownChangedSource { setup });
                } else {
                    walk.reason.note(Rejection::ChangedSource { setup });
                }
                continue;
            }
            if job.pr_head.is_none() && !self.has_producer(leg, job, &gate, walk)? {
                walk.reason.note(Rejection::NoProducer);
                continue;
            }
            if !walk.checkout_only.is_empty() && !self.has_exact_producer(leg, &source, walk) {
                walk.reason.note(Rejection::NoProducer);
                continue;
            }

            if walk.veto == LaterVeto::Unknown {
                return Err("later-outcome-unknown".into());
            }
            if !matches!(gate, Gate::Proof) {
                return Err(Stop::Evidence(pending, jobs.peek().map(|(next, _)| *next)));
            }
            // The peer relay checks all sources inline, in the same order.
            for current in pending.drain(..) {
                if Instant::now() >= self.deadline {
                    return Err("budget exhausted".into());
                }
                let log = self.timing.github.measure(Instant::now, || {
                    history::job_log(self.repo, current.job_id, self.deadline, self.github)
                })?;
                let producer = current.job_id == job.job_id && current.run_id == job.run_id;
                let target = LogTarget {
                    job: Self::bound_job(current, &leg.commands, &self.managed_candidates),
                    id,
                    leg,
                    producer,
                };
                if let Some(proven) = self.observe(&target, target.parse(&log), walk)? {
                    return Ok(proven);
                }
            }
        }
        Err(walk.reason.ranked().1.into())
    }

    // A source that needs the actual runner checkout can still disqualify
    // an older recording. Keep its outcome even when it cannot be reused.
    fn observe(
        &mut self,
        target: &LogTarget<'s, '_>,
        parsed: Result<ParsedLog, String>,
        walk: &mut Walk<'s>,
    ) -> Result<Option<Proven>, String> {
        if Instant::now() >= self.final_deadline {
            return Err("budget exhausted".into());
        }
        let ParsedLog { outcomes, steps } = parsed?;
        let current = &target.job;
        let leg = target.leg;
        if target.producer {
            if steps
                .as_ref()
                .is_some_and(|steps| steps.iter().any(|step| step.how == StepHow::Skipped))
                && outcomes.values().flatten().any(|outcome| {
                    matches!(
                        outcome,
                        LaterOutcome::Failed(_) | LaterOutcome::Unknown | LaterOutcome::Unbound
                    )
                })
            {
                return Err("later-outcome-unknown".into());
            }
            match self.check_recording(target.id, leg, current, steps, walk) {
                Ok(proven) => return Ok(Some(proven)),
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
                Err(err) => walk.reason.note(Rejection::Recording(err)),
            }
        }
        // Only older sources are subject to this outcome. If the source itself
        // failed, preserve its reason until another is viable.
        if walk.veto == LaterVeto::Clear {
            walk.veto = later_veto(&leg.commands, &outcomes, |key| {
                self.managed.is_some()
                    && self.managed_candidates.get(key).is_some_and(|rows| {
                        producer_evidence(
                            rows,
                            &current.run_id.to_string(),
                            current.attempt,
                            expected_checkout(current).as_ref(),
                        )
                        .next()
                        .is_none()
                    })
            });
        }
        if !target.producer && walk.veto == LaterVeto::Unknown {
            return Err("later-outcome-unknown".into());
        }
        walk.later.push((current.clone(), outcomes));
        Ok(None)
    }

    fn decide_peer(&mut self, id: &str, leg: &Leg) -> Decision {
        self.check(id, leg, Gate::Proof, &mut Walk::default())
            .map_err(|stop| match stop {
                Stop::Refused(reason) => reason,
                _ => unreachable!("the peer relay checks all sources inline"),
            })
    }

    // Settle the newer jobs before fetching a single proof blob. Missing
    // evidence for a later execution cannot clear an older recording.
    fn prepare_recording(&mut self, work: &mut Admitted<'_, 's>) -> Result<ParsedLog, String> {
        let leg = work.visit.leg;
        let cache = self.receipts.expect("managed receipts");
        let (source, newer) = work.pending.split_last().expect("admitted source");
        for job in newer {
            let target = LogTarget {
                job: Self::bound_job(job, &leg.commands, &self.managed_candidates),
                id: work.visit.job,
                leg,
                producer: false,
            };
            let parsed = match cache.get(&target.job, target.id, leg.digest.as_deref()) {
                Ok(receipt) => managed_receipt(&receipt, &leg.commands, false)
                    .map_err(|_| "later-outcome-unknown".to_owned()),
                Err(_)
                    if cache.absent(&target.job)
                        && !target.job.sha.is_empty()
                        && self
                            .source_matches(target.id, &target.job, &Gate::Proof)
                            .unwrap_or(false) =>
                {
                    successful_steps(&target.job, leg)
                        .ok_or_else(|| "later-outcome-unknown".to_owned())
                }
                Err(_) => Err("later-outcome-unknown".to_owned()),
            };
            if verdict_free(&target.job, &leg.commands, &parsed) {
                continue;
            }
            self.observe(&target, parsed, &mut work.walk)?;
        }
        let bound = Self::bound_job(source, &leg.commands, &self.managed_candidates);
        let receipt = cache.get(&bound, work.visit.job, leg.digest.as_deref())?;
        managed_receipt(&receipt, &leg.commands, true)
    }

    // Fetch the first matching blob for each surviving leg concurrently.
    // load_managed_pass still verifies the digest and original inputs and
    // may need another candidate or additional commands.
    fn read_proofs(&mut self, window: &[Admitted<'_, '_>], prepared: &[Result<ParsedLog, String>]) {
        let client = self.managed.as_ref().expect("managed window");
        let deadline = self.deadline;
        let mut missing = BTreeMap::new();
        for (work, parsed) in window.iter().zip(prepared) {
            let Some(step) = parsed.as_ref().ok().and_then(|p| p.steps.as_ref()?.first()) else {
                continue;
            };
            if self.ctx.proofs.is_refused(&step.key).unwrap_or(true) {
                continue;
            }
            let leg = work.visit.leg;
            let job = work.pending.last().expect("admitted source");
            let bound = Self::bound_job(job, &leg.commands, &self.managed_candidates);
            let expected = expected_checkout(&bound);
            let checkout = crate::pass::PrCheckout {
                sha: bound.sha.clone(),
                job_id: bound.job_id.to_string(),
            };
            let replay = step.how == StepHow::Skipped;
            let Some(rows) = self.managed_candidates.get(&step.key) else {
                continue;
            };
            let run = bound.run_id.to_string();
            let Some((_, hash, _)) = matching_evidence(
                rows,
                &run,
                bound.attempt,
                expected.as_ref(),
                &checkout,
                replay,
            )
            .find(|(row, _, kind)| {
                (*kind == EvidenceKind::Reused) == replay
                    && !work.walk.checkout_only.contains(&row.pathset.id)
            }) else {
                continue;
            };
            let slot = blob_slot(&mut self.managed_blobs, hash);
            if slot.get().is_none() {
                missing
                    .entry(hash.to_owned())
                    .or_insert_with(|| slot.clone());
            }
        }
        let missing: Vec<_> = missing.into_iter().collect();
        for chunk in missing.chunks(history::MAX_READS_IN_FLIGHT) {
            if Instant::now() >= deadline {
                break;
            }
            let spans = std::thread::scope(|scope| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|(hash, slot)| {
                        scope.spawn(move || {
                            let mut span = None;
                            let _ = slot.get_or_init(|| {
                                fetch_blob(client, hash, deadline, |a, b| span = Some((a, b)))
                            });
                            span
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .filter_map(|handle| handle.join().expect("pass transfer worker"))
                    .collect::<Vec<_>>()
            });
            self.timing.downloads.extend(spans);
        }
    }

    fn prove_window<'v>(
        &mut self,
        window: &mut Vec<Admitted<'v, 's>>,
        slots: &mut [Option<Decision>],
        reach: &mut Reach,
        deferred: &mut Queue<'v, 's>,
    ) {
        if window.is_empty() {
            return;
        }
        let started = Instant::now();
        // Only admitted sources require their intervening history. Settle
        // this window before a slower, older batch can spend its budget.
        self.receipts
            .expect("managed window")
            .prefetch(window.iter().flat_map(|work| work.pending.iter().copied()));
        let prepared: Vec<_> = window
            .iter_mut()
            .map(|work| self.prepare_recording(work))
            .collect();
        self.read_proofs(window, &prepared);
        for (mut work, parsed) in window.drain(..).zip(prepared) {
            let visit = work.visit;
            let target = LogTarget {
                job: Self::bound_job(
                    work.pending.last().expect("admitted source"),
                    &visit.leg.commands,
                    &self.managed_candidates,
                ),
                id: visit.job,
                leg: visit.leg,
                producer: true,
            };
            let decision = match self.observe(&target, parsed, &mut work.walk) {
                Ok(Some(proven)) => Ok(proven),
                Ok(None) => {
                    if let Some(next) = work.resume {
                        work.walk.consumed = next;
                        deferred.push_back((visit, work.walk));
                        continue;
                    }
                    Err(work.walk.reason.ranked().1.into())
                }
                Err(reason) => Err(reason),
            };
            slots[visit.index] = reach.record(visit, Gate::Proof, decision, work.walk.older());
        }
        self.timing.finish_downloads();
        reach.proof += started.elapsed();
    }

    fn discover(&mut self, order: &[Visit<'s>]) -> (Vec<Decision>, Reach) {
        // Classify the whole inventory before allocating scarce requests.
        // Only legs still in contention contribute keys to the index.
        let mut reach = Reach::default();
        let mut slots: Vec<_> = (0..order.len()).map(|_| None).collect();
        let mut deferred = Queue::with_capacity(order.len());
        let local = Instant::now();
        for visit in order {
            let mut walk = Walk::default();
            match self.check(visit.job, visit.leg, Gate::Local, &mut walk) {
                Err(Stop::Index) => deferred.push_back((visit, walk)),
                Err(Stop::Refused(reason)) => {
                    slots[visit.index] = reach.record(visit, Gate::Local, Err(reason), false);
                }
                _ => unreachable!("local classification cannot read candidates"),
            }
        }
        reach.local = local.elapsed();
        // Share one read across the first wave of legs. Every viable source
        // needs the newest non-idle outcome, but most need nothing older.
        let mut names: BTreeSet<_> = deferred.iter().map(|(v, _)| v.leg.name.as_str()).collect();
        if !names.is_empty() {
            self.receipts.expect("managed discovery").prefetch(
                self.history
                    .iter()
                    .filter(|job| !job.inert && names.remove(job.name.as_str()))
                    .take(crate::pass::MAX_RECEIPT_JOBS),
            );
        }
        self.lookup = managed_lookup(deferred.iter().map(|(v, _)| v.leg));
        let mut window = Vec::with_capacity(PROOF_WINDOW);
        let mut stopped = None;
        while !deferred.is_empty() {
            // Freeze the round's length. A miss goes behind every other leg,
            // including the last partial window, before it can spend again.
            for _ in 0..deferred.len() {
                let (visit, mut walk) = deferred.pop_front().unwrap();
                let older = walk.older();
                let stage = if older { Gate::Proof } else { Gate::Index };
                if let Some(reason) = self.index_refusal(visit.leg) {
                    slots[visit.index] = reach.record(visit, stage, Err(reason.into()), older);
                    continue;
                }
                // Finish admitted work before a fresh batch or a long tail of
                // continuations can spend the rest of the discovery window.
                if !window.is_empty()
                    && (window.len() == PROOF_WINDOW
                        || visit.leg.commands.iter().any(|key| {
                            !self.managed_candidates.contains_key(key)
                                && self.candidate_failures.blocked(key).is_none()
                        }))
                {
                    self.prove_window(&mut window, &mut slots, &mut reach, &mut deferred);
                }
                let stop = if let Some(reason) = stopped {
                    Some(reason)
                } else if older {
                    // Admission already loaded every key for this leg.
                    None
                } else if Instant::now() >= self.deadline {
                    Some("budget exhausted")
                } else if let Err(reason) = self.index(visit.leg) {
                    stopped = Some(if self.candidate_failures.throttled {
                        CandidateFailures::THROTTLED
                    } else {
                        reason
                    });
                    Some(reason)
                } else {
                    None
                };
                if let Some(reason) = stop.or_else(|| self.index_refusal(visit.leg)) {
                    slots[visit.index] = reach.record(visit, stage, Err(reason.into()), older);
                    continue;
                }
                // A cached index can still require a remote source comparison.
                // Defer that read until the earlier legs have spent their quota.
                let admission = loop {
                    let gate = if window.is_empty() {
                        Gate::Index
                    } else {
                        Gate::Reserved
                    };
                    let start = Instant::now();
                    let result = self.check(visit.job, visit.leg, gate, &mut walk);
                    reach.admission += start.elapsed();
                    if !matches!(result, Err(Stop::Index)) {
                        break result;
                    }
                    self.prove_window(&mut window, &mut slots, &mut reach, &mut deferred);
                };
                match admission {
                    Err(Stop::Refused(reason)) => {
                        slots[visit.index] = reach.record(visit, stage, Err(reason), older);
                    }
                    Err(Stop::Evidence(pending, resume)) => {
                        window.push(Admitted {
                            visit,
                            pending,
                            resume,
                            walk,
                        });
                    }
                    _ => unreachable!("admission cannot authorize a skip"),
                }
            }
            self.prove_window(&mut window, &mut slots, &mut reach, &mut deferred);
        }
        let decisions = slots
            .into_iter()
            .map(|slot| slot.expect("classified eligible leg"))
            .collect();
        (decisions, reach)
    }

    fn load_pass(
        &mut self,
        id: &str,
        leg: &Leg,
        job: &PastJob,
        i: usize,
        (digest, how): (&str, &StepHow),
        selected: &mut Vec<ManagedSelection>,
    ) -> Result<proof::Proof, String> {
        let key = &leg.commands[i];
        if self.ctx.proofs.is_refused(key).unwrap_or(true) {
            return Err("command pass refused".into());
        }
        if self.managed.is_some() {
            return self.load_managed_pass(id, leg, job, i, (digest, how), selected);
        }
        if *how == StepHow::Skipped {
            return Err("recorded proof unavailable".into());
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
                verify_command(&p, &producer, &self.scope, leg, i)?;
                if self.ctx.proofs.is_refused(key).unwrap_or(true) {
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
        steps: Option<Vec<StepRecord>>,
        walk: &mut Walk<'_>,
    ) -> Result<Proven, String> {
        let keys = &leg.commands;
        let steps = steps.ok_or_else(|| {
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
            let p = self.load_pass(
                id,
                leg,
                job,
                i,
                (&step.proof, &step.how),
                &mut managed_selected,
            )?;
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
        let source = VerifiedJob(
            JobRecord {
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
            },
            leg.restore_safe,
        );
        let verdict = eval::with_verified_job(&spec, &mut self.ctx, &source);
        if !verdict.skip {
            if std::env::var("STOOP_CI_DEBUG_INPUTS").as_deref() == Ok("1") {
                if let Some(diagnostic) =
                    mismatch_diagnostic(job.run_id, verdict.mismatches.first(), tracked_input)
                {
                    eprintln!("stoop: ci-input-mismatch-v1 {diagnostic}");
                }
            }
            if verdict.code == Code::Unplannable {
                // load_managed_pass verified the path list against the actual
                // recording. Remember only the ID, never a protected name.
                for (pass, selection) in passes.iter().zip(managed_selected) {
                    if eval::needs_checkout(pass, 1).is_some() {
                        walk.checkout_only.insert(selection.pathset.id);
                    }
                }
            }
            return Err(verdict.safe_reason(self.ctx.salt.as_deref()));
        }
        if self.managed.is_none() && std::env::var("STOOP_PASS_MODE").as_deref() == Ok("on") {
            let client =
                crate::pass::Client::configured().ok_or("hosted pass service unavailable")?;
            for (i, key) in keys.iter().enumerate() {
                if !self.managed_candidates.contains_key(key) {
                    if Instant::now() >= self.deadline {
                        return Err("budget exhausted".into());
                    }
                    let candidates = client
                        .candidates(key, Some(self.deadline))
                        .map_err(|error| CandidateFailures::reason(&error))?;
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
        let mut replay_later = Vec::new();
        if managed_selected
            .iter()
            .any(|selection| selection.reuse.is_some())
        {
            let reused_indices: Vec<_> = managed_selected
                .iter()
                .enumerate()
                .filter_map(|(index, selection)| selection.reuse.is_some().then_some(index))
                .collect();
            for (_, outcomes) in &walk.later {
                if reused_indices
                    .iter()
                    .any(|index| outcomes.get(&keys[*index]).is_none_or(Vec::is_empty))
                {
                    return Err("later-outcome-unknown".into());
                }
            }
            let current = run::env_str("GITHUB_RUN_ID")
                .and_then(|value| value.parse::<u64>().ok())
                .filter(|value| *value > 0)
                .ok_or("later-outcome-unknown")?;
            let interval = replay_interval(self.history, job, &managed_selected, current)?;
            let cache = self.receipts.ok_or("later-outcome-unknown")?;
            cache.prefetch(interval.iter().map(|(older, _)| older));
            for (older, indices) in interval {
                if Instant::now() >= self.deadline {
                    return Err("budget exhausted".into());
                }
                let bound = Self::bound_job(&older, keys, &self.managed_candidates).into_owned();
                let parsed = match cache.get(&bound, id, leg.digest.as_deref()) {
                    Ok(receipt) => managed_receipt(&receipt, keys, false)
                        .map_err(|_| "later-outcome-unknown".to_owned()),
                    Err(_)
                        if cache.absent(&bound)
                            && !bound.sha.is_empty()
                            && self
                                .source_matches(id, &bound, &Gate::Proof)
                                .unwrap_or(false) =>
                    {
                        successful_steps(&bound, leg)
                            .ok_or_else(|| "later-outcome-unknown".to_owned())
                    }
                    Err(_) => Err("later-outcome-unknown".to_owned()),
                };
                if verdict_free(&bound, keys, &parsed) {
                    continue;
                }
                let outcomes = replay_outcomes(parsed?.outcomes, keys, &indices)?;
                replay_later.push((Cow::Owned(bound), outcomes));
            }
        }
        for (newer, outcomes) in walk.later.iter().chain(&replay_later) {
            // A PR checkout used to distinguish a failure must also have a
            // logged producer that we authenticate and revalidate below.
            let checked = newer.pr_head.is_none()
                || outcomes
                    .values()
                    .flatten()
                    .any(|o| matches!(o, LaterOutcome::Passed(_)));
            for (i, key) in keys.iter().enumerate() {
                for outcome in outcomes.get(key).into_iter().flatten() {
                    match outcome {
                        LaterOutcome::Unknown | LaterOutcome::Unbound => {
                            return Err("later-outcome-unknown".into())
                        }
                        LaterOutcome::Failed(signature) => {
                            let changed = signature != &signatures[i]
                                && checked
                                && self.changed_tracked_input(id, newer, &passes[i]);
                            if let Some(reason) = failure_block(signature, &signatures[i], changed)
                            {
                                return Err(reason.into());
                            }
                        }
                        LaterOutcome::Passed(digest) => {
                            if self
                                .load_pass(
                                    id,
                                    leg,
                                    newer,
                                    i,
                                    (digest, &StepHow::Ran),
                                    &mut later_managed,
                                )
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
        if Instant::now() >= self.final_deadline {
            return Err("budget exhausted".into());
        }
        let reused = managed_selected
            .iter()
            .filter_map(|selection| {
                selection
                    .reuse
                    .as_ref()
                    .map(|(_, origin, _)| format!("{}/{}", origin.run_id, origin.run_attempt))
            })
            .collect();
        Ok(Proven {
            url: job.url.clone(),
            source: Some((job.run_id, job.job_id)),
            managed_source: self.managed.is_some(),
            reused,
            durations,
            managed: managed_selected,
            later_managed,
        })
    }

    // A content-hashed regular-file read from the verified pass must differ
    // at the failed checkout. An unequal failure signature alone proves nothing.
    fn changed_tracked_input(&mut self, id: &str, job: &PastJob, pass: &proof::Proof) -> bool {
        if self.local_source_matches(id, job) != Some(true) {
            return false;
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

// Resolve every receipt served by a fresh page before requesting another.
// Once all of a leg's checks finish in budget, no later timeout can undo it.
fn revalidate_managed(
    client: &impl BatchClient,
    lookup: &mut Lookup<'_>,
    failures: &mut CandidateFailures,
    decisions: &mut [Result<Proven, String>],
    visit: impl IntoIterator<Item = usize>,
    deadline: Instant,
) {
    // A refused discovery batch was never evidence. Keep the refusal for
    // diagnostics, but give already-proved legs their independent fresh read
    // after a refill. If the pause does not fit, every affected leg runs.
    if failures.throttled && decisions.iter().any(Result::is_ok) {
        failures.discovery_throttled = true;
        let now = client.now();
        failures.throttled = now >= deadline || !client.pause_for_retry(now, deadline);
    }
    let mut waiting = BTreeMap::<&str, Vec<_>>::new();
    let mut order = Vec::new();
    let mut remaining = vec![Ok(0usize); decisions.len()];
    for i in visit {
        let Ok(proven) = &decisions[i] else { continue };
        remaining[i] = Ok(proven.managed.len() + proven.later_managed.len());
        for selection in proven.selections() {
            let key = selection.key.as_str();
            if let Some(reason) = failures.blocked(key) {
                remaining[i] = Err(reason);
                break;
            }
            waiting
                .entry(key)
                .or_insert_with(|| {
                    order.push(key);
                    Vec::new()
                })
                .push((i, selection));
        }
    }
    lookup.begin_revalidation(order.iter().copied());
    let mut stopped = CandidateFailures::UNAVAILABLE;
    'keys: for needed in order {
        loop {
            // Don't continue a speculative scan if every leg using that
            // key has already been ruled out by another receipt.
            let needed_by_leg = |key: &str| {
                waiting
                    .get(key)
                    .is_some_and(|items| items.iter().any(|&(i, _)| remaining[i].is_ok()))
            };
            if !needed_by_leg(needed) {
                break;
            }
            if let Some(reason) = failures.blocked(needed) {
                stopped = reason;
                break 'keys;
            }
            let results = match lookup.fetch(client, needed, |key| !needed_by_leg(key), deadline) {
                Ok(results) => results,
                Err(reason) => {
                    stopped = reason;
                    break 'keys;
                }
            };
            for (key, rows) in results {
                let rows = rows.map_err(|error| failures.record(&key, &error));
                for (i, selection) in waiting.remove(key.as_str()).into_iter().flatten() {
                    let Ok(left) = remaining[i] else { continue };
                    let checked = rows
                        .as_ref()
                        .map_err(|reason| *reason)
                        .and_then(|rows| selection.revalidate(rows));
                    if client.now() >= deadline {
                        stopped = "budget exhausted";
                        break 'keys;
                    }
                    remaining[i] = checked.map(|()| left - 1);
                }
            }
        }
    }
    for (decision, result) in decisions.iter_mut().zip(remaining) {
        let reason = match result {
            Ok(0) => continue,
            Ok(_) => stopped,
            Err(reason) => reason,
        };
        *decision = Err(reason.to_owned());
    }
}

struct Plan {
    report: Value,
    outputs: String,
    summary: String,
    log: Vec<Value>,
    used: BTreeSet<(String, String, String)>,
    sources: Vec<(u64, Vec<u64>)>,
    // Only a plan that read candidates from the hosted service has one: the
    // same plans that report `pass_lookup`. A plan on the peer relay has no
    // candidate pages or blob downloads, and a line of zeros would read as
    // work that cost nothing instead of work that never happened.
    timing: Option<TimingLine>,
    reach: Option<Value>,
}

// Keep the original literal universe unless at least one leg has a positive
// decision. GitHub evaluates the job condition before evaluating its matrix.
fn select(entries: &[Entry], mut check: impl FnMut(&str, &Leg) -> Result<Proven, String>) -> Plan {
    let mut jobs = Vec::new();
    let mut logs = Vec::new();
    let mut used = BTreeSet::new();
    let mut sources: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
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
                    if let Some((run, check)) = pass.source {
                        sources.entry(run).or_default().insert(check);
                    }
                    for selected in pass.managed.drain(..) {
                        if selected.reuse.is_none() {
                            used.insert((selected.key, selected.signature, selected.hash));
                        }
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
                if pass.reused.is_empty() {
                    let label = if pass.managed_source {
                        "original job"
                    } else {
                        "original job log"
                    };
                    summary.push_str(&format!(
                        "* `{}` `{}`: skip, [{label}]({}){recorded}\n",
                        job.id, leg.key, pass.url
                    ));
                } else {
                    let originals = pass.reused.iter().map(|source| {
                        let (run, attempt) = source.split_once('/').expect("verified origin");
                        let original = pass.url.split("/actions/runs/").next().unwrap_or("");
                        format!("[run {run}, attempt {attempt}]({original}/actions/runs/{run}/attempts/{attempt})")
                    }).collect::<Vec<_>>().join(", ");
                    let label = if pass.managed_source {
                        "replay job"
                    } else {
                        "replay job log"
                    };
                    summary.push_str(&format!(
                        "* `{}` `{}`: skip, [{label}]({}); recorded in {originals}{recorded}\n",
                        job.id, leg.key, pass.url
                    ));
                }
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
            let mut row = json!({"name":leg.name,"key":leg.key,"digest":leg.digest,"commands":leg.commands,"decision":action,"would_skip":result.is_ok(),"reason":reason,"log":source});
            let mut log = json!({"what_if":false,"entry":{"job":job.id,"name":leg.name,"key":leg.key,"decision":action,"would_skip":result.is_ok(),"reason":reason,"log":source,"commands":measurements,"declared_runner_class":leg.declared_runner_class}});
            if let Ok(pass) = &result {
                if omit && !pass.reused.is_empty() {
                    row["reused"] = json!(pass.reused);
                    log["entry"]["reused"] = json!(pass.reused);
                }
            }
            rows.push(row);
            logs.push(log);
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
        sources: sources
            .into_iter()
            .map(|(run, checks)| (run, checks.into_iter().collect()))
            .collect(),
        timing: None,
        reach: None,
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
        let started = Instant::now();
        let (deadline, final_deadline) =
            plan_deadlines(started, Duration::from_secs(o.budget), managed.is_some());
        let mut timing = Timing::new(started);
        let receipts = managed
            .as_ref()
            .map(|client| history::ReceiptCache::new(client.clone(), deadline, o.plan.clone()));
        let no_history = |reason: &str, github: Option<&history::Budget>| {
            let mut plan = run_all(reason);
            if let Some(cache) = &receipts {
                let mut reach = Reach::no_history(&entries, reason, deadline, github);
                reach["receipts"] = cache.telemetry();
                reach["ms"]["receipts"] = json!(cache.millis());
                plan.reach = Some(reach);
            }
            plan
        };
        let github = match timing.github.measure(Instant::now, || {
            history::Budget::new(managed.is_some(), deadline)
        }) {
            Ok(github) => github,
            Err(reason) => return Ok(no_history(&reason, None)),
        };
        let eligible = managed.as_ref().map(|_| {
            eligible_legs(&entries)
                .map(|(_, leg)| leg.name.as_str())
                .collect::<BTreeSet<_>>()
        });
        let planner = eligible.as_ref().and_then(|_| {
            model::display_name(&o.plan, &workflow.root["jobs"][&o.plan], &json!({})).ok()
        });
        let history = match timing.github.measure(Instant::now, || {
            history::recent(
                &repo,
                path,
                current,
                o.max_age,
                deadline,
                &github,
                eligible.as_ref().map(|legs| history::Planned {
                    legs,
                    planner: planner.as_deref(),
                    receipts: receipts.as_ref(),
                }),
            )
        }) {
            Ok(history) => history,
            Err(reason) => return Ok(no_history(&reason, Some(&github))),
        };
        let gh = GhCtx::from_env()?;
        let proofs = Store::new(dir.clone());
        let jobs = JobStore::new(dir);
        let workflow_paths = BTreeSet::from([workflow.path.clone()]);
        let workflow_tree = SourceTree {
            paths: &workflow_paths,
            current: current_tree(sha, &workflow_paths, false, deadline),
        };
        let setup_tree = SourceTree {
            paths: &o.setup_inputs,
            current: current_tree(sha, &o.setup_inputs, true, deadline),
        };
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
            protected_from_git: std::env::var("STOOP_PLAN_PROTECTED_FROM_GIT").as_deref()
                == Ok("1"),
        };
        let order = if managed.is_some() {
            managed_order(&entries, &history)
        } else {
            Vec::new()
        };
        let mut sources = Sources {
            repo: &repo,
            workflow: &workflow,
            history: &history,
            relay,
            receipts: receipts.as_ref(),
            lookup: Lookup::default(),
            managed,
            managed_candidates: BTreeMap::new(),
            candidate_failures: CandidateFailures::default(),
            github: &github,
            timing,
            managed_blobs: BTreeMap::new(),
            source_matches: BTreeMap::new(),
            scope,
            deadline,
            final_deadline,
            neutral: &o.neutral,
            workflow_tree,
            setup_tree,
            ctx,
        };
        if sources.managed.is_none() {
            return Ok(select(&entries, |id, leg| sources.decide_peer(id, leg)));
        }
        // Store results by the original eligible-leg position. Neither
        // reports nor the output matrix may inherit the scheduling order.
        let history_ms = millis(sources.timing.github.spent);
        let (mut decisions, reach) = sources.discover(&order);
        let proven = order
            .iter()
            .filter(|v| decisions[v.index].is_ok())
            .collect::<Vec<_>>();
        sources.managed_candidates.clear();
        sources.managed_blobs.clear();
        let revalidation = Instant::now();
        revalidate_managed(
            sources
                .managed
                .as_ref()
                .ok_or(CandidateFailures::UNAVAILABLE)?,
            &mut sources.lookup,
            &mut sources.candidate_failures,
            &mut decisions,
            order.iter().map(|v| v.index),
            final_deadline,
        );
        // The window ends with the last remote read. What follows is CPU only.
        let revalidation_ms = millis(revalidation.elapsed());
        let line = sources.timing.line(Instant::now(), &sources.lookup);
        let mut kept = 0;
        let mut omitted_commands = 0;
        let mut stopped = 0;
        for visit in proven {
            match &decisions[visit.index] {
                Ok(_) => {
                    kept += 1;
                    omitted_commands += visit.leg.commands.len();
                }
                Err(reason)
                    if reason == "budget exhausted"
                        || reason.starts_with(CandidateFailures::UNAVAILABLE) =>
                {
                    stopped += 1
                }
                Err(_) => {}
            }
        }
        let mut decisions = decisions.into_iter();
        let mut plan = select(&entries, |_, _| {
            decisions.next().expect("one decision per eligible leg")
        });
        let failures = &sources.candidate_failures;
        plan.report["pass_lookup"] = sources.lookup.report(
            failures.refused.len(),
            failures.throttled || failures.discovery_throttled,
        );
        let counts = &plan.report["pass_lookup"];
        plan.reach = Some(json!({
            "legs":reach.legs, "commands":reach.commands,
            "first_pass":reach.first_pass,
            "second_pass":{"legs":reach.older,"unreached":reach.older_unreached},
            "keys":sources.lookup.reach(), "github":sources.github.usage(),
            "receipts":sources.receipts.as_ref().map(|cache| cache.telemetry()),
            "service":{"index_requests":counts["discovery_requests"],"index_pages":counts["discovery_pages"],"blobs":line.blob_gets},
            "ms":{"history":history_ms,"receipts":sources.receipts.as_ref().map_or(0, |cache| cache.millis()),"local":millis(reach.local),"index":line.discovery_ms,
                  "admission":millis(reach.admission),"proof":millis(reach.proof),
                  "revalidation":revalidation_ms},
            "revalidation":{"legs":reach.legs.proven,"kept":kept,"stopped":stopped,
                "vetoed":reach.legs.proven - kept - stopped,"omitted_commands":omitted_commands},
        }));
        plan.timing = Some(line);
        Ok(plan)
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
            if let Some(counts) = report.get("pass_lookup") {
                eprintln!("stoop: ci-plan-candidates-v1 {counts}");
            }
            if let Some(timing) = &plan.timing {
                eprintln!("stoop: ci-plan-timing-v1 {timing}");
            }
            if let Some(reach) = &plan.reach {
                eprintln!("stoop: ci-plan-reach-v1 {reach}");
            }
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
    if o.format == "github" && !plan.sources.is_empty() {
        crate::ledger::append_sources(plan.sources);
    }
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
    use crate::pass::{BatchError, BatchPage, BatchResult, CallError, Candidate, CandidateQuery};
    use crate::stepkey;
    use std::collections::BTreeSet;

    #[test]
    fn mismatch_diagnostic_names_only_tracked_unprotected_inputs() {
        let input = (2, "apps/example/test.mjs".to_owned(), "changed".to_owned());
        assert_eq!(
            mismatch_diagnostic(42, Some(&input), |_| true),
            Some(json!({"run": 42, "step": 2, "input": "apps/example/test.mjs"}))
        );
        assert_eq!(
            mismatch_diagnostic(42, Some(&input), |_| false),
            Some(json!({"run": 42, "step": 2, "input": null}))
        );
        for path in [".env", "../secret", "/absolute"] {
            let input = (1, path.to_owned(), "changed".to_owned());
            assert_eq!(
                mismatch_diagnostic(42, Some(&input), |_| panic!("unsafe path checked")),
                Some(json!({"run": 42, "step": 1, "input": null}))
            );
        }
        assert!(mismatch_diagnostic(42, None, |_| true).is_none());
    }

    fn receipt_fixture(outcomes: Vec<crate::pass::ReceiptOutcome>) -> crate::pass::JobReceipt {
        crate::pass::JobReceipt {
            v: 1,
            job: "test".into(),
            sha: "a".repeat(40),
            leg: None,
            outcomes,
            sources: Vec::new(),
        }
    }

    #[test]
    fn managed_receipt_requires_ordered_complete_producer() {
        use crate::pass::ReceiptOutcome::*;
        let a = format!("sh-{}", "a".repeat(20));
        let b = format!("sh-{}", "b".repeat(20));
        let proof = format!("p-{}", "c".repeat(32));
        let keys = vec![a.clone(), b.clone()];
        let row = receipt_fixture(vec![
            Recorded {
                key: a.clone(),
                proof: proof.clone(),
            },
            Replayed {
                key: b.clone(),
                proof: proof.clone(),
            },
        ]);
        let parsed = managed_receipt(&row, &keys, true).unwrap();
        let steps = parsed.steps.unwrap();
        assert_eq!(steps[0].how, StepHow::Ran);
        assert_eq!(steps[1].how, StepHow::Skipped);
        assert!(managed_receipt(&row, &[b.clone(), a.clone()], true).is_err());
        let partial = receipt_fixture(vec![Recorded {
            key: a.clone(),
            proof: proof.clone(),
        }]);
        assert!(managed_receipt(&partial, &keys, true).is_err());
        let parsed = managed_receipt(&partial, &keys, false).unwrap();
        assert_eq!(parsed.outcomes[&b], vec![LaterOutcome::Unknown]);
        assert_eq!(
            later_veto(&keys, &parsed.outcomes, |_| false),
            LaterVeto::Unknown
        );
        let foreign = receipt_fixture(vec![Recorded {
            key: format!("sh-{}", "f".repeat(20)),
            proof,
        }]);
        assert!(managed_receipt(&foreign, &keys, false).is_err());
    }

    #[test]
    fn managed_replay_never_clears_failure_or_unknown() {
        use crate::pass::ReceiptOutcome::*;
        let key = format!("sh-{}", "a".repeat(20));
        let proof = format!("p-{}", "b".repeat(32));
        let signature = format!("s-{}", "c".repeat(64));
        for first in [
            Unknown { key: key.clone() },
            Failed {
                key: key.clone(),
                signature: signature.clone(),
            },
        ] {
            let row = receipt_fixture(vec![
                first,
                Replayed {
                    key: key.clone(),
                    proof: proof.clone(),
                },
            ]);
            assert!(managed_receipt(&row, std::slice::from_ref(&key), true).is_err());
            let parsed = managed_receipt(&row, std::slice::from_ref(&key), false).unwrap();
            assert_ne!(
                later_veto(std::slice::from_ref(&key), &parsed.outcomes, |_| false),
                LaterVeto::Clear
            );
        }
        let row = receipt_fixture(vec![Recorded {
            key: key.clone(),
            proof: proof.clone(),
        }]);
        let parsed = managed_receipt(&row, std::slice::from_ref(&key), false).unwrap();
        assert_eq!(
            later_veto(std::slice::from_ref(&key), &parsed.outcomes, |_| true),
            LaterVeto::Unknown
        );
        let row = receipt_fixture(vec![
            Unknown { key: key.clone() },
            Recorded {
                key: key.clone(),
                proof,
            },
        ]);
        let parsed = managed_receipt(&row, std::slice::from_ref(&key), false).unwrap();
        assert_eq!(
            later_veto(std::slice::from_ref(&key), &parsed.outcomes, |_| false),
            LaterVeto::Unknown
        );
    }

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
            source: None,
            managed_source: false,
            reused: Vec::new(),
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
                    source: None,
                    managed_source: false,
                    reused: Vec::new(),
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
        assert_eq!(
            active.log[0]["entry"]["declared_runner_class"],
            "github-linux-x64"
        );
        assert!(active.log[0]["entry"].get("runs_on").is_none());
        assert_eq!(active.report["what_if"], false);
        assert_eq!(active.log[0]["what_if"], false);
    }

    #[test]
    fn runner_mapping_does_not_substitute_a_github_price_for_the_declared_pool() {
        let text = r#"name: CI
on: push
jobs:
  planner:
    runs-on: ubuntu-latest
    outputs:
      skip: ${{ steps.plan.outputs.skip }}
    steps:
      - id: plan
        shell: bash
        run: stoop plan --ci --format github --runner POOL=linux/x86_64
  test:
    needs: planner
    if: ${{ !cancelled() && (needs.planner.result != 'success' || !contains(needs.planner.outputs.skip, ',test,')) }}
    runs-on: POOL
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: jwaldrip/stoop@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          scope: test
      - name: Check
        shell: stoop sh {0}
        run: cargo test
"#;
        for (pool, class) in [
            (
                "nscloud-ubuntu-24.04-amd64-2x4",
                Some("namespace-linux-amd64-2x4"),
            ),
            ("custom-pool", None),
        ] {
            let args = options(&[
                "--format".into(),
                "github".into(),
                "--runner".into(),
                format!("{pool}=linux/x86_64").into(),
            ])
            .unwrap();
            let w =
                workflow::parse(".github/workflows/ci.yml", &text.replace("POOL", pool)).unwrap();
            let entries = model::planning_inventory(
                &w,
                "planner",
                &args.matrices,
                None,
                &args.runners,
                &args.neutral,
            )
            .unwrap();
            assert!(wired(&w, &entries, "planner", &args.argv));
            assert_eq!(entries[0].legs[0].runner, "ubuntu-latest");
            let plan = select(&entries, |_, leg| {
                Ok(timed(
                    "https://github.com/example/project/actions/runs/10/job/20",
                    leg,
                ))
            });
            let receipt = &plan.log[0]["entry"];
            assert_eq!(receipt["decision"], "skip", "{receipt}");
            assert_eq!(receipt["declared_runner_class"], json!(class));
            assert!(receipt.get("runner_class").is_none());
            assert!(!receipt.to_string().contains(pool));
            assert!(!plan.outputs.contains("runner_class"));
            assert!(!plan.report.to_string().contains("runner_class"));
        }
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
    fn only_managed_plans_reserve_time_inside_the_original_budget() {
        let now = Instant::now();
        for seconds in [1, 60, 300] {
            let budget = Duration::from_secs(seconds);
            let end = now + budget;
            assert_eq!(plan_deadlines(now, budget, false), (end, end));
            let (discovery, refresh) = plan_deadlines(now, budget, true);
            assert_eq!(refresh, end);
            assert!(now < discovery && discovery < refresh);
        }
    }

    // A clock that moves only when the test says so, so every span is exact.
    struct Stopwatch(std::cell::Cell<Instant>);

    impl Stopwatch {
        fn new() -> Self {
            Self(std::cell::Cell::new(Instant::now()))
        }

        fn now(&self) -> Instant {
            self.0.get()
        }

        fn pass(&self, span: Duration) {
            self.0.set(self.0.get() + span);
        }
    }

    // A candidate service whose every answer takes `cost` on the test clock.
    struct Paged<'a> {
        clock: &'a Stopwatch,
        cost: Duration,
    }

    impl BatchClient for Paged<'_> {
        fn batch_candidates(
            &self,
            queries: &[CandidateQuery],
            _: Option<Instant>,
        ) -> Result<Vec<BatchResult>, BatchError> {
            self.clock.pass(self.cost);
            Ok(queries
                .iter()
                .map(|query| BatchResult {
                    key: query.key.clone(),
                    cursor: query.cursor.clone(),
                    page: Some(BatchPage {
                        candidates: Vec::new(),
                        next_cursor: None,
                    }),
                    refusal: None,
                })
                .collect())
        }

        fn candidates(&self, _: &str, _: Instant) -> Result<Vec<Candidate>, CallError> {
            panic!("a batch answer must not switch protocols")
        }

        fn now(&self) -> Instant {
            self.clock.now()
        }
    }

    // One key read in discovery and again from scratch in revalidation, as a
    // plan does. Each phase costs what its argument says.
    fn read_twice(
        clock: &Stopwatch,
        discovery: Duration,
        revalidation: Duration,
    ) -> Lookup<'static> {
        let deadline = clock.now() + Duration::from_secs(600);
        let mut lookup = Lookup::new(["key"]);
        let service = Paged {
            clock,
            cost: discovery,
        };
        lookup.fetch(&service, "key", |_| false, deadline).unwrap();
        lookup.begin_revalidation(["key"]);
        let service = Paged {
            clock,
            cost: revalidation,
        };
        lookup.fetch(&service, "key", |_| false, deadline).unwrap();
        lookup
    }

    #[test]
    fn a_tally_counts_each_call_and_sums_its_time_even_when_the_call_fails() {
        let clock = Stopwatch::new();
        let mut tally = Tally::default();
        assert_eq!((tally.calls, tally.spent), (0, Duration::ZERO));
        let refused = tally.measure(
            || clock.now(),
            || {
                clock.pass(Duration::from_millis(40));
                Err::<u8, _>("refused")
            },
        );
        assert_eq!(refused, Err("refused"));
        assert_eq!((tally.calls, tally.spent), (1, Duration::from_millis(40)));
        let value = tally.measure(
            || clock.now(),
            || {
                clock.pass(Duration::from_micros(25_500));
                7
            },
        );
        assert_eq!(value, 7);
        assert_eq!(
            (tally.calls, tally.spent),
            (2, Duration::from_micros(65_500))
        );
        // A call that costs no time still happened.
        tally.measure(|| clock.now(), || ());
        assert_eq!(
            (tally.calls, tally.spent),
            (3, Duration::from_micros(65_500))
        );
        // Work done outside a measured call is not added to it.
        clock.pass(Duration::from_secs(9));
        assert_eq!(tally.spent, Duration::from_micros(65_500));
    }

    #[test]
    fn the_timing_line_reports_every_field_exactly_and_rounds_down() {
        let clock = Stopwatch::new();
        let mut timing = Timing::new(clock.now());
        // Three blob downloads take 1.2509 s in all and five GitHub calls 2.5 s.
        for micros in [400_900, 450_000, 400_000] {
            timing
                .blob
                .measure(|| clock.now(), || clock.pass(Duration::from_micros(micros)));
        }
        for _ in 0..5 {
            timing
                .github
                .measure(|| clock.now(), || clock.pass(Duration::from_millis(500)));
        }
        // Candidate pages took 1.2 s in discovery and 300.5 ms in revalidation.
        let lookup = read_twice(
            &clock,
            Duration::from_millis(1_200),
            Duration::from_micros(300_500),
        );
        // The rest of the window, 1.098599 s, was local work nobody measured.
        clock.pass(Duration::from_micros(1_098_599));
        let line = timing.line(clock.now(), &lookup);
        assert_eq!(
            line,
            TimingLine {
                window_ms: 6_349,
                discovery_ms: 1_200,
                revalidation_ms: 300,
                blob_gets: 3,
                blob_ms: 1_250,
                github_calls: 5,
                github_ms: 2_500,
            }
        );
        assert_eq!(
            line.to_string(),
            concat!(
                r#"{"window_ms":6349,"discovery_ms":1200,"revalidation_ms":300,"#,
                r#""blob_gets":3,"blob_ms":1250,"github_calls":5,"github_ms":2500}"#
            )
        );
        // The reads in the line can never add up to more than its window.
        assert!(
            line.discovery_ms + line.revalidation_ms + line.blob_ms + line.github_ms
                <= line.window_ms
        );
        let parsed: Value = serde_json::from_str(&line.to_string()).unwrap();
        let object = parsed.as_object().unwrap();
        assert_eq!(object.len(), 7);
        assert!(object.values().all(Value::is_u64));
    }

    #[test]
    fn concurrent_blobs_and_serial_fallback_charge_only_download_time() {
        let t = Instant::now();
        let at = |ms| t + Duration::from_millis(ms);
        let mut timing = Timing::new(t);
        timing.downloads = vec![(at(8), at(20)), (at(4), at(14)), (at(20), at(23))];
        timing.finish_downloads();
        timing.finish_downloads();
        let line = timing.line(at(25), &Lookup::default());
        assert_eq!((line.blob_gets, line.blob_ms, line.github_ms), (3, 19, 0));
    }

    #[test]
    fn a_plan_that_never_read_anything_reports_zeros_and_a_clock_never_runs_backward() {
        let clock = Stopwatch::new();
        let timing = Timing::new(clock.now());
        let line = timing.line(clock.now(), &Lookup::default());
        assert_eq!(
            line.to_string(),
            concat!(
                r#"{"window_ms":0,"discovery_ms":0,"revalidation_ms":0,"#,
                r#""blob_gets":0,"blob_ms":0,"github_calls":0,"github_ms":0}"#
            )
        );
        // An end that precedes the start is a zero window, not an overflow.
        let later = Timing::new(clock.now() + Duration::from_secs(5));
        assert_eq!(later.line(clock.now(), &Lookup::default()).window_ms, 0);
        assert_eq!(millis(Duration::from_micros(999)), 0);
        assert_eq!(millis(Duration::from_micros(1_999)), 1);
        assert_eq!(millis(Duration::MAX), u64::MAX);
    }

    #[test]
    fn failed_history_counts_commands_per_eligible_leg_without_reporting_an_unknown_cap() {
        let mut entries = inventory();
        let legs = &mut entries[0].legs;
        legs[0].commands.push("another".into());
        legs[1].unresolved = Some("invalid".into());
        let line = Reach::no_history(
            &entries,
            "GitHub request budget exhausted",
            Instant::now() + Duration::from_secs(10),
            None,
        );
        assert_eq!(line["legs"]["eligible"], 4);
        assert_eq!(line["commands"]["eligible"], 5);
        assert_eq!(line["commands"]["unreached"]["github_requests"], 5);
        assert_eq!(line["commands"]["reached"], 0);
        assert_eq!(line["first_pass"], json!({"legs":0,"commands":0}));
        assert!(line.get("github").is_none());
        let line = Reach::no_history(&entries, "unavailable", Instant::now(), None);
        assert_eq!(line["legs"]["unreached"]["wall"], 4);
    }

    #[test]
    fn an_unfinished_older_search_keeps_the_whole_legs_first_pass() {
        let mut entries = inventory();
        for leg in &mut entries[0].legs[..2] {
            leg.commands.push("another".into());
        }
        let mut reach = Reach::default();
        for visit in managed_order(&entries, &[]) {
            let reason = if visit.index < 2 {
                "GitHub request budget exhausted"
            } else {
                "input-changed"
            };
            let _ = reach.record(&visit, Gate::Proof, Err(reason.into()), visit.index == 0);
        }
        assert_eq!(reach.commands.eligible, 7);
        assert_eq!(reach.commands.reached, 3);
        assert_eq!(reach.first_pass.legs, 4);
        assert_eq!(reach.first_pass.commands, 5);
    }

    #[test]
    fn latest_success_orders_work_without_reassigning_leg_indices() {
        let entries = inventory();
        let row = |i: usize, success, elapsed| PastJob {
            run_id: 10,
            attempt: 1,
            job_id: 20 + i as u64,
            sha: "a".repeat(40),
            pr_head: None,
            name: entries[0].legs[i].name.clone(),
            url: String::new(),
            elapsed,
            success,
            job_success: success,
            job_cancelled: false,
            inert: false,
            steps: Vec::new(),
            step_conclusions: Vec::new(),
        };
        let history = [
            row(0, true, None),
            row(1, false, Some(100)),
            row(1, true, Some(10)),
            row(2, true, Some(30)),
            row(3, true, Some(30)),
            row(4, true, Some(0)),
            row(0, true, Some(300)),
        ];
        let order = managed_order(&entries, &history);
        assert_eq!(
            order.iter().map(|v| v.index).collect::<Vec<_>>(),
            [2, 3, 1, 4, 0]
        );
        let keys = managed_lookup(order.iter().map(|v| v.leg));
        let command = |i: usize| entries[0].legs[i].commands[0].as_str();
        assert_eq!(
            keys.fill(command(2), |_| false),
            [2, 3, 1, 4, 0].map(command)
        );
    }

    #[test]
    fn late_revalidation_cannot_authorize_a_skip_or_discard_completed_legs() {
        use crate::pass::{
            BatchError, BatchPage, BatchResult, CallError, Candidate, CandidateQuery,
        };
        use std::cell::Cell;

        struct Timed {
            now: Cell<Instant>,
            candidate: Candidate,
            calls: Cell<usize>,
            pauses: Cell<usize>,
            can_pause: bool,
        }

        impl BatchClient for Timed {
            fn pause_for_retry(&self, _: Instant, _: Instant) -> bool {
                self.pauses.set(self.pauses.get() + 1);
                self.can_pause
            }
            fn now(&self) -> Instant {
                self.now.get()
            }

            fn candidates(&self, _: &str, _: Instant) -> Result<Vec<Candidate>, CallError> {
                panic!("a timeout must not switch protocols")
            }

            fn batch_candidates(
                &self,
                queries: &[CandidateQuery],
                deadline: Option<Instant>,
            ) -> Result<Vec<BatchResult>, BatchError> {
                self.calls.set(self.calls.get() + 1);
                if self.calls.get() == 2 {
                    assert_eq!(queries.len(), 1);
                    assert_eq!(queries[0].key, "slow");
                    // Even an exact match returned at the deadline is late.
                    self.now.set(deadline.unwrap());
                }
                Ok(queries
                    .iter()
                    .map(|query| {
                        let partial = query.key == "slow" && self.calls.get() == 1;
                        BatchResult {
                            key: query.key.clone(),
                            cursor: query.cursor.clone(),
                            page: Some(BatchPage {
                                candidates: if partial {
                                    Vec::new()
                                } else {
                                    vec![self.candidate.clone()]
                                },
                                next_cursor: partial.then(|| format!("s-{}", "0".repeat(64))),
                            }),
                            refusal: None,
                        }
                    })
                    .collect())
            }
        }

        for (continuation, throttled, can_pause) in [
            (true, false, true),
            (false, false, true),
            (true, true, true),
            (false, true, false),
        ] {
            let client = Timed {
                pauses: Cell::new(0),
                can_pause,
                now: Cell::new(Instant::now()),
                candidate: serde_json::from_value(json!({
                    "signature":format!("s-{}", "1".repeat(64)),
                    "origin":{"run_id":"10","run_attempt":1},
                    "proof_hash":"2".repeat(64),
                    "contested_by":null,
                    "pathset":{"id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)},
                    "content":format!("c-{}", "4".repeat(64)),
                }))
                .unwrap(),
                calls: Cell::new(0),
            };
            let width = if continuation { 3 } else { 17 };
            let mut keys: Vec<_> = (0..width).map(|i| format!("key-{i}")).collect();
            // With reversed priority, the first canonical leg is last in
            // the second batch. Its failed refresh must not move to leg 16.
            let slow = if continuation { 1 } else { 0 };
            keys[slow] = "slow".into();
            let mut lookup = Lookup::new(keys.iter().map(String::as_str));
            let mut decisions: Vec<_> = keys
                .iter()
                .map(|key| {
                    Ok(Proven {
                        url: String::new(),
                        source: None,
                        managed_source: false,
                        reused: Vec::new(),
                        durations: vec![None],
                        managed: vec![ManagedSelection {
                            key: key.clone(),
                            run_id: "10".into(),
                            attempt: 1,
                            checkout: None,
                            signature: client.candidate.pass.signature.clone(),
                            pathset: client.candidate.pathset.clone(),
                            content: client.candidate.content.clone(),
                            hash: client.candidate.pass.proof_hash.clone(),
                            reuse: None,
                        }],
                        later_managed: Vec::new(),
                    })
                })
                .collect();
            let (discovery, end) = plan_deadlines(client.now(), Duration::from_secs(1), true);
            client.now.set(discovery);
            let mut failures = CandidateFailures {
                throttled,
                ..Default::default()
            };
            revalidate_managed(
                &client,
                &mut lookup,
                &mut failures,
                &mut decisions,
                (0..width).rev(),
                end,
            );
            assert_eq!(client.pauses.get(), usize::from(throttled));
            assert_eq!(failures.discovery_throttled, throttled);
            if !can_pause {
                assert_eq!(client.calls.get(), 0);
                assert!(decisions
                    .iter()
                    .all(|d| d.as_ref().err().map(String::as_str)
                        == Some(CandidateFailures::THROTTLED)));
                continue;
            }
            assert_eq!(client.calls.get(), 2);
            for (i, decision) in decisions.into_iter().enumerate() {
                assert_eq!(
                    decision.err().as_deref(),
                    (i == slow).then_some("budget exhausted")
                );
            }
        }
    }

    #[test]
    fn only_gated_resolved_legs_supply_batch_keys_in_first_seen_order() {
        let mut entries = inventory();
        let legs = &mut entries[0].legs;
        legs[0].commands = vec!["third".into(), "first".into()];
        legs[1].unresolved = Some("unresolved".into());
        legs[2].commands = vec!["third".into(), "second".into()];
        legs.truncate(3);
        let mut ungated = inventory().remove(0);
        ungated.gated = false;
        entries.push(ungated);
        let mut blocked = inventory().remove(0);
        blocked.reason = Some("not plannable".into());
        entries.push(blocked);
        let lookup = managed_lookup(managed_order(&entries, &[]).iter().map(|v| v.leg));
        assert_eq!(
            lookup.fill("first", |_| false),
            ["third", "first", "second"]
        );
    }

    #[test]
    fn candidate_refusals_are_per_command_except_explicit_throttles() {
        let error = |code: &str| crate::pass::CallError {
            code: code.into(),
            message: String::new(),
        };
        let mut failures = CandidateFailures::default();
        let unavailable = "hosted pass service unavailable";
        for code in ["too_large", "unavailable", "invalid"] {
            assert_eq!(failures.record(code, &error(code)), unavailable);
            assert_eq!(failures.blocked(code), Some(unavailable));
            assert_eq!(failures.blocked("independent"), None);
        }
        assert_eq!(
            failures.record("third", &error("rate_limited")),
            "hosted pass service unavailable: rate limited"
        );
        for key in ["third", "independent"] {
            assert_eq!(
                failures.blocked(key),
                Some("hosted pass service unavailable: rate limited earlier in this plan")
            );
        }
        assert_eq!(failures.blocked("invalid"), Some(unavailable));
    }

    #[test]
    fn rejection_keeps_the_furthest_check_and_the_newest_tie() {
        let mut reason = Rejection::NoRecording;
        reason.note(Rejection::NoProducer);
        reason.note(Rejection::Unattested);
        reason.note(Rejection::ChangedSource { setup: false });
        assert_eq!(
            reason.ranked().1,
            "no candidate: no hosted pass from a prior run of this job"
        );
        reason.note(Rejection::Recording("input-changed".into()));
        reason.note(Rejection::Recording(
            "no exact recorded step receipts".into(),
        ));
        reason.note(Rejection::MissingStep);
        assert_eq!(reason.ranked().1, "input-changed");
    }

    #[test]
    fn remote_comparison_only_resolves_an_unreadable_prior_tree() {
        let workflow_paths = BTreeSet::from([".github/workflows/test.yml".to_owned()]);
        let setup_paths = BTreeSet::from(["prepare".to_owned()]);
        let listing = |mode: &str, id: char, path: &str| {
            format!("{mode} blob {}\t{path}\0", id.to_string().repeat(40)).into_bytes()
        };
        let workflow = SourceTree {
            paths: &workflow_paths,
            current: Some(listing("100644", 'a', ".github/workflows/test.yml")),
        };
        let mut setup = SourceTree {
            paths: &setup_paths,
            current: Some(listing("100755", 'b', "prepare")),
        };
        let compare = |setup: &SourceTree<'_>,
                       prior_workflow: Option<Vec<u8>>,
                       prior_setup: Option<Vec<u8>>| {
            compare_trees(&workflow, Some(setup), |paths| {
                if paths == &workflow_paths {
                    prior_workflow.clone()
                } else {
                    prior_setup.clone()
                }
            })
        };
        let wf = || workflow.current.clone();
        let script = || Some(listing("100755", 'b', "prepare"));
        assert_eq!(compare(&setup, wf(), script()), Some(true));
        assert_eq!(compare(&setup, None, script()), None);
        assert_eq!(compare(&setup, wf(), None), None);
        assert_eq!(compare(&setup, Some(Vec::new()), None), Some(false));
        assert_eq!(
            compare(
                &setup,
                Some(listing("100755", 'a', ".github/workflows/test.yml")),
                None
            ),
            Some(false)
        );
        for mismatch in [
            Vec::new(),
            listing("100644", 'b', "prepare"),
            listing("100755", 'c', "prepare"),
            listing("100755", 'b', "other"),
        ] {
            assert_eq!(compare(&setup, None, Some(mismatch)), Some(false));
        }
        setup.current = None;
        assert_eq!(compare(&setup, None, None), Some(false));
    }

    #[test]
    fn shell_proof_requires_the_same_repository_job_attempt_and_revision() {
        let scope = "example/project";
        let mut inventory = inventory();
        let leg = &mut inventory[0].legs[0];
        let identity = stepkey::ShellIdentity::new(
            &blake3::hash(b"cargo test"),
            leg.directories[0].clone(),
            &[],
            leg.identities[0].clone(),
        );
        leg.commands[0] = identity.key(Some(scope)).unwrap();
        let sha = "a".repeat(40);
        let source = proof::actions_source(scope, 10, 1, "test", &sha);
        let p: proof::Proof = serde_json::from_value(json!({
            "created":1, "env":{}, "inputs":[], "cwd":leg.directories[0],
            "scope":scope, "actions_source":source, "shell_identity":identity, "view":"view",
            "argv":["bash","--noprofile","--norc","-eo","pipefail","--","script"]
        }))
        .unwrap();
        assert_eq!(verify_command(&p, &source, scope, leg, 0), Ok(()));
        for wrong in [
            proof::actions_source("example/fork", 10, 1, "test", &sha),
            proof::actions_source(scope, 11, 1, "test", &sha),
            proof::actions_source(scope, 10, 2, "test", &sha),
            proof::actions_source(scope, 10, 1, "lint", &sha),
            proof::actions_source(scope, 10, 1, "test", &"b".repeat(40)),
        ] {
            assert!(verify_command(&p, &wrong, scope, leg, 0).is_err());
        }
        assert!(verify_command(&p, &source, "example/fork", leg, 0).is_err());
    }

    #[test]
    fn only_definitive_later_outcomes_stop_the_log_search() {
        use LaterOutcome::{Failed, Passed, Skipped, Unbound, Unknown};
        use LaterVeto::{Clear, CompareFailure, Unknown as Veto};
        let keys = ["b".to_owned(), "a".to_owned()];
        let pass = || Passed("digest".into());
        let fail = || Failed("signature".into());
        for (first, second, expected) in [
            (vec![], vec![], Clear),
            (vec![Skipped], vec![Skipped], Clear),
            (vec![pass()], vec![Skipped], Clear),
            (vec![pass()], vec![pass()], Veto),
            (vec![Unbound], vec![], Veto),
            (vec![Unknown, pass()], vec![], Veto),
            (vec![fail()], vec![Unknown], CompareFailure),
            (vec![Unknown], vec![fail()], Veto),
            (vec![fail(), Unknown], vec![], CompareFailure),
        ] {
            let outcomes = BTreeMap::from([
                (keys[0].clone(), first),
                (keys[1].clone(), second),
                ("unrelated".into(), vec![Unknown]),
            ]);
            assert_eq!(
                later_veto(&keys, &outcomes, |key| key == "a"),
                expected,
                "{outcomes:?}"
            );
        }
    }

    #[test]
    fn retained_pr_checkout_is_bound_and_must_survive_the_final_read() {
        let sha = "a".repeat(40);
        let hash = "5".repeat(64);
        let row: crate::pass::Candidate = serde_json::from_value(json!({
            "signature":format!("s-{}", "1".repeat(64)),
            "origin":{"run_id":"11","run_attempt":1},
            "proof_hash":"2".repeat(64),
            "contested_by":null,
            "pathset":{"id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)},
            "content":format!("c-{}", "4".repeat(64)),
            "producers":[{
                "origin":{"run_id":"10","run_attempt":2},
                "proof_hash":hash,
                "pr_checkout":{"sha":sha, "job_id":"20"}
            }]
        }))
        .unwrap();
        let rows = [std::slice::from_ref(&row)];
        assert_eq!(checked_merge(rows, "10", 2, "20"), Ok(sha.as_str()));
        let checkout = crate::pass::PrCheckout {
            sha,
            job_id: "20".into(),
        };
        let available = |run, attempt, expected| {
            producer_evidence(rows[0], run, attempt, expected)
                .next()
                .is_some()
        };
        assert!(available("11", 1, None));
        assert!(!available("11", 2, None));
        assert!(!available("11", 1, Some(&checkout)));
        assert!(available("10", 2, Some(&checkout)));
        assert!(!available("10", 2, None));
        assert!(!available("10", 1, Some(&checkout)));
        let mut wrong = checkout.clone();
        wrong.job_id = "21".into();
        assert!(!available("10", 2, Some(&wrong)));
        let mut wrong = checkout.clone();
        wrong.sha = "b".repeat(40);
        assert!(!available("10", 2, Some(&wrong)));
        assert_eq!(
            checked_merge(rows, "10", 1, "20"),
            Err(Rejection::NoProducer)
        );
        assert_eq!(
            checked_merge(rows, "10", 2, "21"),
            Err(Rejection::Unattested)
        );
        let mut selection = ManagedSelection {
            key: "sh-test".into(),
            run_id: "10".into(),
            attempt: 2,
            checkout: Some(checkout),
            signature: row.pass.signature.clone(),
            pathset: row.pathset.clone(),
            content: row.content.clone(),
            hash,
            reuse: None,
        };
        assert!(selection.revalidate(rows[0]).is_ok());
        let mut updated = row.clone();
        updated.producers.clear();
        assert_eq!(
            selection.revalidate(&[updated]),
            Err("hosted pass unavailable or contested")
        );
        let mut contested = row.clone();
        contested.pass.contested_by = Some(row.pass.origin.clone());
        let disputed = [row.clone(), contested];
        assert!(producer_evidence(&disputed, "11", 1, None).next().is_none());
        assert!(selection.revalidate(&disputed).is_err());
        selection.hash = row.pass.proof_hash.clone();
        assert!(selection.revalidate(rows[0]).is_err());
        selection.checkout = None;
        selection.run_id = "11".into();
        selection.attempt = 1;
        assert!(selection.revalidate(rows[0]).is_ok());
        selection.attempt = 2;
        assert!(selection.revalidate(rows[0]).is_err());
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
            elapsed: None,
            success: true,
            job_success: true,
            job_cancelled: false,
            inert: false,
            steps: Vec::new(),
            step_conclusions: Vec::new(),
        };
        let keys = ["sh-first".to_owned(), "sh-cached".to_owned()];
        let mut index = BTreeMap::from([(keys[0].clone(), rows.clone())]);
        let bound = Sources::bound_job(&job, &keys, &index);
        let digest = format!("p-{}", "d".repeat(32));
        let log = format!(
            "2026-01-01T00:00:00Z {PREFIX}test {merge} sh-first {digest}\n2026-01-01T00:00:01Z stoop: skip sh-cached: unchanged\n"
        );
        let outcomes = later_outcomes(&log, &bound, "test", &keys, None).unwrap();
        assert_eq!(outcomes["sh-first"], [LaterOutcome::Passed(digest)]);
        assert_eq!(outcomes["sh-cached"], [LaterOutcome::Skipped]);
        assert!(receipts(&bound, "test", &keys, &log, None).is_none());
        index.insert(keys[1].clone(), vec![row(&other, "20")]);
        assert!(Sources::bound_job(&job, &keys, &index).sha.is_empty());
        assert_eq!(
            checked_merge([rows.as_slice()], "10", 1, "20"),
            Ok(merge.as_str())
        );
        assert_eq!(
            checked_merge([rows.as_slice()], "10", 2, "20"),
            Err(Rejection::NoProducer)
        );
        assert_eq!(
            checked_merge([rows.as_slice()], "11", 1, "20"),
            Err(Rejection::NoProducer)
        );
        rows.push(row(&other, "20"));
        index.insert(keys[0].clone(), rows.clone());
        assert!(Sources::bound_job(&job, &keys, &index).sha.is_empty());
        rows.pop();
        rows[0].pass.contested_by = Some(rows[1].pass.origin.clone());
        assert_eq!(
            checked_merge([rows.as_slice()], "10", 1, "20"),
            Err(Rejection::NoProducer)
        );
        let mut head = job.clone();
        head.pr_head = Some(merge.clone());
        index.clear();
        index.insert(keys[0].clone(), vec![row(&merge, "20")]);
        assert!(Sources::bound_job(&head, &keys, &index).sha.is_empty());
        let mut queue = job;
        queue.pr_head = None;
        queue.sha = other;
        assert_eq!(Sources::bound_job(&queue, &keys, &index).sha, queue.sha);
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
            elapsed: None,
            success: false,
            job_success: false,
            job_cancelled: false,
            inert: false,
            steps: Vec::new(),
            step_conclusions: Vec::new(),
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
            None,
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
            later_outcomes(&line(&fail(&other, &signature)), &job, "test", &keys, None).unwrap();
        assert!(outcomes.is_empty());
        let outcomes = later_outcomes(
            &line(&format!("stoop: run {key}: no pass")),
            &job,
            "test",
            &keys,
            None,
        )
        .unwrap();
        assert_eq!(outcomes[&key], vec![LaterOutcome::Unknown]);
        let retried = line(&fail(&key, &signature)) + &line(&format!("stoop: run {key}: retry"));
        let outcomes = later_outcomes(&retried, &job, "test", &keys, None).unwrap();
        assert_eq!(
            outcomes[&key],
            vec![
                LaterOutcome::Failed(signature.clone()),
                LaterOutcome::Unknown
            ]
        );
        assert!(later_outcomes(&line(&fail(&key, "invalid")), &job, "test", &keys, None).is_err());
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
            elapsed: None,
            success: true,
            job_success: true,
            job_cancelled: false,
            inert: false,
            steps: vec!["test".into()],
            step_conclusions: Vec::new(),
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
        for wrong in [
            v2.replace(&digest, &changed),
            v2.replace(&job.sha, &"c".repeat(40)),
            v2.replace("test ", "lint "),
            v2.replace(&digest, &format!("{digest} extra")),
            log,
        ] {
            let outcomes = later_outcomes(&wrong, &job, "test", &keys, Some(&digest)).unwrap();
            assert_eq!(outcomes["sh-one"], [LaterOutcome::Unknown]);
        }
        let outcomes = later_outcomes(&v2, &job, "test", &keys, Some(&digest)).unwrap();
        assert_eq!(
            outcomes["sh-one"],
            [LaterOutcome::Passed(format!("p-{}", "b".repeat(32)))]
        );
    }

    #[test]
    fn only_unfailed_later_jobs_lose_their_veto_without_evidence() {
        let keys = vec!["sh-one".to_owned()];
        let mut job = PastJob {
            run_id: 1,
            attempt: 1,
            job_id: 2,
            sha: "a".repeat(40),
            pr_head: None,
            name: "test".into(),
            url: String::new(),
            elapsed: None,
            success: false,
            job_success: false,
            job_cancelled: true,
            inert: false,
            steps: Vec::new(),
            step_conclusions: vec![("test".into(), "cancelled".into())],
        };
        let log = |outcomes: &[LaterOutcome]| -> Result<ParsedLog, String> {
            let mut map = BTreeMap::new();
            if !outcomes.is_empty() {
                map.insert("sh-one".to_owned(), outcomes.to_vec());
            }
            Ok(ParsedLog {
                outcomes: map,
                steps: None,
            })
        };
        let unread: Result<ParsedLog, String> = Err("later-outcome-unknown".into());
        assert!(verdict_free(&job, &keys, &unread));
        assert!(verdict_free(&job, &keys, &log(&[])));
        assert!(verdict_free(&job, &keys, &log(&[LaterOutcome::Unknown])));
        // Readable, complete evidence is still checked; a failure is honoured.
        assert!(!verdict_free(&job, &keys, &log(&[LaterOutcome::Skipped])));
        assert!(!verdict_free(
            &job,
            &keys,
            &log(&[LaterOutcome::Failed("x".into())])
        ));
        for conclusion in ["failure", "timed_out"] {
            job.step_conclusions = vec![("test".into(), conclusion.into())];
            assert!(!verdict_free(&job, &keys, &unread), "{conclusion}");
        }
        // A successful job's unreadable receipt is free; its readable unknown is not.
        job.step_conclusions = vec![("test".into(), "success".into())];
        (job.job_success, job.job_cancelled) = (true, false);
        assert!(verdict_free(&job, &keys, &unread));
        assert!(!verdict_free(&job, &keys, &log(&[LaterOutcome::Unknown])));
        // A failed job needs evidence even when its listed steps passed.
        job.job_success = false;
        assert!(!verdict_free(&job, &keys, &unread));
        // A cancelled job that reported no steps may have run unobserved.
        job.job_cancelled = true;
        job.step_conclusions.clear();
        assert!(!verdict_free(&job, &keys, &unread));
        // A rerun barrier row stands for jobs that were not observed.
        job.step_conclusions = vec![("test".into(), "cancelled".into())];
        job.job_id = 0;
        assert!(!verdict_free(&job, &keys, &unread));
    }

    #[test]
    fn missing_receipt_requires_unique_blocking_step_success() {
        let entries = inventory();
        let leg = &entries[0].legs[0];
        assert_eq!(leg.steps.len(), 1);
        let mut job = PastJob {
            run_id: 1,
            attempt: 1,
            job_id: 2,
            sha: "a".repeat(40),
            pr_head: None,
            name: leg.name.clone(),
            url: String::new(),
            elapsed: None,
            success: false,
            job_success: true,
            job_cancelled: false,
            inert: false,
            steps: Vec::new(),
            step_conclusions: vec![(leg.steps[0].clone(), "success".into())],
        };
        assert!(successful_steps(&job, leg).is_some());
        // A failed job never clears a missing receipt, even when the command step passed.
        job.job_success = false;
        assert!(successful_steps(&job, leg).is_none());
        job.job_success = true;
        job.step_conclusions[0].1 = "skipped".into();
        assert!(successful_steps(&job, leg).is_some());
        for conclusion in ["failure", "timed_out", "cancelled", "", "neutral"] {
            job.step_conclusions[0].1 = conclusion.into();
            assert!(successful_steps(&job, leg).is_none(), "{conclusion}");
        }
        job.step_conclusions.clear();
        assert!(successful_steps(&job, leg).is_none());
        job.step_conclusions = vec![
            (leg.steps[0].clone(), "success".into()),
            (leg.steps[0].clone(), "failure".into()),
        ];
        assert!(successful_steps(&job, leg).is_none());
        job.step_conclusions.pop();
        job.attempt = 2;
        assert!(successful_steps(&job, leg).is_none());
    }

    #[test]
    fn replay_intervals_follow_each_original_and_reject_ambiguous_runs() {
        let job = |run, attempt| PastJob {
            run_id: run,
            attempt,
            job_id: run,
            sha: "a".repeat(40),
            pr_head: None,
            name: "same".into(),
            url: String::new(),
            elapsed: None,
            success: true,
            job_success: true,
            job_cancelled: false,
            inert: false,
            steps: Vec::new(),
            step_conclusions: Vec::new(),
        };
        let selection = |run: &str, attempt| ManagedSelection {
            key: "key".into(),
            run_id: "30".into(),
            attempt: 1,
            checkout: None,
            signature: "signature".into(),
            pathset: serde_json::from_value(json!({
                "id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)
            }))
            .unwrap(),
            content: "content".into(),
            hash: "hash".into(),
            reuse: Some((
                crate::pass::PrCheckout {
                    sha: "a".repeat(40),
                    job_id: "30".into(),
                },
                crate::pass::Origin {
                    run_id: run.into(),
                    run_attempt: attempt,
                },
                crate::pass::PrCheckout {
                    sha: "b".repeat(40),
                    job_id: "1".into(),
                },
            )),
        };
        let history = vec![
            job(40, 1),
            job(30, 1),
            job(25, 1),
            job(20, 1),
            job(15, 1),
            job(10, 1),
        ];
        let selections = vec![selection("20", 1), selection("10", 1), selection("1", 1)];
        let interval = replay_interval(&history, &history[1], &selections, 50).unwrap();
        assert_eq!(
            interval
                .iter()
                .map(|(job, indices)| (job.run_id, indices.clone()))
                .collect::<Vec<_>>(),
            vec![
                (25, vec![0, 1, 2]),
                (20, vec![1, 2]),
                (15, vec![1, 2]),
                (10, vec![2])
            ]
        );
        assert!(replay_interval(&history, &history[1], &[selection("50", 1)], 50).is_err());
        assert!(replay_interval(&history, &history[1], &[selection("30", 2)], 50).is_err());
        assert!(replay_interval(&history, &history[1], &[selection("40", 1)], 50).is_err());
        assert!(replay_interval(&history, &history[1], &[selection("20", 2)], 50).is_err());
        let mut retried = history.clone();
        retried.insert(2, job(25, 2));
        let interval = replay_interval(&retried, &retried[1], &selections, 50).unwrap();
        assert_eq!((interval[0].0.run_id, interval[0].0.attempt), (25, 2));
        assert_eq!((interval[1].0.run_id, interval[1].0.attempt), (25, 1));
        retried.insert(4, job(20, 2));
        let at_first = replay_interval(&retried, &retried[1], &[selection("20", 1)], 50).unwrap();
        assert_eq!(
            (
                at_first.last().unwrap().0.run_id,
                at_first.last().unwrap().0.attempt
            ),
            (20, 2)
        );
        let at_second = replay_interval(&retried, &retried[1], &[selection("20", 2)], 50).unwrap();
        assert!(at_second.iter().all(|(row, _)| row.run_id != 20));
        retried.remove(4);
        assert!(replay_interval(&retried, &retried[1], &[selection("20", 2)], 50).is_err());
        retried[2].job_id = 0;
        assert!(replay_interval(&retried, &retried[1], &selections, 50).is_err());
        let mut ambiguous = history.clone();
        ambiguous.insert(3, job(25, 1));
        assert!(replay_interval(&ambiguous, &ambiguous[1], &[selection("10", 1)], 50).is_err());
    }

    #[test]
    fn replay_interval_requires_outcomes_for_each_active_command() {
        let keys = vec!["one".into(), "two".into()];
        let outcomes = BTreeMap::from([
            ("one".into(), vec![LaterOutcome::Skipped]),
            ("two".into(), vec![LaterOutcome::Failed("bad".into())]),
        ]);
        let first = replay_outcomes(outcomes.clone(), &keys, &[0]).unwrap();
        assert_eq!(later_veto(&keys, &first, |_| false), LaterVeto::Clear);
        let both = replay_outcomes(outcomes, &keys, &[0, 1]).unwrap();
        assert_eq!(
            later_veto(&keys, &both, |_| false),
            LaterVeto::CompareFailure
        );
        assert!(replay_outcomes(first, &keys, &[0, 1]).is_err());
    }

    #[test]
    fn replay_original_recording_needs_a_real_run_and_attempt() {
        let origin = |run: &str, attempt| crate::pass::Origin {
            run_id: run.into(),
            run_attempt: attempt,
        };
        assert_eq!(replay_original_run(&origin("10", 1)), Some(10));
        assert_eq!(replay_original_run(&origin("10", 2)), Some(10));
        assert_eq!(replay_original_run(&origin("10", 0)), None);
        assert_eq!(replay_original_run(&origin("0", 1)), None);
        assert_eq!(replay_original_run(&origin("010", 1)), None);
    }

    #[test]
    fn replay_witness_binds_exact_job_hash_origin_and_survives_revalidation() {
        let sha = "a".repeat(40);
        let original_sha = "b".repeat(40);
        let winning = "5".repeat(64);
        let row: crate::pass::Candidate = serde_json::from_value(json!({
            "signature":format!("s-{}", "1".repeat(64)),
            "origin":{"run_id":"10","run_attempt":1},
            "proof_hash":winning,
            "contested_by":null,
            "pathset":{"id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)},
            "content":format!("c-{}", "4".repeat(64)),
            "recorded_checkout":{"sha":original_sha,"job_id":"19"},
            "reuses":[{
                "origin":{"run_id":"11","run_attempt":2},
                "proof_hash":winning,
                "checkout":{"sha":sha,"job_id":"20"}
            }]
        }))
        .unwrap();
        let replay = crate::pass::PrCheckout {
            sha: sha.clone(),
            job_id: "20".into(),
        };
        let witness = |rows: &[crate::pass::Candidate],
                       run: &str,
                       attempt,
                       check: &crate::pass::PrCheckout| {
            matching_evidence(rows, run, attempt, None, check, true)
                .any(|(_, _, kind)| kind == EvidenceKind::Reused)
        };
        assert!(witness(std::slice::from_ref(&row), "11", 2, &replay));
        assert!(!witness(std::slice::from_ref(&row), "11", 1, &replay));
        assert!(!witness(std::slice::from_ref(&row), "12", 2, &replay));
        let mut wrong = replay.clone();
        wrong.job_id = "21".into();
        assert!(!witness(std::slice::from_ref(&row), "11", 2, &wrong));
        wrong = replay.clone();
        wrong.sha = "c".repeat(40);
        assert!(!witness(std::slice::from_ref(&row), "11", 2, &wrong));
        let original = row.recorded_checkout.clone().unwrap();
        let selection = ManagedSelection {
            key: "sh-test".into(),
            run_id: "11".into(),
            attempt: 2,
            checkout: None,
            signature: row.pass.signature.clone(),
            pathset: row.pathset.clone(),
            content: row.content.clone(),
            hash: winning,
            reuse: Some((replay, row.pass.origin.clone(), original)),
        };
        assert!(selection.revalidate(std::slice::from_ref(&row)).is_ok());
        let mut changed = row.clone();
        changed.reuses.clear();
        assert!(selection.revalidate(&[changed]).is_err());
        let mut changed = row.clone();
        changed.pass.origin.run_attempt += 1;
        assert!(selection.revalidate(&[changed]).is_err());
        let mut changed = row.clone();
        changed.recorded_checkout.as_mut().unwrap().sha = "d".repeat(40);
        assert!(selection.revalidate(&[changed]).is_err());
        let mut changed = row.clone();
        changed.pass.proof_hash = "6".repeat(64);
        assert!(selection.revalidate(&[changed]).is_err());
        let mut changed = row;
        changed.pass.contested_by = Some(changed.pass.origin.clone());
        assert!(selection.revalidate(&[changed]).is_err());
    }

    #[test]
    fn replay_output_preserves_origin_order_and_does_not_record_use() {
        let entries = inventory();
        let mut pass = timed(
            "https://github.com/example/project/actions/runs/11/job/20",
            &entries[0].legs[0],
        );
        pass.reused = vec!["10/1".into(), "10/1".into()];
        pass.managed.push(ManagedSelection {
            key: "sh-test".into(),
            run_id: "11".into(),
            attempt: 1,
            checkout: None,
            signature: "s-signature".into(),
            pathset: serde_json::from_value(json!({
                "id":format!("ps-{}", "3".repeat(64)),
                "blob_hash":"3".repeat(64)
            }))
            .unwrap(),
            content: "c-content".into(),
            hash: "winning".into(),
            reuse: Some((
                crate::pass::PrCheckout {
                    sha: "a".repeat(40),
                    job_id: "20".into(),
                },
                crate::pass::Origin {
                    run_id: "10".into(),
                    run_attempt: 1,
                },
                crate::pass::PrCheckout {
                    sha: "b".repeat(40),
                    job_id: "19".into(),
                },
            )),
        });
        let mut selected = Some(pass);
        let plan = select(&entries, |_, _| {
            selected.take().ok_or_else(|| "no pass".into())
        });
        assert_eq!(
            plan.report["jobs"][0]["legs"][0]["reused"],
            json!(["10/1", "10/1"])
        );
        assert_eq!(plan.log[0]["entry"]["reused"], json!(["10/1", "10/1"]));
        assert_eq!(plan.report["jobs"][0]["legs"][0]["reason"], "proved");
        assert!(plan.used.is_empty());
        assert!(plan.summary.contains("[replay job log]"));
        assert!(plan.summary.contains("/actions/runs/10/attempts/1"));
    }

    #[test]
    fn replay_receipts_are_ordered_and_cannot_clear_unknown_or_failure() {
        let job = PastJob {
            run_id: 11,
            attempt: 2,
            job_id: 20,
            pr_head: None,
            sha: "a".repeat(40),
            name: "Check".into(),
            url: String::new(),
            elapsed: None,
            success: true,
            job_success: true,
            job_cancelled: false,
            inert: false,
            steps: vec!["test".into()],
            step_conclusions: Vec::new(),
        };
        let keys = vec!["sh-one".to_owned(), "sh-two".to_owned()];
        let digest = format!("p-{}", "b".repeat(32));
        let recorded = format!(
            "2026-01-01T00:00:00Z {PREFIX}test {} sh-one {digest}\n",
            job.sha
        );
        let replay = format!(
            "2026-01-01T00:00:01Z {REUSE_PREFIX}test {} sh-two {digest} -\n",
            job.sha
        );
        let steps = receipts(&job, "test", &keys, &(recorded.clone() + &replay), None).unwrap();
        assert_eq!(steps[0].how, StepHow::Ran);
        assert_eq!(steps[1].how, StepHow::Skipped);
        assert!(receipts(&job, "test", &keys, &(replay.clone() + &recorded), None).is_none());
        assert!(receipts(
            &job,
            "test",
            &keys,
            &(recorded.clone() + &replay.replace(" -", " bad")),
            None
        )
        .is_none());
        let unknown = format!("2026-01-01T00:00:00Z stoop: run sh-two: started\n{replay}");
        let outcomes = later_outcomes(&unknown, &job, "test", &keys, None).unwrap();
        assert_eq!(outcomes["sh-two"], [LaterOutcome::Unknown]);
        let valid_key = format!("sh-{}", "d".repeat(20));
        let failure = format!(
            "2026-01-01T00:00:00Z {FAIL_PREFIX}{}\n{}",
            json!({"key":valid_key,"signature":format!("s-{}", "c".repeat(64))}),
            replay.replace("sh-two", &valid_key)
        );
        let outcomes = later_outcomes(
            &failure,
            &job,
            "test",
            std::slice::from_ref(&valid_key),
            None,
        )
        .unwrap();
        assert!(matches!(outcomes[&valid_key][0], LaterOutcome::Failed(_)));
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

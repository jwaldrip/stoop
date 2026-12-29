//! Reconcile planner receipts with the actual jobs in a single attempt.
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

fn normalize_class(obj: &mut serde_json::Map<String, Value>) -> Result<(), String> {
    for key in ["labels", "runs_on"] {
        super::price::labels(obj.remove(key).as_ref())?;
    }
    for key in ["runner_group", "runner_group_name", "runner_name"] {
        if let Some(v) = obj.remove(key).filter(|v| !v.is_null()) {
            super::price::labels(Some(&json!([v])))?;
        }
    }
    for key in [
        "runner_class",
        "observed_runner_class",
        "declared_runner_class",
    ] {
        if let Some(class) = obj.get(key).filter(|v| !v.is_null()) {
            if class
                .as_str()
                .is_none_or(|s| super::price::info(s, Some("private")).is_none())
            {
                return Err("invalid runner class".into());
            }
        }
    }
    Ok(())
}

// Both GitHub collection and --input pass through here. Keep new classes
// outside the field whose vocabulary older report/1 readers enforce.
fn normalize_job_class(job: &mut Value) -> Result<(), String> {
    let obj = job.as_object_mut().ok_or("invalid job")?;
    normalize_class(obj)?;
    let legacy = obj.get("runner_class").and_then(Value::as_str);
    let observed = obj.get("observed_runner_class").and_then(Value::as_str);
    if legacy.is_some() && observed.is_some() && legacy != observed {
        return Err("conflicting runner classes".into());
    }
    let Some(class) = observed.or(legacy) else {
        return Ok(());
    };
    if super::price::legacy_info(class).is_some() {
        if let Some(value) = obj.remove("observed_runner_class").filter(|v| !v.is_null()) {
            obj.insert("runner_class".into(), value);
        }
    } else {
        let old = obj.entry("runner_class").or_insert(Value::Null);
        if !old.is_null() {
            let value = old.take();
            obj.insert("observed_runner_class".into(), value);
        }
    }
    Ok(())
}

fn job_class(job: &Value) -> Option<&str> {
    job["observed_runner_class"]
        .as_str()
        .or_else(|| job["runner_class"].as_str())
}

fn valid_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

pub(super) fn commands(value: Option<&Value>, would_skip: bool) -> Result<Value, String> {
    let Some(value) = value else {
        return Ok(Value::Null);
    };
    if value.is_null() {
        return Ok(Value::Null);
    }
    if !would_skip {
        return Err("planner commands require would_skip".into());
    }
    let list = value.as_array().ok_or("invalid planner commands")?;
    if list.len() > 256 {
        return Err("too many planner commands".into());
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in list {
        let k = item
            .get("key")
            .and_then(Value::as_str)
            .filter(|k| valid_key(k))
            .ok_or("invalid planner command key")?;
        if !seen.insert(k)
            || item
                .get("ms")
                .is_none_or(|ms| !ms.is_null() && ms.as_u64().is_none())
        {
            return Err("invalid planner command timing".into());
        }
        out.push(json!({"key":k,"ms":item["ms"]}));
    }
    Ok(Value::Array(out))
}
const MAX_COMPARISON_MS: u64 = 4_320_000_000_000;
const MAX_COMPARISON_COUNT: u64 = 1_000_000;

#[derive(Default)]
struct Comparison {
    without: u64,
    with: u64,
    matched: u64,
    unmatched: u64,
}
impl Comparison {
    fn add(&mut self, pair: Option<(u64, u64)>) -> Result<(), String> {
        if let Some((without, with)) = pair {
            self.without = self
                .without
                .checked_add(without)
                .filter(|n| *n <= MAX_COMPARISON_MS)
                .ok_or("comparison duration out of bounds")?;
            self.with = self
                .with
                .checked_add(with)
                .filter(|n| *n <= MAX_COMPARISON_MS)
                .ok_or("comparison duration out of bounds")?;
            self.matched = self
                .matched
                .checked_add(1)
                .filter(|n| *n <= MAX_COMPARISON_COUNT)
                .ok_or("comparison count out of bounds")?;
        } else {
            self.missing(1)?;
        }
        Ok(())
    }
    fn missing(&mut self, count: u64) -> Result<(), String> {
        self.unmatched = self
            .unmatched
            .checked_add(count)
            .filter(|n| *n <= MAX_COMPARISON_COUNT)
            .ok_or("comparison count out of bounds")?;
        Ok(())
    }
    fn value(&self) -> Value {
        json!({"without_ms":self.without,"with_ms":self.with,
            "matched":self.matched,"unmatched":self.unmatched})
    }
}

fn validate_job_commands(job: &Value) -> Result<(), String> {
    let Some(commands) = job.get("commands") else {
        return Ok(());
    };
    if commands.is_null() {
        return Ok(());
    }
    let commands = commands.as_array().ok_or("invalid job commands")?;
    for command in commands {
        let obj = command.as_object().ok_or("invalid job command")?;
        if obj
            .get("key")
            .and_then(Value::as_str)
            .is_none_or(|key| !valid_key(key))
        {
            return Err("invalid job command key".into());
        }
        match (obj.get("without_ms"), obj.get("with_ms")) {
            (None, None) => {}
            (Some(a), Some(b))
                if [a, b]
                    .iter()
                    .all(|v| v.as_u64().is_some_and(|n| n <= MAX_COMPARISON_MS))
                    && match (
                        obj.get("decision").and_then(Value::as_str),
                        a.as_u64(),
                        b.as_u64(),
                    ) {
                        (Some("run"), Some(full), Some(work)) => full == work,
                        (Some("skip"), Some(_), Some(work)) => work == 0,
                        (Some("early"), Some(full), Some(work)) => work <= full,
                        _ => false,
                    } => {}
            _ => return Err("invalid command comparison".into()),
        }
    }
    Ok(())
}

fn copied_warning(count: usize) -> String {
    let noun = if count == 1 { "job" } else { "jobs" };
    format!("Excluded {count} {noun} copied from earlier attempts, including any planner receipts")
}

// Recheck the clocks on --input too. Older reports can contain the whole
// listing, and neither a job ID nor GitHub's attempt label proves execution.
fn scope_rerun(run: &mut Value, attempt: u64) -> Result<(), String> {
    use super::github::{predates, utc};

    let start = super::github::attempt_start(&run["started"], &run["completed"]);
    let end = run["completed"].as_str().and_then(utc);
    let mut copied = match run
        .as_object_mut()
        .ok_or("invalid run")?
        .remove("copied_jobs")
    {
        Some(Value::Array(rows)) => rows,
        None => Vec::new(),
        _ => return Err("invalid copied jobs".into()),
    };
    let jobs = run["jobs"].as_array_mut().ok_or("invalid jobs")?;
    let mut uncertain = 0;
    jobs.retain_mut(|job| {
        if job["coverage"] == "pending" {
            return true;
        }
        if let Some(id) = job["id"].as_u64() {
            if predates(start, &job["started"], &job["completed"]) {
                copied.push(json!({"id":id,"name":job["name"]}));
                return false;
            }
        }
        let current = job["attempt"] == attempt
            && start
                .zip(job["started"].as_str().and_then(utc))
                .zip(job["completed"].as_str().and_then(utc))
                .is_some_and(|((boundary, a), b)| {
                    boundary <= a && a <= b && b > boundary && end.is_none_or(|limit| b <= limit)
                });
        if !current {
            job["attempt"] = Value::Null;
            if job["coverage"] != "not-run" {
                uncertain += 1;
            }
        }
        true
    });
    if !copied.is_empty() {
        let mut ids = BTreeMap::new();
        for row in &copied {
            let id = row["id"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or("invalid copied job")?;
            let name = row["name"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or("invalid copied job")?;
            if ids.insert(id, name).is_some_and(|prior| prior != name) {
                return Err("conflicting copied jobs".into());
            }
        }
        // Remove a wholly inherited plan. Mixed receipts can't be split
        // by producer in an old report: the missing IDs fail attribution.
        if run["plan"]["jobs"].as_array().is_some_and(|producers| {
            !producers.is_empty()
                && producers
                    .iter()
                    .all(|id| id.as_u64().is_some_and(|id| ids.contains_key(&id)))
        }) {
            run["plan"]["state"] = json!("unknown");
            run["plan"]["jobs"] = json!([]);
            run["plan"]["entries"] = json!([]);
        }
        let warning = json!(copied_warning(ids.len()));
        let warnings = run["warnings"].as_array_mut().ok_or("invalid warnings")?;
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
        if ids.len() != copied.len() {
            let mut seen = BTreeSet::new();
            copied.retain(|row| seen.insert(row["id"].as_u64()));
        }
        run["copied_jobs"] = Value::Array(copied);
    }
    if uncertain > 0 {
        let warning = json!(format!(
            "Jobs with unverified attempt timing: {uncertain}. Their clocks and savings are excluded."
        ));
        let warnings = run["warnings"].as_array_mut().ok_or("invalid warnings")?;
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
    }
    Ok(())
}

fn normalize_commands(job: &mut Value, current: bool) -> Result<(), String> {
    validate_job_commands(job)?;
    if !current {
        // Both renderers read the ledger and the clocks independently.
        // Keep the listed decisions and counts, not their durations.
        job["seconds"] = Value::Null;
        if let Some(totals) = job.get_mut("totals").and_then(Value::as_object_mut) {
            for key in ["command_ms", "lookup_ms", "saved_ms"] {
                totals.remove(key);
            }
        }
    }
    let interrupted = matches!(job["conclusion"].as_str(), Some("cancelled" | "timed_out"));
    let available = current
        && !matches!(
            job["coverage"].as_str(),
            Some("unavailable" | "not-run" | "pending")
        );
    let ledger = job["totals"]["commands"].as_u64().is_some_and(|n| n > 0)
        && job["totals"]["saved_ms"].is_u64()
        && job["totals"]["skipped"] != 0;
    let mut finished = 0;
    let mut skipped = 0;
    let mut early = 0;
    for command in job["commands"].as_array_mut().into_iter().flatten() {
        // Older reports persisted a bare prior as a pair, even without
        // evidence the command finished. A v3 clock clears prior_ms.
        let prior_only = command["decision"] == "skip"
            && command["prior_ms"].is_u64()
            && command["prior_ms"] == command["without_ms"];
        if !available || (prior_only && (!ledger || interrupted)) {
            let obj = command.as_object_mut().unwrap();
            obj.remove("without_ms");
            obj.remove("with_ms");
            if !current {
                obj.remove("prior_ms");
                command["ms"] = Value::Null;
                command["lookup_ms"] = Value::Null;
                command["source"] = json!("unknown");
            }
            continue;
        }
        if command.get("without_ms").is_none() {
            let pair = match command["decision"].as_str() {
                Some("run")
                    if matches!(command["source"].as_str(), Some("measured" | "derived")) =>
                {
                    command["ms"]
                        .as_u64()
                        .filter(|n| *n <= MAX_COMPARISON_MS)
                        .map(|n| (n, n))
                }
                Some("skip") if ledger && !interrupted => command["prior_ms"]
                    .as_u64()
                    .filter(|n| *n <= MAX_COMPARISON_MS)
                    .map(|n| (n, 0)),
                _ => None,
            };
            if let Some((full, work)) = pair {
                command["without_ms"] = json!(full);
                command["with_ms"] = json!(work);
            }
        }
        if command.get("without_ms").is_some() {
            finished += 1;
            skipped += usize::from(command["decision"] == "skip");
            early += usize::from(command["decision"] == "early");
        }
    }
    // A log may end after a command clock but before the final ledger.
    // Report only the observed counts backing those savings. Leave all
    // aggregate times unknown and coverage partial.
    if job["coverage"] == "partial" && job["totals"].is_null() && skipped + early > 0 {
        job["totals"] = json!({"commands":finished,"skipped":skipped,"exited_early":early});
    }
    Ok(())
}

/// Normalize an old or freshly collected report and recompute every savings figure.
pub(super) fn normalize(data: &mut Value) -> Result<(), String> {
    let repo = data["repo"]
        .as_str()
        .ok_or("missing repository")?
        .to_owned();
    let runs = data["runs"].as_array_mut().ok_or("missing runs")?;
    for run in runs {
        let current_run = run["id"].as_u64();
        let attempt = run["attempt"].as_u64().unwrap_or(1);
        if attempt > 1 {
            scope_rerun(run, attempt)?;
        }
        let obj = run.as_object_mut().ok_or("invalid run")?;
        obj.entry("observed").or_insert(Value::Null);
        obj.entry("pending").or_insert(json!(0));
        obj.entry("github_pr").or_insert(Value::Null);
        obj.entry("ref").or_insert(Value::Null);
        obj.entry("workflow_id").or_insert(Value::Null);
        let visibility = obj.entry("visibility").or_insert(Value::Null);
        if !visibility.is_null() && !matches!(visibility.as_str(), Some("public" | "private")) {
            return Err("invalid visibility".into());
        }
        for job in obj
            .get_mut("jobs")
            .and_then(Value::as_array_mut)
            .ok_or("invalid jobs")?
        {
            normalize_job_class(job)?;
            normalize_commands(job, attempt == 1 || job["attempt"] == attempt)?;
        }
        let plan = obj
            .get_mut("plan")
            .and_then(Value::as_object_mut)
            .ok_or("invalid plan")?;
        let shadow = plan.get("state").and_then(Value::as_str) == Some("shadow");
        plan.entry("jobs").or_insert(json!([]));
        // Reconcile all legs together on every read, including previously
        // withheld legs: an overlapping key still makes both ambiguous.
        if attempt > 1
            && matches!(
                plan.get("state").and_then(Value::as_str),
                Some("active" | "shadow")
            )
        {
            if let Some(held) = plan.remove("unverified_entries") {
                let Value::Array(mut held) = held else {
                    return Err("invalid planner entries".into());
                };
                plan.get_mut("entries")
                    .and_then(Value::as_array_mut)
                    .ok_or("invalid planner entries")?
                    .append(&mut held);
            }
        }
        let source = if plan.contains_key("unverified_entries") {
            if plan.get("state").and_then(Value::as_str) != Some("unknown")
                || !plan
                    .get("entries")
                    .and_then(Value::as_array)
                    .is_some_and(Vec::is_empty)
            {
                return Err("ambiguous planner entries".into());
            }
            "unverified_entries"
        } else {
            "entries"
        };
        let entries = plan
            .get_mut(source)
            .and_then(Value::as_array_mut)
            .ok_or("invalid planner entries")?;
        for entry in entries {
            let entry = entry.as_object_mut().ok_or("invalid planner entry")?;
            normalize_class(entry)?;
            let would_skip = entry
                .get("would_skip")
                .and_then(Value::as_bool)
                .ok_or("invalid planner entry")?;
            let checked = commands(entry.get("commands"), would_skip)?;
            entry.insert("commands".into(), checked);
            entry.remove("log_label");
            if entry
                .get("reuse_withheld")
                .is_some_and(|v| v != &json!(true))
                || entry.contains_key("reuse_withheld") && entry.contains_key("reused")
            {
                return Err("invalid reused evidence".into());
            }
            if let Some(reused) = super::reused(entry.get("reused"))? {
                let decision = entry.get("decision").and_then(Value::as_str);
                let valid_decision =
                    decision == Some("skip") && !shadow || decision == Some("run") && shadow;
                let log = entry
                    .get("log")
                    .and_then(Value::as_str)
                    .filter(|s| super::github::valid_log(&repo, s))
                    .ok_or("invalid reused evidence")?;
                let log_run = log
                    .split_once("/actions/runs/")
                    .and_then(|(_, tail)| tail.split_once("/job/"))
                    .and_then(|(id, _)| id.parse::<u64>().ok());
                if entry
                    .get("commands")
                    .and_then(Value::as_array)
                    .is_none_or(|commands| commands.len() < reused.len())
                    || current_run.is_none()
                    || log_run == current_run
                    || reused.iter().any(|item| {
                        item.split_once('/')
                            .and_then(|(id, _)| id.parse::<u64>().ok())
                            == current_run
                    })
                    || !valid_decision
                    || !would_skip
                    || entry.get("reason").and_then(Value::as_str) != Some("proved")
                {
                    return Err("invalid reused evidence".into());
                }
            }
        }
        assign_reporter(run, &repo);
        let result = reconcile(run, &repo)?;
        if attempt > 1 {
            result.receipts.scope(&mut run["plan"]);
        }
        result.receipts.withhold_reuse(&mut run["plan"]);
        run["savings"] = result.savings;
        run["outcomes"] = json!(result.outcomes);
        if let Some(comparison) = result.comparison {
            run["comparison"] = comparison;
        } else if let Some(obj) = run.as_object_mut() {
            obj.remove("comparison");
        }
    }
    Ok(())
}

// A saved JSON flag is not evidence that a pending job is this reporting
// process. Re-establish that identity only in the exact live Actions attempt.
fn assign_reporter(run: &mut Value, repo: &str) {
    let same = std::env::var("GITHUB_RUN_ID")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        == run["id"].as_u64()
        && std::env::var("GITHUB_RUN_ATTEMPT")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            == run["attempt"].as_u64()
        && std::env::var("GITHUB_REPOSITORY")
            .ok()
            .is_some_and(|v| v.eq_ignore_ascii_case(repo));
    let family = same.then(|| std::env::var("GITHUB_JOB").ok()).flatten();
    if let Some(jobs) = run["jobs"].as_array_mut() {
        for job in jobs.iter_mut() {
            if let Some(obj) = job.as_object_mut() {
                obj.remove("reporter");
            }
        }
        if let Some(family) = family {
            let found: Vec<_> = jobs
                .iter()
                .enumerate()
                .filter(|(_, j)| {
                    j["coverage"] == "pending" && (j["family"] == family || j["name"] == family)
                })
                .map(|(i, _)| i)
                .collect();
            if found.len() == 1 {
                jobs[found[0]]["reporter"] = json!(true);
            }
        }
    }
}
fn started(job: &Value) -> bool {
    job["coverage"] != "not-run"
        && (job["coverage"] == "pending"
            || job["conclusion"].as_str().is_some_and(|s| s != "skipped"))
}
fn job_has_key(job: &Value, keys: &BTreeSet<&str>) -> bool {
    job["commands"].as_array().is_some_and(|commands| {
        commands.iter().any(|c| {
            c["key"].as_str().is_some_and(|k| keys.contains(k))
                && matches!(c["decision"].as_str(), Some("run" | "skip" | "early"))
        })
    })
}
struct Receipts {
    attributed: bool,
    eligible: BTreeSet<String>,
}

impl Receipts {
    // Retain provenance only on decisions reconciled to this attempt. The
    // marker keeps an offline reload from treating a withheld reuse as a
    // newly established ordinary recording.
    fn withhold_reuse(&self, plan: &mut Value) {
        for name in ["entries", "unverified_entries"] {
            if let Some(entries) = plan.get_mut(name).and_then(Value::as_array_mut) {
                for entry in entries {
                    let eligible = name == "entries"
                        && self.attributed
                        && entry["key"]
                            .as_str()
                            .is_some_and(|key| self.eligible.contains(key));
                    if !eligible {
                        if let Some(obj) = entry.as_object_mut() {
                            if obj.remove("reused").is_some() {
                                obj.insert("reuse_withheld".into(), json!(true));
                            }
                        }
                    }
                }
            }
        }
    }

    // The renderer counts every listed skip as an omission. Keep the
    // unverified receipts separately for inspection and offline recounts.
    fn scope(&self, plan: &mut Value) {
        let mut held = Vec::new();
        if let Some(entries) = plan["entries"].as_array_mut() {
            entries.retain_mut(|entry| {
                if self.attributed
                    && (entry["would_skip"] == false && entry["decision"] == "run"
                        || entry["key"]
                            .as_str()
                            .is_some_and(|k| self.eligible.contains(k)))
                {
                    return true;
                }
                held.push(entry.take());
                false
            });
        }
        if held.is_empty() {
            return;
        }
        plan["unverified_entries"] = Value::Array(held);
        let warning = if self.attributed {
            json!("Some planner decisions lack evidence for the exact leg in this attempt")
        } else {
            plan["state"] = json!("unknown");
            json!("Planner receipts could not be tied to this attempt")
        };
        if let Some(warnings) = plan["warnings"].as_array_mut() {
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        } else {
            plan["warnings"] = json!([warning]);
        }
    }
}

#[derive(Default, serde::Serialize)]
struct JobOutcomes {
    full: usize,
    stooped: usize,
    mixed: usize,
    not_launched: usize,
    other: usize,
}

impl JobOutcomes {
    // Count decisions, even when a command has no usable clock. A complete
    // job must have one decision per key and agree with its final ledger.
    fn launched(&mut self, job: &Value, unique: usize) {
        let totals = &job["totals"];
        if job["conclusion"] != "success"
            || job["coverage"] != "complete"
            || unique == 0
            || totals["commands"] != unique
            || totals["failed"].as_u64().is_some_and(|n| n > 0)
        {
            return;
        }
        let Some(commands) = job["commands"].as_array().filter(|c| c.len() == unique) else {
            return;
        };
        let (mut skipped, mut early) = (0usize, 0usize);
        for command in commands {
            match command["decision"].as_str() {
                Some("run") => {}
                Some("skip") => skipped += 1,
                Some("early") => early += 1,
                _ => return,
            }
        }
        if totals["skipped"] != skipped || totals["exited_early"] != early {
            return;
        }
        if skipped == unique {
            self.stooped += 1;
        } else if skipped + early == 0 {
            self.full += 1;
        } else {
            self.mixed += 1;
        }
        self.other -= 1;
    }

    // GitHub can list a skipped placeholder for an entire matrix, individual
    // skipped legs, or neither. Match names first and spend each row and
    // verified omission at most once, regardless of listing order.
    fn omissions(&mut self, mut names: BTreeMap<&str, &str>, skipped: Vec<&Value>) {
        self.not_launched = names.len();
        let mut families = BTreeMap::<&str, usize>::new();
        for job in skipped {
            let exact = job["name"].as_str().filter(|name| {
                names
                    .get(*name)
                    .is_some_and(|family| job["family"].is_null() || job["family"] == *family)
            });
            if let Some(name) = exact {
                names.remove(name);
                self.other -= 1;
            } else if let Some(family) = job["family"].as_str() {
                *families.entry(family).or_default() += 1;
            }
        }
        for family in names.into_values() {
            if let Some(rows) = families.get_mut(family).filter(|n| **n > 0) {
                *rows -= 1;
                self.other -= 1;
            }
        }
    }
}

struct Reconciled {
    savings: Value,
    comparison: Option<Value>,
    receipts: Receipts,
    outcomes: JobOutcomes,
}

fn reconcile(run: &Value, repo: &str) -> Result<Reconciled, String> {
    let mut comparison = Comparison::default();
    let mut planner_ms = 0u64;
    let mut post = 0u64;
    let mut projected = 0u64;
    let mut overlap = 0u64;
    let mut unknown = 0u64;
    let mut unverified = 0u64;
    let mut conflicts = 0u64;
    let visibility = run["visibility"].as_str();
    let plan = &run["plan"];
    let withheld = plan["unverified_entries"].as_array();
    let entries = withheld.or_else(|| plan["entries"].as_array());
    let jobs = run["jobs"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut classes: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    let observed = jobs.iter().filter_map(job_class);
    let declared = entries
        .into_iter()
        .flatten()
        .filter_map(|e| e["declared_runner_class"].as_str());
    for class in observed.chain(declared) {
        if super::price::info(class, visibility).is_some() {
            classes.entry(class).or_default();
        }
    }
    let mut outcomes = JobOutcomes {
        other: jobs.len(),
        ..Default::default()
    };
    let attempt = run["attempt"].as_u64().unwrap_or(1);
    let mut skipped_rows = Vec::new();
    let mut job_ids = BTreeMap::new();
    for job in jobs {
        if let Some(id) = job["id"].as_u64() {
            job_ids
                .entry(id)
                .and_modify(|j| *j = None)
                .or_insert(Some(job));
        }
    }
    for job in jobs {
        let Some(id) = job["id"].as_u64() else {
            unverified += 1;
            continue;
        };
        if !matches!(job_ids.get(&id), Some(Some(_))) {
            continue;
        }
        if job["coverage"] == "pending" {
            continue;
        }
        let current =
            id > 0 && (job["attempt"] == attempt || (attempt == 1 && job.get("attempt").is_none()));
        if current && job["coverage"] == "not-run" && job["conclusion"] == "skipped" {
            skipped_rows.push(job);
        }
        if started(job) {
            let mut pairs = BTreeMap::new();
            for command in job["commands"].as_array().into_iter().flatten() {
                if let Some(key) = command["key"].as_str() {
                    pairs
                        .entry(key)
                        .and_modify(|pair| *pair = None)
                        .or_insert_with(|| {
                            if job["coverage"] == "unavailable" {
                                None
                            } else {
                                command["without_ms"]
                                    .as_u64()
                                    .zip(command["with_ms"].as_u64())
                            }
                        });
                }
            }
            if current {
                outcomes.launched(job, pairs.len());
            }
            // Include ledger-only executions without counting duplicate keys twice.
            let count = job["totals"]["commands"].as_u64().unwrap_or(0);
            let missing = count.saturating_sub(pairs.len() as u64);
            comparison.missing(missing)?;
            unknown = unknown.saturating_add(missing);
            if matches!(job["coverage"].as_str(), Some("unavailable" | "partial"))
                && count == 0
                && pairs.is_empty()
            {
                comparison.missing(1)?;
                unknown = unknown.saturating_add(1);
            }
            for pair in pairs.into_values() {
                comparison.add(pair)?;
                if let Some((full, work)) = pair {
                    let saved = full - work;
                    post = post.saturating_add(saved);
                    if let Some(class) = job_class(job).and_then(|c| classes.get_mut(c)) {
                        class.0 = class.0.saturating_add(saved);
                    }
                } else {
                    unknown = unknown.saturating_add(1);
                }
            }
        }
    }
    let state = plan["state"].as_str().unwrap_or("unknown");
    let receipts = plan["jobs"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut seen = BTreeSet::new();
    let rerun = run["attempt"] != 1;
    let copied: BTreeSet<_> = run["copied_jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|job| job["name"].as_str())
        .collect();
    let mut eligible = BTreeSet::new();
    let mut attributed = withheld.is_none() && (!rerun || !receipts.is_empty());
    let mut trusted = !receipts.is_empty();
    for receipt in receipts {
        let Some((id, Some(job))) = receipt.as_u64().and_then(|id| job_ids.get_key_value(&id))
        else {
            attributed &= !rerun;
            trusted = false;
            break;
        };
        if rerun {
            attributed &=
                seen.insert(id) && job["attempt"].is_u64() && job["attempt"] == run["attempt"];
        }
        trusted &= job["conclusion"] == "success"
            && matches!(
                job["coverage"].as_str(),
                Some("complete" | "partial" | "untracked")
            );
    }
    let mut groups: BTreeMap<(String, String, String), Vec<&Value>> = BTreeMap::new();
    for entry in entries.into_iter().flatten() {
        if let (Some(job), Some(name), Some(key)) = (
            entry["job"].as_str(),
            entry["name"].as_str(),
            entry["key"].as_str(),
        ) {
            if valid_key(job) && valid_key(key) && !name.is_empty() {
                groups
                    .entry((job.into(), name.into(), key.into()))
                    .or_default()
                    .push(entry);
            } else {
                conflicts += 1;
            }
        } else {
            conflicts += 1;
        }
    }
    let mut owners: BTreeMap<&str, usize> = BTreeMap::new();
    let mut names: BTreeMap<&str, usize> = BTreeMap::new();
    let mut leg_keys: BTreeMap<&str, usize> = BTreeMap::new();
    for ((_, name, leg_key), copies) in &groups {
        *names.entry(name).or_default() += 1;
        *leg_keys.entry(leg_key).or_default() += 1;
        if let Some(cmds) = copies[0]["commands"].as_array() {
            for c in cmds {
                if let Some(k) = c["key"].as_str() {
                    *owners.entry(k).or_default() += 1;
                }
            }
        }
    }
    let mut omissions = BTreeMap::new();
    for ((family, name, leg_key), copies) in &groups {
        let first = copies[0];
        if copies.iter().any(|e| e["reuse_withheld"] == true) {
            unverified += 1;
            continue;
        }
        if copies.iter().skip(1).any(|e| {
            e["decision"] != first["decision"]
                || e["would_skip"] != first["would_skip"]
                || e["commands"] != first["commands"]
                || e["log"] != first["log"]
                || e["signed"] != first["signed"]
                || e["reused"] != first["reused"]
        }) {
            conflicts += 1;
            continue;
        }
        // An interrupted planner can leave a list of ordinary dispatches.
        // They still disqualify colliding proposals, but claim no savings
        // and don't conflict just because the planner never finished.
        if first["decision"] == "run" && first["would_skip"] == false {
            continue;
        }
        if !attributed {
            unverified += 1;
            continue;
        }
        if !trusted || !matches!(state, "active" | "shadow") || first["would_skip"] != true {
            conflicts += 1;
            continue;
        }
        if names.get(name.as_str()).copied().unwrap_or(0) > 1
            || leg_keys.get(leg_key.as_str()).copied().unwrap_or(0) > 1
        {
            unverified += 1;
            continue;
        }
        if state == "active" && first["decision"] != "skip" {
            continue;
        }
        if state == "shadow" && first["decision"] != "run" {
            conflicts += 1;
            continue;
        }
        let link = first["log"]
            .as_str()
            .filter(|s| super::github::valid_log(repo, s));
        if link.is_none() && !(first["log"].is_null() && super::signed(&first["signed"]).is_some())
        {
            unverified += 1;
            continue;
        }
        // A rerun cannot book a pass from the same run: the receipt might be inherited
        // from an earlier attempt rather than an omission made in this attempt.
        let current = run["id"].as_u64().unwrap_or(0);
        if first["reused"].as_array().is_some_and(|refs| {
            refs.iter().any(|item| {
                item.as_str()
                    .and_then(|s| s.split_once('/'))
                    .and_then(|(id, _)| id.parse::<u64>().ok())
                    == Some(current)
            })
        }) {
            unverified += 1;
            continue;
        }
        if link
            .and_then(|s| s.split("/actions/runs/").nth(1))
            .and_then(|s| s.split('/').next())
            .and_then(|s| s.parse::<u64>().ok())
            == Some(current)
        {
            unverified += 1;
            continue;
        }
        let commands = first["commands"].as_array();
        if commands.is_some_and(Vec::is_empty) {
            unverified += 1;
            continue;
        }
        let keys: BTreeSet<&str> = commands
            .into_iter()
            .flatten()
            .filter_map(|c| c["key"].as_str())
            .collect();
        if keys.iter().any(|k| owners.get(k).copied().unwrap_or(0) > 1) {
            unverified += 1;
            continue;
        }
        let named: Vec<_> = jobs.iter().filter(|j| j["name"] == *name).collect();
        if state == "active" {
            if jobs.iter().any(|j| {
                started(j)
                    && (j["name"] == *name || j["key"] == first["key"] || job_has_key(j, &keys))
            }) {
                conflicts += 1;
                continue;
            }
            // A failed-only rerun may schedule a different matrix child.
            // Neither a fresh planner nor a sibling establishes eligibility.
            if rerun
                && (copied.contains(name.as_str())
                    || named.len() != 1
                    || named[0]["attempt"] != run["attempt"]
                    || named[0]["coverage"] != "not-run"
                    || named[0]["conclusion"] != "skipped"
                    || named[0]["family"] != *family
                    || !named[0]["id"]
                        .as_u64()
                        .is_some_and(|id| matches!(job_ids.get(&id), Some(Some(_)))))
            {
                unverified += 1;
                continue;
            }
            if named.len() > 1
                || named
                    .iter()
                    .any(|j| j["coverage"] == "not-run" && j["conclusion"] == "cancelled")
                || jobs.iter().any(|j| {
                    started(j)
                        && (j["family"] == *family || j["family"].is_null())
                        && (j["coverage"] == "pending" || j["coverage"] == "unavailable")
                        && j["reporter"] != true
                })
            {
                unverified += 1;
                continue;
            }
            eligible.insert(leg_key.clone());
            omissions.insert(name.as_str(), family.as_str());
            if let Some(commands) = commands {
                // A class disagreement invalidates the price, not the recorded time.
                let class = first["declared_runner_class"].as_str().filter(|_| {
                    copies
                        .iter()
                        .all(|e| e["declared_runner_class"] == first["declared_runner_class"])
                });
                for c in commands {
                    let baseline = c["ms"].as_u64();
                    if baseline.is_some_and(|ms| ms > MAX_COMPARISON_MS) {
                        return Err("comparison duration out of bounds".into());
                    }
                    comparison.add(baseline.map(|ms| (ms, 0)))?;
                    if let Some(ms) = baseline {
                        planner_ms = planner_ms.saturating_add(ms);
                        if let Some(totals) = class.and_then(|c| classes.get_mut(c)) {
                            totals.0 = totals.0.saturating_add(ms);
                        }
                    } else {
                        unknown += 1;
                    }
                }
            } else {
                comparison.missing(1)?;
                unknown += 1;
            }
        } else {
            let matched: Vec<_> = if named.len() == 1 {
                named
            } else if named.is_empty() {
                jobs.iter()
                    .filter(|j| started(j) && job_has_key(j, &keys))
                    .collect()
            } else {
                vec![]
            };
            if matched.len() != 1
                || matched[0]["coverage"] != "complete"
                || (rerun
                    && (matched[0]["attempt"] != run["attempt"] || copied.contains(name.as_str())))
            {
                unverified += 1;
                continue;
            }
            let Some(commands) = commands else {
                unknown += 1;
                continue;
            };
            let actual = matched[0]["commands"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if commands.iter().any(|c| {
                actual.iter().filter(|a| a["key"] == c["key"]).count() != 1
                    || !actual.iter().any(|a| {
                        a["key"] == c["key"]
                            && matches!(a["decision"].as_str(), Some("run" | "skip"))
                    })
            }) {
                unverified += 1;
                continue;
            }
            eligible.insert(leg_key.clone());
            for c in commands {
                let a = actual.iter().find(|a| a["key"] == c["key"]).unwrap();
                if a["decision"] == "skip" {
                    overlap += 1;
                } else if let Some(ms) = c["ms"].as_u64() {
                    projected = projected.saturating_add(ms);
                    if let Some(class) = job_class(matched[0]).and_then(|c| classes.get_mut(c)) {
                        class.1 = class.1.saturating_add(ms);
                    }
                } else {
                    unknown += 1;
                }
            }
        }
    }
    outcomes.omissions(omissions, skipped_rows);
    let mut priced_ms = 0u64;
    let mut projected_priced_ms = 0u64;
    let mut usd_micros = 0u64;
    let mut projected_usd_micros = 0u64;
    let rows: Vec<Value> = classes.into_iter().map(|(class, (realized, projection))| {
        let (name, rate) = super::price::info(class, visibility).unwrap();
        let cost = ((realized as u128 * rate as u128) / 60000).min(u64::MAX as u128) as u64;
        let projected_cost = ((projection as u128 * rate as u128) / 60000).min(u64::MAX as u128) as u64;
        priced_ms = priced_ms.saturating_add(realized);
        projected_priced_ms = projected_priced_ms.saturating_add(projection);
        usd_micros = usd_micros.saturating_add(cost);
        projected_usd_micros = projected_usd_micros.saturating_add(projected_cost);
        json!({"class":class,"name":name,"usd_micros_per_minute":rate,"realized_ms":realized,"usd_micros":cost,"projected_ms":projection,"projected_usd_micros":projected_cost})
    }).collect();
    let realized = planner_ms.saturating_add(post);
    let cost = json!({"rates":super::price::RATES,"usd_micros":usd_micros,"priced_ms":priced_ms,"unpriced_ms":realized.saturating_sub(priced_ms),"projected_usd_micros":projected_usd_micros,"projected_priced_ms":projected_priced_ms,"projected_unpriced_ms":projected.saturating_sub(projected_priced_ms),"classes":rows});
    let result = json!({"realized_ms":realized,"planner_ms":planner_ms,"post_launch_ms":post,"projected_ms":projected,"overlap_commands":overlap,"unknown":unknown,"unverified":unverified,"conflicts":conflicts,"cost":cost});
    let comparison = (comparison.matched + comparison.unmatched > 0).then(|| comparison.value());
    Ok(Reconciled {
        savings: result,
        comparison,
        receipts: Receipts {
            attributed,
            eligible,
        },
        outcomes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn leg() -> Value {
        json!({"job":"test","name":"Test A","key":"job-a","decision":"skip","would_skip":true,
            "commands":[{"key":"cmd-a","ms":20},{"key":"cmd-b","ms":30}],
            "log":"https://github.com/example/project/actions/runs/1/job/10"})
    }
    fn report() -> Value {
        json!({"schema":"stoop.ci.report/1","repo":"example/project","runs":[{
            "id":2,"attempt":1,"plan":{"state":"active","jobs":[10],"entries":[leg()]},
            "jobs":[{"id":10,"name":"Plan","family":"plan","conclusion":"success","coverage":"untracked","commands":[],"totals":null}],
            "warnings":[], "savings":{"realized_ms":99999}
        }]})
    }
    fn calc(data: &mut Value) -> Value {
        normalize(data).unwrap();
        data["runs"][0]["savings"].clone()
    }
    #[test]
    fn reuse_evidence_preserves_mixed_origins_and_never_credits_invalid_data() {
        let mut data = report();
        data["runs"][0]["plan"]["entries"][0]["reason"] = json!("proved");
        data["runs"][0]["plan"]["entries"][0]["reused"] = json!(["1/1", "1/1"]);
        assert_eq!(calc(&mut data)["planner_ms"], 50);
        assert_eq!(
            data["runs"][0]["plan"]["entries"][0]["reused"],
            json!(["1/1", "1/1"])
        );
        assert_eq!(
            data["runs"][0]["plan"]["entries"][0]["commands"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let mut partial = data.clone();
        partial["runs"][0]["plan"]["entries"][0]["reused"] = json!(["1/1"]);
        assert_eq!(calc(&mut partial)["planner_ms"], 50);
        let mut excess = data.clone();
        excess["runs"][0]["plan"]["entries"][0]["reused"] = json!(["1/1", "1/1", "1/1"]);
        assert!(normalize(&mut excess).is_err());
        for commands in [Value::Null, json!([])] {
            let mut missing = data.clone();
            missing["runs"][0]["plan"]["entries"][0]["commands"] = commands;
            assert!(normalize(&mut missing).is_err());
        }
        let mut missing = data.clone();
        missing["runs"][0]["plan"]["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove("commands");
        assert!(normalize(&mut missing).is_err());

        let mut same_run = data.clone();
        same_run["runs"][0]["plan"]["entries"][0]["reused"] = json!(["2/1"]);
        assert!(normalize(&mut same_run).is_err());

        for bad in [
            json!(["01/1"]),
            json!([]),
            json!(["1/1", "0/1"]),
            json!(null),
        ] {
            let mut invalid = data.clone();
            invalid["runs"][0]["plan"]["entries"][0]["reused"] = bad;
            assert!(normalize(&mut invalid).is_err());
        }
        let mut forged = data.clone();
        forged["runs"][0]["plan"]["entries"][0]["log"] = json!("https://example.com/");
        assert!(normalize(&mut forged).is_err());

        let mut conflict = data.clone();
        let mut copy = conflict["runs"][0]["plan"]["entries"][0].clone();
        copy["reused"] = json!(["4/1"]);
        conflict["runs"][0]["plan"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(copy);
        let savings = calc(&mut conflict);
        assert_eq!(savings["planner_ms"], 0);
        assert_eq!(savings["conflicts"], 1);
    }

    #[test]
    fn replay_provenance_is_withheld_when_the_claimed_omission_started() {
        let mut data = report();
        data["runs"][0]["plan"]["entries"][0]["reason"] = json!("proved");
        data["runs"][0]["plan"]["entries"][0]["reused"] = json!(["1/1", "1/1"]);
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Test A","family":"test","conclusion":"success",
            "coverage":"complete","commands":[
                {"key":"cmd-a","decision":"run","without_ms":20,"with_ms":20},
                {"key":"cmd-b","decision":"run","without_ms":30,"with_ms":30}
            ],"totals":null
        }));
        assert_eq!(calc(&mut data)["planner_ms"], 0);
        let entry = &data["runs"][0]["plan"]["entries"][0];
        assert!(entry.get("reused").is_none());
        assert_eq!(entry["reuse_withheld"], true);
        assert_eq!(calc(&mut data)["planner_ms"], 0);
        assert!(data["runs"][0]["plan"]["entries"][0]
            .get("reused")
            .is_none());
    }

    #[test]
    fn withheld_shadow_reuse_reloads_without_projection() {
        let mut data = rerun();
        data["runs"][0]["plan"]["state"] = json!("shadow");
        data["runs"][0]["plan"]["jobs"] = json!([]);
        let entry = &mut data["runs"][0]["plan"]["entries"][0];
        entry["reason"] = json!("proved");
        entry["decision"] = json!("run");
        entry["reused"] = json!(["1/1", "1/1"]);
        assert_eq!(calc(&mut data)["projected_ms"], 0);
        assert_eq!(data["runs"][0]["plan"]["state"], "unknown");
        let held = &data["runs"][0]["plan"]["unverified_entries"][0];
        assert!(held.get("reused").is_none());
        assert_eq!(held["reuse_withheld"], true);
        assert_eq!(calc(&mut data)["projected_ms"], 0);
        assert!(data["runs"][0]["plan"]["unverified_entries"][0]
            .get("reused")
            .is_none());
    }

    #[test]
    fn attributed_shadow_recommendation_keeps_reuse() {
        let mut data = report();
        data["runs"][0]["plan"]["state"] = json!("shadow");
        let entry = &mut data["runs"][0]["plan"]["entries"][0];
        entry["reason"] = json!("proved");
        entry["decision"] = json!("run");
        entry["reused"] = json!(["1/1", "1/1"]);
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Test A","family":"test","conclusion":"success",
            "coverage":"complete","commands":[
                {"key":"cmd-a","decision":"run","without_ms":20,"with_ms":20},
                {"key":"cmd-b","decision":"run","without_ms":30,"with_ms":30}
            ],"totals":null
        }));
        assert_eq!(calc(&mut data)["projected_ms"], 50);
        assert_eq!(
            data["runs"][0]["plan"]["entries"][0]["reused"],
            json!(["1/1", "1/1"])
        );
    }

    #[test]
    fn comparison_recomputes_actual_pairs_and_verified_omissions() {
        let mut data = report();
        data["runs"][0]["comparison"] =
            json!({"without_ms":999999,"with_ms":0,"matched":1,"unmatched":0});
        data["runs"][0]["jobs"][0]["commands"] = json!([
            {"key":"run","decision":"run","without_ms":100,"with_ms":100},
            {"key":"missing","decision":"run"},
            {"key":"dup","decision":"skip","without_ms":50,"with_ms":0},
            {"key":"dup","decision":"skip","without_ms":50,"with_ms":0}
        ]);
        normalize(&mut data).unwrap();
        assert_eq!(
            data["runs"][0]["comparison"],
            json!({
                "without_ms":150,"with_ms":100,"matched":3,"unmatched":2
            })
        );

        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Test A","family":"test","key":"job-a",
            "conclusion":"success","coverage":"complete","commands":[
                {"key":"cmd-a","decision":"run","without_ms":30,"with_ms":30}
            ],"totals":null
        }));
        normalize(&mut data).unwrap();
        assert_eq!(
            data["runs"][0]["comparison"],
            json!({
                "without_ms":130,"with_ms":130,"matched":2,"unmatched":2
            })
        );
    }

    #[test]
    fn comparison_counts_unitemized_commands_without_inventing_times() {
        let mut data = report();
        let job = &mut data["runs"][0]["jobs"][0];
        job["coverage"] = json!("partial");
        job["totals"] = json!({"commands": 22, "skipped": 1, "saved_ms": 95});
        job["commands"] = json!([
            {"key":"x","decision":"skip","without_ms":100,"with_ms":0},
            {"key":"y","decision":"run"}
        ]);
        data["runs"][0]["plan"]["entries"] = json!([]);
        normalize(&mut data).unwrap();
        assert_eq!(
            data["runs"][0]["comparison"],
            json!({"without_ms":100,"with_ms":0,"matched":1,"unmatched":21})
        );
        data["runs"][0]["jobs"][0]["commands"] = json!([]);
        normalize(&mut data).unwrap();
        assert_eq!(
            data["runs"][0]["comparison"],
            json!({"without_ms":0,"with_ms":0,"matched":0,"unmatched":22})
        );
    }

    #[test]
    fn measured_plain_work_blocks_a_claimed_omission_without_booking_savings() {
        let mut data = report();
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Different job","family":"another","conclusion":"success","coverage":"complete",
            "commands":[{"key":"cmd-a","decision":"run","reason":"other",
                "source":"measured","ms":13,"without_ms":13,"with_ms":13}],
            "totals":{"commands":1,"untraced":1,"command_ms":12,"saved_ms":0}
        }));
        let savings = calc(&mut data);
        assert_eq!(savings["realized_ms"], 0);
        assert_eq!(savings["unknown"], 0);
        assert_eq!(savings["conflicts"], 1);
        assert_eq!(
            data["runs"][0]["comparison"],
            json!({"without_ms":13,"with_ms":13,"matched":1,"unmatched":0})
        );
    }

    #[test]
    fn comparison_rejects_partial_and_out_of_bounds_pairs() {
        for command in [
            json!({"key":"x","with_ms":1}),
            json!({"key":"x","with_ms":1,"without_ms":null}),
            json!({"key":"x","with_ms":1,"without_ms":4_320_000_000_001u64}),
            json!({"key":"x","decision":"run","without_ms":4,"with_ms":5}),
            json!({"key":"x","decision":"skip","without_ms":4,"with_ms":1}),
            json!({"key":"x","decision":"early","without_ms":4,"with_ms":5}),
        ] {
            let mut data = report();
            data["runs"][0]["jobs"][0]["commands"] = json!([command]);
            assert!(normalize(&mut data).is_err());
        }
    }

    #[test]
    fn mixed_costs_and_disagreeing_receipts() {
        let mut r = report();
        r["runs"][0]["visibility"] = json!("private");
        r["runs"][0]["plan"]["entries"][0]["declared_runner_class"] =
            json!("namespace-linux-amd64-2x4");
        r["runs"][0]["plan"]["entries"][0]["commands"] = json!([{"key":"cmd-a","ms":60000}]);
        r["runs"][0]["jobs"].as_array_mut().unwrap().extend([
            json!({"id":11,"name":"Linux","family":"linux","conclusion":"success","coverage":"complete","commands":[{"key":"linux","decision":"skip","without_ms":90000,"with_ms":0}],"totals":{"saved_ms":1},"runner_class":"github-linux-x64"}),
            json!({"id":12,"name":"Other","family":"other","conclusion":"success","coverage":"complete","commands":[{"key":"other","decision":"early","without_ms":50000,"with_ms":20000}],"totals":{"saved_ms":2}})
        ]);
        let s = calc(&mut r);
        assert_eq!(s["cost"]["usd_micros"], 11000);
        assert_eq!(s["cost"]["priced_ms"], 150000);
        assert_eq!(s["cost"]["unpriced_ms"], 30000);
        let mut copy = r["runs"][0]["plan"]["entries"][0].clone();
        copy["declared_runner_class"] = json!("github-linux-x64");
        r["runs"][0]["plan"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(copy);
        let s = calc(&mut r);
        assert_eq!(s["planner_ms"], 60000);
        assert_eq!(s["conflicts"], 0);
        assert_eq!(s["cost"]["unpriced_ms"], 90000);
        r["runs"][0]["visibility"] = json!("public");
        let s = calc(&mut r);
        assert_eq!(s["cost"]["usd_micros"], 0);
        assert_eq!(s["cost"]["priced_ms"], 90000);
    }

    #[test]
    fn omissions_and_launched_savings_round_once_per_runner_class() {
        let mut r = report();
        r["runs"][0]["plan"]["entries"][0]["declared_runner_class"] =
            json!("namespace-linux-amd64-2x4");
        r["runs"][0]["plan"]["entries"][0]["commands"] = json!([{"key":"cmd-a","ms":17}]);
        r["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Other","conclusion":"success","coverage":"complete",
            "commands":[{"key":"cached","decision":"skip","without_ms":13,"with_ms":0}],
            "totals":{"commands":1,"skipped":1,"exited_early":0},
            "runner_class":"namespace-linux-amd64-2x4"
        }));
        let s = calc(&mut r);
        assert_eq!(s["cost"]["rates"], "stoop-rates/2");
        assert_eq!(s["cost"]["usd_micros"], 1);
        assert_eq!(s["cost"]["classes"][0]["realized_ms"], 30);
        assert_eq!(s["cost"]["classes"][0]["usd_micros"], 1);
        assert_eq!(s["cost"]["unpriced_ms"], 0);
    }

    #[test]
    fn additive_observed_class_survives_replay_and_prices_shadow_and_actual_work() {
        let mut data = report();
        let run = &mut data["runs"][0];
        run["plan"]["state"] = json!("shadow");
        run["plan"]["entries"][0]["decision"] = json!("run");
        run["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"name":"Test A","family":"test","conclusion":"success","coverage":"complete",
            "runner_class":"namespace-linux-amd64-8x16",
            "commands":[{"key":"cmd-a","decision":"skip","without_ms":60,"with_ms":0},
                {"key":"cmd-b","decision":"run","without_ms":30,"with_ms":30}],
            "totals":{"commands":2,"skipped":1,"exited_early":0}
        }));
        let savings = calc(&mut data);
        let job = &data["runs"][0]["jobs"][1];
        assert_eq!(job.get("runner_class"), Some(&Value::Null));
        assert_eq!(job["observed_runner_class"], "namespace-linux-amd64-8x16");
        assert_eq!(savings["cost"]["usd_micros"], 8);
        assert_eq!(savings["cost"]["projected_usd_micros"], 4);
        let once = data.clone();
        normalize(&mut data).unwrap();
        assert_eq!(data, once);

        data["runs"][0]["jobs"][1]["runner_class"] = json!("github-linux-x64");
        assert_eq!(
            normalize(&mut data).unwrap_err(),
            "conflicting runner classes"
        );
        data["runs"][0]["jobs"][1]["observed_runner_class"] = json!("unknown");
        assert_eq!(normalize(&mut data).unwrap_err(), "invalid runner class");
        data["runs"][0]["jobs"][1]["observed_runner_class"] = json!("github-linux-x64");
        normalize(&mut data).unwrap();
        let job = &data["runs"][0]["jobs"][1];
        assert_eq!(job["runner_class"], "github-linux-x64");
        assert!(job.get("observed_runner_class").is_none());
    }

    #[test]
    fn malformed_runner_fields_are_rejected_and_old_reports_unpriced() {
        let mut r = report();
        assert_eq!(calc(&mut r)["cost"]["unpriced_ms"], 50);
        r["runs"][0]["plan"]["entries"][0]["declared_runner_class"] = json!("custom-pool");
        assert!(normalize(&mut r).is_err());
        r["runs"][0]["plan"]["entries"][0]["declared_runner_class"] = Value::Null;
        r["runs"][0]["jobs"][0]["labels"] = json!([]);
        assert!(normalize(&mut r).is_err());
        r["runs"][0]["jobs"][0]["labels"] = json!(["valid"]);
        r["runs"][0]["visibility"] = json!("internal");
        assert!(normalize(&mut r).is_err());
    }
    #[test]
    fn active_omissions_and_duplicate_receipts() {
        let mut r = report();
        assert_eq!(calc(&mut r)["realized_ms"], 50);
        r["runs"][0]["plan"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(leg());
        assert_eq!(calc(&mut r)["planner_ms"], 50);
        assert_eq!(r["runs"][0]["outcomes"]["not_launched"], 1);
        r["runs"][0]["plan"]["entries"][1]["commands"][0]["ms"] = json!(21);
        let s = calc(&mut r);
        assert_eq!(s["planner_ms"], 0);
        assert_eq!(s["conflicts"], 1);
        assert_eq!(r["runs"][0]["outcomes"]["not_launched"], 0);
    }

    #[test]
    fn job_outcomes_use_complete_current_decisions_without_requiring_clocks() {
        let mut data = report();
        let run = &mut data["runs"][0];
        run["plan"]["entries"] = json!([]);
        run["outcomes"] = json!({"full":999});
        let job = |id: u64, decisions: &[&str]| {
            let commands: Vec<_> = decisions
                .iter()
                .enumerate()
                .map(|(i, d)| json!({"key":format!("c{id}-{i}"),"decision":d}))
                .collect();
            json!({"id":id,"name":format!("job-{id}"),"coverage":"complete","conclusion":"success",
                "commands":commands,"totals":{"commands":decisions.len(),
                    "skipped":decisions.iter().filter(|d| **d == "skip").count(),
                    "exited_early":decisions.iter().filter(|d| **d == "early").count()}})
        };
        let jobs = run["jobs"].as_array_mut().unwrap();
        jobs.extend([
            job(11, &["run", "run"]),
            job(12, &["skip", "skip"]),
            job(13, &["skip", "run"]),
            job(14, &["early"]),
            job(15, &[]),
            job(16, &["run"]),
            job(16, &["run"]),
        ]);
        for (id, field, value) in [
            (17, "coverage", json!("partial")),
            (18, "conclusion", json!("failure")),
            (19, "conclusion", json!("cancelled")),
            (20, "attempt", json!(2)),
            (21, "coverage", json!("pending")),
        ] {
            let mut row = job(id, &["skip"]);
            row[field] = value;
            jobs.push(row);
        }
        let mut contradictory = job(22, &["skip"]);
        contradictory["totals"]["skipped"] = json!(0);
        jobs.push(contradictory);
        let s = calc(&mut data);
        assert_eq!(s["realized_ms"], 0);
        assert_eq!(
            data["runs"][0]["outcomes"],
            json!({"full":1,"stooped":1,"mixed":2,"not_launched":0,"other":10})
        );
    }

    #[test]
    fn skipped_placeholders_match_verified_omissions_once_by_name_then_family() {
        let mut data = report();
        let run = &mut data["runs"][0];
        let mut second = leg();
        second["name"] = json!("Test B");
        second["key"] = json!("job-b");
        second["commands"] = Value::Null;
        run["plan"]["entries"] = json!([leg(), leg(), second]);
        run["jobs"].as_array_mut().unwrap().extend([
            json!({"id":11,"name":"matrix","family":"test","conclusion":"skipped","coverage":"not-run","commands":[]}),
            json!({"id":12,"name":"Test A","conclusion":"skipped","coverage":"not-run","commands":[]}),
            json!({"id":13,"name":"another","family":"test","conclusion":"skipped","coverage":"not-run","commands":[]}),
            json!({"id":14,"name":"other","family":"other","conclusion":"skipped","coverage":"not-run","commands":[]}),
            json!({"id":15,"name":"cancelled","family":"test","conclusion":"cancelled","coverage":"not-run","commands":[]}),
        ]);
        assert_eq!(calc(&mut data)["unknown"], 1);
        assert_eq!(
            data["runs"][0]["outcomes"],
            json!({"full":0,"stooped":0,"mixed":0,"not_launched":2,"other":4})
        );
        data["runs"][0]["jobs"][0]["conclusion"] = json!("failure");
        calc(&mut data);
        assert_eq!(
            data["runs"][0]["outcomes"],
            json!({"full":0,"stooped":0,"mixed":0,"not_launched":0,"other":6})
        );
    }

    #[test]
    fn matching_name_cannot_hide_a_skipped_job_in_another_family() {
        for (family, other) in [(json!("docs"), 2), (json!("test"), 1), (Value::Null, 1)] {
            let mut data = report();
            data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
                "id":11,"name":"Test A","family":family,"conclusion":"skipped",
                "coverage":"not-run","commands":[]
            }));
            assert_eq!(calc(&mut data)["planner_ms"], 50);
            let outcomes = &data["runs"][0]["outcomes"];
            assert_eq!(outcomes["not_launched"], 1);
            assert_eq!(outcomes["other"], other);
        }
    }

    #[test]
    fn run_only_collisions_count_only_against_proposed_savings() {
        let mut r = report();
        let fixed = json!({"job":"setup","name":"Setup","key":"job-a","decision":"run",
            "would_skip":false,"commands":null,"log":null});
        let mut check = fixed.clone();
        check["job"] = json!("check");
        check["name"] = json!("Check");
        r["runs"][0]["plan"]["entries"] = json!([fixed, check]);
        assert_eq!(calc(&mut r)["unverified"], 0);
        r["runs"][0]["plan"]["entries"][0] = leg();
        let s = calc(&mut r);
        assert_eq!(s["unverified"], 1);
        assert_eq!(s["planner_ms"], 0);
    }
    #[test]
    fn a_cancelled_planner_cannot_claim_savings_or_conflict_with_ordinary_runs() {
        let mut data = report();
        data["runs"][0]["jobs"][0]["conclusion"] = json!("cancelled");
        data["runs"][0]["jobs"][0]["coverage"] = json!("partial");
        let mut dispatch = leg();
        dispatch["decision"] = json!("run");
        dispatch["would_skip"] = json!(false);
        dispatch["commands"] = Value::Null;
        dispatch["log"] = Value::Null;
        data["runs"][0]["plan"]["entries"] = json!([dispatch]);
        let ordinary = calc(&mut data);
        assert_eq!(ordinary["conflicts"], 0);
        assert_eq!(ordinary["realized_ms"], 0);
        assert_eq!(ordinary["unknown"], 1);
        data["runs"][0]["plan"]["entries"][0] = leg();
        let claimed = calc(&mut data);
        assert_eq!(claimed["conflicts"], 1);
        assert_eq!(claimed["realized_ms"], 0);
    }
    #[test]
    fn execution_conflicts_across_family_and_keeps_actual_savings() {
        let mut r = report();
        r["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({"id":11,"name":"Different","family":"another","conclusion":"success","coverage":"complete","commands":[{"key":"cmd-a","decision":"skip","without_ms":7,"with_ms":0}],"totals":{"saved_ms":3}}));
        let s = calc(&mut r);
        assert_eq!(s["planner_ms"], 0);
        assert_eq!(s["post_launch_ms"], 7);
        assert_eq!(s["conflicts"], 1);
    }
    #[test]
    fn shadow_omits_replayed_skips_and_partial_matches() {
        let mut r = report();
        r["runs"][0]["plan"]["state"] = json!("shadow");
        r["runs"][0]["plan"]["entries"][0]["decision"] = json!("run");
        r["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({"id":11,"name":"Test A","family":"test","conclusion":"success","coverage":"complete","commands":[{"key":"cmd-a","decision":"skip","without_ms":11,"with_ms":0},{"key":"cmd-b","decision":"run"}],"totals":{"saved_ms":3}}));
        let s = calc(&mut r);
        assert_eq!(s["realized_ms"], 11);
        assert_eq!(s["projected_ms"], 30);
        assert_eq!(s["overlap_commands"], 1);
        assert_eq!(r["runs"][0]["outcomes"]["not_launched"], 0);
        r["runs"][0]["jobs"][1]["coverage"] = json!("partial");
        let s = calc(&mut r);
        assert_eq!(s["projected_ms"], 0);
        assert_eq!(s["unverified"], 1);
    }
    #[test]
    fn missing_links_clocks_and_failed_planner_never_add() {
        let mut r = report();
        r["runs"][0]["plan"]["entries"][0]["commands"] = Value::Null;
        let s = calc(&mut r);
        assert_eq!(s["unknown"], 1);
        assert_eq!(s["planner_ms"], 0);
        r["runs"][0]["plan"]["entries"][0]["log"] = json!("https://example.invalid/");
        assert_eq!(calc(&mut r)["unverified"], 1);
        r["runs"][0]["plan"]["entries"][0] = leg();
        r["runs"][0]["jobs"][0]["conclusion"] = json!("failure");
        let s = calc(&mut r);
        assert_eq!(s["conflicts"], 1);
        assert_eq!(s["realized_ms"], 0);
    }
    #[test]
    fn missing_job_totals_are_not_a_measured_zero() {
        let mut r = report();
        r["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id": 11, "name": "Other", "family": "other", "conclusion": "success",
            "coverage": "partial", "commands": [{"key": "other", "decision": "skip"}],
            "totals": null
        }));
        let s = calc(&mut r);
        assert_eq!(s["unknown"], 1);
        assert_eq!(s["post_launch_ms"], 0);
    }
    #[test]
    fn pending_reporter_exclusion_is_narrow_and_rerun_is_not_rebooked() {
        let mut r = report();
        r["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({"id":12,"name":"Report","family":null,"conclusion":"in_progress","coverage":"pending","commands":[],"reporter":true}));
        assert_eq!(
            reconcile(&r["runs"][0], "example/project").unwrap().savings["planner_ms"],
            50
        );
        assert_eq!(calc(&mut r)["unverified"], 1); // A stored flag alone is not trusted.
        r["runs"][0]["jobs"][1]["reporter"] = json!(true);
        r["runs"][0]["plan"]["entries"][0]["log"] =
            json!("https://github.com/example/project/actions/runs/2/job/9");
        assert_eq!(
            reconcile(&r["runs"][0], "example/project").unwrap().savings["unverified"],
            1
        );
        r["runs"][0]["attempt"] = json!(2);
        r["runs"][0]["plan"]["entries"][0]["log"] =
            json!("https://github.com/example/project/actions/runs/1/job/9");
        let s = calc(&mut r);
        assert_eq!(s["planner_ms"], 0);
        assert_eq!(s["unverified"], 1);
    }
    fn rerun() -> Value {
        let mut data = report();
        let run = &mut data["runs"][0];
        run["attempt"] = json!(2);
        run["started"] = json!("2024-01-01T00:01:00Z");
        run["completed"] = json!("2024-01-01T00:02:00Z");
        let planner = &mut run["jobs"][0];
        planner["attempt"] = json!(2);
        planner["started"] = json!("2024-01-01T00:01:02Z");
        planner["completed"] = json!("2024-01-01T00:01:04Z");
        data
    }

    fn eligible_rerun() -> Value {
        let mut data = rerun();
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":11,"attempt":2,"name":"Test A","family":"test","conclusion":"skipped",
            "coverage":"not-run","commands":[],"started":"2024-01-01T00:01:30Z",
            "completed":"2024-01-01T00:01:30Z"
        }));
        data
    }

    #[test]
    fn rerun_requires_this_leg_not_a_sibling_or_a_carried_result() {
        assert_eq!(calc(&mut report())["planner_ms"], 50);
        assert_eq!(calc(&mut rerun())["unverified"], 1);
        assert_eq!(calc(&mut eligible_rerun())["planner_ms"], 50);
        for (field, value) in [
            ("attempt", Value::Null),
            ("family", json!("different")),
            ("name", json!("Test B")),
            ("conclusion", json!("cancelled")),
            ("started", Value::Null),
            ("completed", Value::Null),
        ] {
            let mut data = eligible_rerun();
            data["runs"][0]["jobs"][1][field] = value;
            assert_eq!(calc(&mut data)["unverified"], 1, "{data}");
            assert_eq!(data["runs"][0]["savings"]["planner_ms"], 0);
            assert_eq!(data["runs"][0]["outcomes"]["not_launched"], 0);
        }
        for clock in ["2024-01-01T00:00:30Z", "2024-01-01T00:01:00Z"] {
            let mut data = eligible_rerun();
            data["runs"][0]["jobs"][1]["started"] = json!(clock);
            data["runs"][0]["jobs"][1]["completed"] = json!(clock);
            assert_eq!(calc(&mut data)["unverified"], 1);
        }
        let mut data = eligible_rerun();
        let mut copy = data["runs"][0]["jobs"][1].clone();
        copy["id"] = json!(12);
        copy["started"] = json!("2024-01-01T00:00:03Z");
        copy["completed"] = json!("2024-01-01T00:00:50Z");
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(copy);
        assert_eq!(calc(&mut data)["unverified"], 1);
        let once = data.clone();
        assert_eq!(calc(&mut data)["planner_ms"], 0);
        assert_eq!(data, once);
        assert_eq!(
            data["runs"][0]["copied_jobs"],
            json!([{"id":12,"name":"Test A"}])
        );
    }

    #[test]
    fn mixed_rerun_keeps_only_verified_omissions_visible_on_replay() {
        let mut data = eligible_rerun();
        let mut sibling = leg();
        sibling["name"] = json!("Test B");
        sibling["key"] = json!("job-b");
        sibling["commands"] = json!([{"key":"other","ms":77}]);
        data["runs"][0]["plan"]["entries"] = json!([sibling, leg()]);
        let s = calc(&mut data);
        assert_eq!(s["planner_ms"], 50);
        assert_eq!(s["unverified"], 1);
        let plan = &data["runs"][0]["plan"];
        assert_eq!(plan["entries"].as_array().unwrap().len(), 1);
        assert_eq!(plan["entries"][0]["name"], "Test A");
        assert_eq!(plan["unverified_entries"][0]["name"], "Test B");
        let once = data.clone();
        normalize(&mut data).unwrap();
        assert_eq!(data, once);
    }

    #[test]
    fn rerun_does_not_project_shadow_receipts_against_uncertain_jobs() {
        let mut data = eligible_rerun();
        let run = &mut data["runs"][0];
        run["plan"]["state"] = json!("shadow");
        run["plan"]["entries"][0]["decision"] = json!("run");
        let job = &mut run["jobs"][1];
        job["conclusion"] = json!("success");
        job["coverage"] = json!("complete");
        job["commands"] =
            json!([{"key":"cmd-a","decision":"run"},{"key":"cmd-b","decision":"run"}]);
        assert_eq!(calc(&mut data)["projected_ms"], 50);
        data["runs"][0]["jobs"][1]["attempt"] = Value::Null;
        let s = calc(&mut data);
        assert_eq!(s["projected_ms"], 0);
        assert_eq!(s["unverified"], 1);
    }

    #[test]
    fn uncertain_rerun_keeps_counts_but_excludes_all_clocks_on_replay() {
        let mut data = eligible_rerun();
        data["runs"][0]["jobs"].as_array_mut().unwrap().push(json!({
            "id":12,"attempt":2,"name":"Earlier","family":"other","conclusion":"success",
            "coverage":"complete","started":"2024-01-01T00:00:30Z","completed":"2024-01-01T00:01:00Z",
            "seconds":30,"totals":{"commands":1,"skipped":1,"saved_ms":18,"lookup_ms":2,"command_ms":20},
            "commands":[{"key":"x","decision":"skip","source":"measured","ms":20,"lookup_ms":2,"prior_ms":20,"without_ms":20,"with_ms":0}]
        }));
        let s = calc(&mut data);
        assert_eq!(s["post_launch_ms"], 0);
        let job = &data["runs"][0]["jobs"][2];
        assert!(job["seconds"].is_null());
        assert_eq!(job["totals"], json!({"commands":1,"skipped":1}));
        let c = &job["commands"][0];
        assert_eq!(c["decision"], "skip");
        for key in ["ms", "lookup_ms", "prior_ms", "without_ms", "with_ms"] {
            assert!(c[key].is_null(), "{c}");
        }
        let once = data.clone();
        normalize(&mut data).unwrap();
        assert_eq!(data, once);
    }

    #[test]
    fn rerun_needs_one_attributed_planner_and_an_external_log() {
        assert_eq!(calc(&mut eligible_rerun())["planner_ms"], 50);
        for (field, value) in [
            ("attempt", Value::Null),
            ("attempt", json!(1)),
            ("attempt", json!("2")),
            ("started", Value::Null),
            ("started", json!("2024-01-01T00:00:58Z")),
            ("started", json!("2024-01-01T00:01:06Z")),
            ("completed", Value::Null),
            ("completed", json!("2024-02-30T00:01:05Z")),
            ("completed", json!("2024-01-01T00:02:01Z")),
        ] {
            let mut data = eligible_rerun();
            data["runs"][0]["jobs"][0][field] = value;
            let s = calc(&mut data);
            assert_eq!(s["planner_ms"], 0, "{data}");
            assert_eq!(s["unverified"], 1, "{data}");
        }
        for ids in [json!([]), json!([10, 10]), json!([11]), json!([10, "10"])] {
            let mut data = rerun();
            data["runs"][0]["plan"]["jobs"] = ids;
            assert_eq!(calc(&mut data)["unverified"], 1);
        }
        let mut data = rerun();
        data["runs"][0]["started"] = Value::Null;
        for _ in 0..2 {
            assert_eq!(calc(&mut data)["unverified"], 1);
            assert_eq!(data["runs"][0]["plan"]["state"], "unknown");
            assert_eq!(data["runs"][0]["plan"]["entries"], json!([]));
            assert_eq!(
                data["runs"][0]["plan"]["unverified_entries"][0]["key"],
                "job-a"
            );
        }
        let mut data = rerun();
        let duplicate = data["runs"][0]["jobs"][0].clone();
        data["runs"][0]["jobs"]
            .as_array_mut()
            .unwrap()
            .push(duplicate);
        assert_eq!(calc(&mut data)["unverified"], 1);
        let mut data = eligible_rerun();
        data["runs"][0]["plan"]["entries"][0]["log"] =
            json!("https://github.com/example/project/actions/runs/2/job/8");
        assert_eq!(calc(&mut data)["unverified"], 1);
    }

    #[test]
    fn stored_earlier_attempt_work_and_receipts_are_excluded_once() {
        let mut data = rerun();
        let job = &mut data["runs"][0]["jobs"][0];
        job["started"] = json!("2024-01-01T00:00:00Z");
        job["completed"] = json!("2024-01-01T00:00:59Z");
        job["commands"] = json!([{"key":"old","decision":"skip","without_ms":10,"with_ms":0}]);
        for _ in 0..2 {
            assert_eq!(calc(&mut data)["realized_ms"], 0);
            let run = &data["runs"][0];
            assert!(run.get("comparison").is_none());
            assert_eq!(run["jobs"], json!([]));
            assert_eq!(run["plan"]["jobs"], json!([]));
            assert_eq!(run["plan"]["entries"], json!([]));
            assert_eq!(run["warnings"].as_array().unwrap().len(), 1);
        }
    }

    #[test]
    fn cancelled_run_keeps_finished_work_and_ignores_jobs_without_a_runner() {
        let mut data = report();
        let run = &mut data["runs"][0];
        run["conclusion"] = json!("cancelled");
        run["jobs"].as_array_mut().unwrap().extend([
            json!({"id":11,"name":"done","conclusion":"success","coverage":"complete",
                "commands":[{"key":"timed","decision":"early","without_ms":10,"with_ms":4}],
                "totals":{"commands":1,"exited_early":1}}),
            json!({"id":12,"name":"queued","conclusion":"cancelled","coverage":"not-run","commands":[]}),
            json!({"id":13,"name":"stopped","conclusion":"cancelled","coverage":"partial",
                "commands":[{"key":"stopped","decision":"skip","prior_ms":90,"without_ms":90,"with_ms":0}]}),
            json!({"id":14,"name":"late","conclusion":"timed_out","coverage":"partial","commands":[]}),
        ]);
        let s = calc(&mut data);
        assert_eq!(s["post_launch_ms"], 6);
        assert_eq!(s["unknown"], 2);
        assert_eq!(data["runs"][0]["comparison"]["unmatched"], 2);
        assert!(data["runs"][0]["jobs"][3]["commands"][0]
            .get("with_ms")
            .is_none());
    }

    #[test]
    fn collisions_and_invalid_command_shapes_are_rejected() {
        let mut r = report();
        let mut other = leg();
        other["name"] = json!("Other");
        other["key"] = json!("job-b");
        r["runs"][0]["plan"]["entries"]
            .as_array_mut()
            .unwrap()
            .push(other);
        let s = calc(&mut r);
        assert_eq!(s["planner_ms"], 0);
        assert_eq!(s["unverified"], 2);
        for value in [
            json!({}),
            json!([{"key":"x","ms":-1}]),
            json!([{"key":"x","ms":1.2}]),
            json!([{"key":"x","ms":1},{"key":"x","ms":2}]),
        ] {
            assert!(commands(Some(&value), true).is_err());
        }
        assert!(commands(Some(&json!([{"key":"x","ms":1}])), false).is_err());
    }
}

//! Verify that every omitted CI leg is accounted for by the planner's report.
use super::model;
use crate::gha::workflow;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path};

const HELP: &str = "stoop ci verify --needs FILE [--plan-job ID] [--workflow PATH] [--matrix ID=FILE]... [--format text|json]";

#[derive(Default)]
struct Options {
    needs: Option<String>,
    plan: Option<String>,
    workflow: Option<String>,
    matrices: BTreeMap<String, Value>,
    json: bool,
}

fn options(args: &[OsString]) -> Result<Options, String> {
    let mut o = Options::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or("arguments must be UTF-8")?;
        let value = args
            .next()
            .and_then(|s| s.to_str())
            .ok_or("option requires a UTF-8 value")?;
        match arg {
            "--needs" if o.needs.is_none() => o.needs = Some(value.into()),
            "--plan-job" if o.plan.is_none() => o.plan = Some(value.into()),
            "--workflow" if o.workflow.is_none() => o.workflow = Some(value.into()),
            "--matrix" => model::add_matrix(&mut o.matrices, value)?,
            "--format" => match value {
                "text" => o.json = false,
                "json" => o.json = true,
                _ => return Err("invalid format".into()),
            },
            _ => return Err(format!("unknown or duplicate option: {arg}")),
        }
    }
    if o.needs.is_none() {
        return Err("--needs is required".into());
    }
    if o.plan.as_deref().is_some_and(|id| !model::valid_id(id)) {
        return Err("invalid plan job".into());
    }
    Ok(o)
}

#[derive(Serialize)]
struct Job {
    id: String,
    result: String,
    universe: usize,
    ran: usize,
    omitted: usize,
    problems: Vec<String>,
}
#[derive(Serialize)]
struct Omitted {
    job: String,
    name: String,
    digest: Option<String>,
    log: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reused: Option<Vec<String>>,
}
#[derive(Serialize)]
struct Report {
    schema: &'static str,
    ok: bool,
    plan_job: String,
    jobs: Vec<Job>,
    omitted: Vec<Omitted>,
    problems: Vec<String>,
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing {name}"))
}
fn valid_attempt(report_attempt: Option<u64>, current_attempt: u64) -> bool {
    report_attempt.is_some_and(|attempt| attempt > 0 && attempt <= current_attempt)
}

fn positive(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok().filter(|n| *n > 0)
}
fn safe_path(path: &str) -> bool {
    let p = Path::new(path);
    p.parent() == Some(Path::new(".github/workflows"))
        && matches!(p.extension().and_then(|s| s.to_str()), Some("yml" | "yaml"))
        && p.components().all(|c| matches!(c, Component::Normal(_)))
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.'))
}
fn original_log(url: &str, repo: &str, current: u64) -> bool {
    let prefix = format!("https://github.com/{repo}/actions/runs/");
    let Some(rest) = url.strip_prefix(&prefix) else {
        return false;
    };
    let Some((run, job)) = rest.split_once("/job/") else {
        return false;
    };
    positive(run).is_some_and(|n| n != current && n.to_string() == run)
        && positive(job).is_some_and(|n| n.to_string() == job)
}
fn has_need(job: &Value, plan: &str) -> bool {
    job["needs"].as_str() == Some(plan)
        || job["needs"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(plan)))
}
fn is_candidate(job: &Value, plan: &str) -> bool {
    has_need(job, plan)
        && job["if"]
            .as_str()
            .is_some_and(|s| s.contains(&format!("needs.{plan}.outputs.skip")))
}
fn problem(job: &mut Job, message: impl Into<String>) {
    job.problems.push(message.into());
}

fn check_emitted(
    row: &mut Job,
    job: &Value,
    output: Option<&str>,
    expected: &BTreeSet<String>,
    required: bool,
) {
    let emitted = output.filter(|s| !s.is_empty());
    if !required {
        if emitted.is_some() || !job["emitted_digest"].is_null() {
            problem(row, "unexpected emitted matrix");
        }
        return;
    }
    let Some(emitted) = emitted else {
        problem(row, "missing emitted matrix");
        return;
    };
    if job["emitted_digest"].as_str() != Some(model::emitted_digest(emitted).as_str()) {
        problem(row, "emitted digest mismatch");
    }
    let values = serde_json::from_str::<Value>(emitted).ok().and_then(|v| {
        let obj = v.as_object()?;
        if obj.len() != 1 {
            return None;
        }
        obj.get("include")?.as_array().cloned()
    });
    match values {
        Some(values) => {
            let actual: BTreeSet<_> = values.iter().map(model::leg_digest).collect();
            if values.is_empty() || actual.len() != values.len() || actual != *expected {
                problem(row, "emitted matrix does not match run legs");
            }
        }
        None => problem(row, "invalid emitted matrix"),
    }
}

fn run(o: &Options) -> Result<Report, String> {
    let plan = o.plan.as_deref().unwrap_or("stoop-plan");
    let sha = env("GITHUB_SHA")?;
    if sha.len() != 40
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("invalid GITHUB_SHA".into());
    }
    let repository = env("GITHUB_REPOSITORY")?;
    let parts: Vec<_> = repository.split('/').collect();
    if parts.len() != 2
        || parts.iter().any(|p| {
            p.is_empty()
                || !p
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
    {
        return Err("invalid GITHUB_REPOSITORY".into());
    }
    let run_id = positive(&env("GITHUB_RUN_ID")?).ok_or("invalid GITHUB_RUN_ID")?;
    let attempt = positive(&env("GITHUB_RUN_ATTEMPT")?).ok_or("invalid GITHUB_RUN_ATTEMPT")?;
    let workflow_ref = env("GITHUB_WORKFLOW_REF")?;
    let prefix = format!("{repository}/");
    let (ref_path, reference) = workflow_ref
        .strip_prefix(&prefix)
        .and_then(|s| s.rsplit_once('@'))
        .ok_or("invalid GITHUB_WORKFLOW_REF")?;
    if reference.is_empty() || !safe_path(ref_path) {
        return Err("invalid GITHUB_WORKFLOW_REF".into());
    }
    let root = fs::canonicalize(".").map_err(|_| "cannot resolve checkout")?;
    let expected = fs::canonicalize(ref_path).map_err(|_| "cannot read workflow")?;
    let resolved = fs::canonicalize(o.workflow.as_deref().unwrap_or(ref_path))
        .map_err(|_| "cannot read workflow")?;
    if !expected.starts_with(&root) || resolved != expected {
        return Err("workflow does not match GITHUB_WORKFLOW_REF".into());
    }
    let path = ref_path;
    let text = fs::read_to_string(&resolved).map_err(|_| "cannot read workflow")?;
    super::edit::validate_yaml(&text)?;
    let workflow = workflow::parse(path, &text)?;
    let needs_text =
        fs::read_to_string(o.needs.as_ref().unwrap()).map_err(|_| "cannot read needs file")?;
    let needs: Value = serde_json::from_str(&needs_text).map_err(|_| "invalid needs JSON")?;
    if !needs.is_object() {
        return Err("needs must be an object".into());
    }
    let mut out = Report {
        schema: "stoop.ci.verify/1",
        ok: false,
        plan_job: plan.into(),
        jobs: Vec::new(),
        omitted: Vec::new(),
        problems: Vec::new(),
    };
    let plan_need = &needs[plan];
    if plan_need["result"] != "success" {
        out.problems.push("plan job did not succeed".into());
        return Ok(out);
    }
    let report: Value = match plan_need["outputs"]["report"]
        .as_str()
        .and_then(|s| serde_json::from_str(s).ok())
    {
        Some(v) => v,
        None => {
            out.problems.push("missing or invalid plan report".into());
            return Ok(out);
        }
    };
    if report["schema"] != "stoop.ci.plan/2"
        || report["what_if"] != false
        || report["sha"] != sha
        || report["repository"] != repository
        || report["workflow"] != path
        || report["plan_job"] != plan
        || report["run_id"].as_u64() != Some(run_id)
        || !valid_attempt(report["run_attempt"].as_u64(), attempt)
    {
        out.problems
            .push("plan report scope or schema mismatch".into());
    }
    let skip = plan_need["outputs"]["skip"].as_str().unwrap_or("");
    if report["skip"] != skip || !skip.starts_with(',') || !skip.ends_with(',') {
        out.problems.push("invalid skip output".into());
    }
    let mut skipped = BTreeSet::new();
    for id in skip.split(',').filter(|s| !s.is_empty()) {
        if !model::valid_id(id) || !skipped.insert(id.to_owned()) {
            out.problems.push("invalid or duplicate skipped job".into());
        }
    }
    if skip != "," {
        let fields: Vec<_> = skip.split(',').collect();
        if fields.len() < 3 || fields[1..fields.len() - 1].iter().any(|s| s.is_empty()) {
            out.problems.push("invalid skip delimiters".into());
        }
    }
    let mut runners = BTreeMap::new();
    let mut neutral = BTreeSet::new();
    if let Some(steps) = workflow.root["jobs"][plan]["steps"].as_array() {
        if let Some(command) = steps.last().and_then(|s| s["run"].as_str()) {
            let mut words = command.split_ascii_whitespace();
            while let Some(word) = words.next() {
                if word == "--runner" {
                    let Some(value) = words.next() else {
                        out.problems.push("invalid planner runner".into());
                        break;
                    };
                    if let Err(e) = model::add_runner(&mut runners, value) {
                        out.problems.push(format!("invalid planner runner: {e}"));
                    }
                } else if word == "--neutral-setup" {
                    let Some(value) = words.next() else {
                        out.problems.push("invalid neutral setup".into());
                        break;
                    };
                    if !model::valid_id(value) || !neutral.insert(value.to_owned()) {
                        out.problems.push("invalid neutral setup".into());
                    }
                }
            }
        }
    }
    let checkout = std::env::current_dir().map_err(|_| "working directory unavailable")?;
    let store = crate::run::env_str("STOOP_STORE").map(std::path::PathBuf::from);
    let scope = store
        .as_deref()
        .and_then(|store| crate::run::shared_scope(&checkout, store));
    let entries = match model::planning_inventory(
        &workflow,
        plan,
        &o.matrices,
        scope.as_deref(),
        &runners,
        &neutral,
    ) {
        Ok(v) => v,
        Err(e) => {
            out.problems.push(format!("inventory: {e}"));
            return Ok(out);
        }
    };
    let workflow_jobs = workflow.root["jobs"].as_object().unwrap();
    let mut expected = BTreeSet::new();
    for (id, job) in workflow_jobs {
        if is_candidate(job, plan) || o.matrices.contains_key(id) {
            expected.insert(id.clone());
            if !model::gated(job, plan, id) {
                out.problems
                    .push(format!("{id}: missing or invalid planner gate"));
            }
        }
    }
    if expected.is_empty() {
        out.problems.push("no gated jobs to verify".into());
    }
    let Some(jobs) = report["jobs"].as_array() else {
        out.problems.push("invalid report jobs".into());
        return Ok(out);
    };
    let mut reported = BTreeMap::new();
    for job in jobs {
        let Some(id) = job["id"].as_str().filter(|s| model::valid_id(s)) else {
            out.problems.push("invalid report job id".into());
            continue;
        };
        if reported.insert(id.to_owned(), job).is_some() {
            out.problems.push(format!("{id}: duplicate report job"));
        }
        if job["gated"] == true && !expected.contains(id) {
            out.problems.push(format!("{id}: unexpected gated job"));
        }
        if !job["gated"].is_boolean() {
            out.problems.push(format!("{id}: missing gated state"));
        }
    }
    for id in &skipped {
        if !expected.contains(id) {
            out.problems
                .push(format!("{id}: skipped job absent from workflow"));
        }
    }
    for id in expected {
        let result = needs[&id]["result"].as_str().unwrap_or("").to_owned();
        let mut row = Job {
            id: id.clone(),
            result: result.clone(),
            universe: 0,
            ran: 0,
            omitted: 0,
            problems: Vec::new(),
        };
        let Some(entry) = entries.iter().find(|e| e.id == id) else {
            problem(&mut row, "job missing from inventory");
            out.jobs.push(row);
            continue;
        };
        let Some(job) = reported.get(&id) else {
            problem(&mut row, "job missing from report");
            out.jobs.push(row);
            continue;
        };
        if job["gated"] != true
            || job["transport_ready"] != true
            || job["transport"].as_str() != Some(entry.transport.as_str())
        {
            problem(&mut row, "job transport mismatch");
        }
        let dynamic = entry.transport == "dynamic";
        if dynamic && !o.matrices.contains_key(&id) {
            problem(&mut row, "dynamic universe not supplied");
        }
        let Some(legs) = job["legs"].as_array() else {
            problem(&mut row, "invalid report legs");
            out.jobs.push(row);
            continue;
        };
        row.universe = entry.legs.len();
        if legs.len() != entry.legs.len() || legs.is_empty() {
            problem(&mut row, "leg count mismatch");
        }
        let mut digests = Vec::new();
        let mut seen_names = BTreeSet::new();
        let mut seen_keys = BTreeSet::new();
        let mut seen_digests = BTreeSet::new();
        let mut run_values = BTreeSet::new();
        for (index, leg) in legs.iter().enumerate() {
            let name = leg["name"].as_str().unwrap_or("");
            let key = leg["key"].as_str().unwrap_or("");
            let digest = leg["digest"].as_str();
            if name.is_empty()
                || key.is_empty()
                || !seen_names.insert(name.to_owned())
                || !seen_keys.insert(key.to_owned())
            {
                problem(&mut row, "invalid or duplicate leg identity");
            }
            if leg.get("digest").is_none() || leg.get("log").is_none() {
                problem(&mut row, "missing leg field");
            }
            let expected_leg = entry.legs.get(index);
            if !expected_leg
                .is_some_and(|l| l.name == name && l.key == key && l.digest.as_deref() == digest)
            {
                problem(&mut row, "leg identity or digest mismatch");
            }
            if dynamic {
                if let Some(d) = digest {
                    if !seen_digests.insert(d.to_owned()) {
                        problem(&mut row, "duplicate leg digest");
                    }
                    digests.push(d.to_owned());
                } else {
                    problem(&mut row, "missing leg digest");
                }
            } else if !leg["digest"].is_null() {
                problem(&mut row, "unexpected leg digest");
            }
            let reason = leg["reason"].as_str().filter(|s| !s.is_empty());
            let reused = crate::report::reused(leg.get("reused"));
            let invalid_reused = reused.is_err()
                || reused
                    .as_ref()
                    .ok()
                    .and_then(Option::as_ref)
                    .is_some_and(|refs| {
                        leg["decision"] != "skip"
                            || expected_leg.is_none_or(|expected| {
                                // The compact Actions output omits command keys. Bind
                                // slots to the independently expanded workflow in both
                                // formats, and check any full list against that source.
                                expected.commands.len() < refs.len()
                                    || leg.get("commands").is_some_and(|commands| {
                                        commands.as_array().is_none_or(|keys| {
                                            keys.len() != expected.commands.len()
                                                || keys.iter().zip(&expected.commands).any(
                                                    |(key, expected)| {
                                                        key.as_str() != Some(expected.as_str())
                                                    },
                                                )
                                        })
                                    })
                            })
                            || refs.iter().any(|item| {
                                item.split_once('/')
                                    .and_then(|(id, _)| id.parse::<u64>().ok())
                                    == Some(run_id)
                            })
                    });
            if invalid_reused {
                problem(&mut row, "invalid reused evidence");
            }
            match leg["decision"].as_str() {
                Some("skip") => {
                    row.omitted += 1;
                    // Exactly one of a prior job's log or a signed pass accounts for it.
                    let log = leg["log"].as_str();
                    let signed = crate::report::signed(&leg["signed"]);
                    let evidence = match (&signed, log) {
                        (None, Some(log)) => {
                            leg.get("signed").is_none() && original_log(log, &repository, run_id)
                        }
                        // One record per command, each named by its ref.
                        (Some(entries), None) => {
                            leg["log"].is_null()
                                && leg.get("reused").is_none()
                                && expected_leg.is_some_and(|expected| {
                                    entries.as_array().is_some_and(|entries| {
                                        entries.len() == expected.commands.len()
                                            && entries.iter().zip(&expected.commands).all(
                                                |(entry, command)| {
                                                    crate::report::signed_key(entry)
                                                        == Some(command.as_str())
                                                },
                                            )
                                    })
                                })
                        }
                        _ => false,
                    };
                    if reason != Some("proved")
                        || leg["would_skip"] != true
                        || !evidence
                        || entry.reason.is_some()
                        || expected_leg.is_none_or(|l| l.unresolved.is_some())
                        || !job["reason"].is_null()
                        || invalid_reused
                    {
                        problem(&mut row, "invalid skipped leg evidence");
                    } else {
                        out.omitted.push(Omitted {
                            job: id.clone(),
                            name: name.into(),
                            digest: digest.map(str::to_owned),
                            log: log.map(str::to_owned),
                            signed,
                            reused: reused.ok().flatten(),
                        });
                    }
                }
                Some("run") => {
                    row.ran += 1;
                    if reason.is_none()
                        || leg["would_skip"] != false
                        || !leg["log"].is_null()
                        || leg.get("signed").is_some()
                    {
                        problem(&mut row, "invalid run decision");
                    }
                    if let Some(expected) = expected_leg {
                        run_values.insert(model::leg_digest(&expected.value));
                    }
                }
                _ => problem(&mut row, "invalid leg decision"),
            }
        }
        if skipped.contains(&id) {
            if result != "skipped" || row.ran != 0 || row.omitted != row.universe {
                problem(&mut row, "skipped job was not fully proved");
            }
        } else if result != "success" {
            problem(&mut row, "scheduled job did not succeed");
        }
        if dynamic {
            if job["universe_digest"].as_str() != Some(model::universe_digest(&digests).as_str()) {
                problem(&mut row, "universe digest mismatch");
            }
        } else if !job["universe_digest"].is_null() {
            problem(&mut row, "unexpected universe digest");
        }
        let matrix_output = plan_need["outputs"][format!("matrix-{id}")].as_str();
        let emitted_required = !skipped.contains(&id)
            && (dynamic || (entry.transport == "literal" && row.omitted > 0));
        check_emitted(&mut row, job, matrix_output, &run_values, emitted_required);
        if row.ran + row.omitted != row.universe {
            problem(&mut row, "leg accounting mismatch");
        }
        if !row.problems.is_empty() {
            out.omitted.retain(|item| item.job != id);
        }
        out.jobs.push(row);
    }
    if !out.problems.is_empty() {
        out.omitted.clear();
    }
    out.ok = out.problems.is_empty() && out.jobs.iter().all(|j| j.problems.is_empty());
    Ok(out)
}

pub(crate) fn cmd(args: &[OsString]) -> i32 {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("{HELP}");
        return 0;
    }
    let o = match options(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("stoop ci verify: {e}\n{HELP}");
            return 2;
        }
    };
    let report = match run(&o) {
        Ok(report) => report,
        Err(e) => {
            eprintln!("stoop ci verify: {e}");
            return 2;
        }
    };
    if o.json {
        println!("{}", serde_json::to_string(&report).unwrap());
    } else {
        for p in &report.problems {
            eprintln!("stoop ci verify: {p}");
        }
        for job in &report.jobs {
            println!(
                "{}: {} ({} run, {} omitted, {} total)",
                job.id, job.result, job.ran, job.omitted, job.universe
            );
            for p in &job.problems {
                eprintln!("{}: {p}", job.id);
            }
        }
        for omitted in &report.omitted {
            if let (Some(reused), Some(log)) = (&omitted.reused, &omitted.log) {
                println!(
                    "{} / {}: {} ({log})",
                    omitted.job,
                    omitted.name,
                    crate::report::reuse_label(log, reused),
                );
            }
            for signed in omitted
                .signed
                .iter()
                .filter_map(serde_json::Value::as_array)
                .flatten()
            {
                println!(
                    "{} / {}: signed by {} on {}/{}, {}",
                    omitted.job,
                    omitted.name,
                    crate::run::safe(signed["signer"].as_str().unwrap_or("")),
                    crate::run::safe(signed["os"].as_str().unwrap_or("")),
                    crate::run::safe(signed["arch"].as_str().unwrap_or("")),
                    crate::run::safe(signed["ref"].as_str().unwrap_or("")),
                );
            }
        }
        println!(
            "{}",
            if report.ok {
                "CI coverage verified"
            } else {
                "CI coverage incomplete"
            }
        );
    }
    if report.ok {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::{check_emitted, model, original_log, valid_attempt, Job, Omitted};
    use serde_json::json;
    use std::collections::BTreeSet;

    #[test]
    fn retries_accept_only_positive_prior_or_current_attempts() {
        assert!(valid_attempt(Some(1), 2));
        assert!(valid_attempt(Some(2), 2));
        assert!(!valid_attempt(Some(0), 2));
        assert!(!valid_attempt(Some(3), 2));
        assert!(!valid_attempt(None, 2));
    }

    #[test]
    fn emitted_matrix_must_match_exact_run_membership() {
        let first = json!({"part":"a"});
        let second = json!({"part":"b"});
        let expected = BTreeSet::from([model::leg_digest(&first), model::leg_digest(&second)]);
        let emitted = json!({"include":[first]}).to_string();
        let report = json!({"emitted_digest":model::emitted_digest(&emitted)});
        let mut job = Job {
            id: "test".into(),
            result: "success".into(),
            universe: 2,
            ran: 2,
            omitted: 0,
            problems: Vec::new(),
        };
        check_emitted(&mut job, &report, Some(&emitted), &expected, true);
        assert!(job.problems.iter().any(|p| p.contains("does not match")));
    }

    #[test]
    fn skipped_log_must_name_another_run_in_the_same_repository() {
        assert!(original_log(
            "https://github.com/example/project/actions/runs/9/job/12",
            "example/project",
            10
        ));
        assert!(!original_log(
            "https://github.com/example/project/actions/runs/10/job/12",
            "example/project",
            10
        ));
        assert!(!original_log(
            "https://github.com/example/other/actions/runs/9/job/12",
            "example/project",
            10
        ));
        for url in [
            "https://github.com/example/project/actions/runs/09/job/12",
            "https://github.com/example/project/actions/runs/9/job/012",
            "https://github.com/example/project/actions/runs/9/job/12?token=x",
            "https://github.com/example/project/actions/runs/9/job/12/extra",
        ] {
            assert!(!original_log(url, "example/project", 10));
        }
    }

    #[test]
    fn reused_sources_preserve_canonical_run_attempt_pairs_per_command() {
        let leg = json!({
            "commands": [{"key":"first"}, {"key":"second"}],
            "reused": ["9/1", "9/1"]
        });
        let omitted = Omitted {
            job: "build".into(),
            name: "Build".into(),
            digest: None,
            log: Some("https://github.com/example/project/actions/runs/10/job/11".into()),
            signed: None,
            reused: crate::report::reused(leg.get("reused")).unwrap(),
        };
        assert_eq!(leg["commands"].as_array().unwrap().len(), 2);
        assert_eq!(
            serde_json::to_value(omitted).unwrap()["reused"],
            json!(["9/1", "9/1"])
        );
        assert_eq!(
            crate::report::reused(Some(&json!(["9/1", "9/1", "8/2"]))).unwrap(),
            Some(vec![
                "9/1".to_string(),
                "9/1".to_string(),
                "8/2".to_string()
            ])
        );
        for value in [
            json!([]),
            json!(null),
            json!(["0/1"]),
            json!(["1/0"]),
            json!(["01/1"]),
            json!(["1/01"]),
            json!(["1/1/2"]),
            json!([1]),
            json!("1/1"),
        ] {
            assert!(crate::report::reused(Some(&value)).is_err(), "{value}");
        }
        assert_eq!(crate::report::reused(None), Ok(None));
    }
}

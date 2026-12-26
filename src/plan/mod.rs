pub mod eval;
mod graph;
pub(crate) mod output;
#[cfg(all(test, unix))]
mod probes;
pub mod spec;

#[cfg(all(test, unix))]
mod recorded_tests;
use crate::{attest, gha, input, job, proof, run, sync};
use serde_json::{json, Value};
use spec::{Code, Decision, JobSpec, RecordCheck, StepSpec};
use std::path::{Path, PathBuf};
const HELP: &str = "stoop plan [--workflow PATH] [--rev REV] [--plan-job ID] [--format human|json|github] [--output FILE] [--root DIR] [--store DIR] [--sync git[:REMOTE]] [--max-age DUR] [--allow-uses OWNER/REPO[@REF]] [--prefilter on|off|check] [--explain] [--quiet]\nPlan-time skips are experimental. --max-age must be positive and at most 7d. --allow-uses is for local dry runs only. --prefilter off hashes every file; check runs both ways and fails on any difference.\n";
struct Options {
    workflow: Option<String>,
    rev: String,
    plan_job: String,
    format: String,
    output: Option<String>,
    root: Option<PathBuf>,
    store: Option<PathBuf>,
    sync: Option<String>,
    max_age: u64,
    explain: bool,
    quiet: bool,
    prefilter: eval::Prefilter,
    allowed: Vec<String>,
}
fn parse(args: &[std::ffi::OsString]) -> Result<Option<Options>, String> {
    let mut o = Options {
        workflow: None,
        rev: "HEAD".into(),
        plan_job: std::env::var("GITHUB_JOB").unwrap_or_else(|_| "stoop-plan".into()),
        format: if std::env::var_os("GITHUB_OUTPUT").is_some() {
            "github"
        } else {
            "human"
        }
        .into(),
        output: None,
        root: None,
        store: None,
        sync: None,
        max_age: run::DEFAULT_MAX_AGE,
        explain: false,
        quiet: false,
        prefilter: eval::Prefilter::On,
        allowed: Vec::new(),
    };
    let mut iter = args.iter();
    while let Some(raw) = iter.next() {
        // A word that is not UTF-8 names no option, so it is an unknown option.
        let Some(arg) = raw.to_str() else {
            return Err(format!(
                "unknown option {}",
                run::safe(&raw.to_string_lossy())
            ));
        };
        if arg == "--help" || arg == "-h" {
            return Ok(None);
        }
        let mut value = || {
            let raw = iter.next().ok_or_else(|| format!("{arg} needs a value"))?;
            raw.to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("{arg} needs a UTF-8 value"))
        };
        match arg {
            "--workflow" => o.workflow = Some(value()?),
            "--rev" => o.rev = value()?,
            "--plan-job" => o.plan_job = value()?,
            "--format" => o.format = value()?,
            "--output" => o.output = Some(value()?),
            "--root" => o.root = Some(value()?.into()),
            "--allow-uses" => {
                let entry = value()?;
                let parsed = gha::workflow::parse_allow_uses(&entry)?;
                if parsed.len() != 1 {
                    return Err(format!("invalid --allow-uses {entry}"));
                }
                o.allowed.extend(parsed);
            }
            "--store" => o.store = Some(value()?.into()),
            "--sync" => o.sync = Some(value()?),
            "--max-age" => o.max_age = run::parse_age(&value()?)?,
            "--explain" => o.explain = true,
            "--quiet" => o.quiet = true,
            "--prefilter" => {
                o.prefilter = match value()?.as_str() {
                    "on" => eval::Prefilter::On,
                    "off" => eval::Prefilter::Off,
                    "check" => eval::Prefilter::Check,
                    other => return Err(format!("unknown prefilter {other}")),
                }
            }
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    if !["human", "json", "github"].contains(&o.format.as_str()) {
        return Err(format!("unknown format {}", o.format));
    }
    if !o.allowed.is_empty()
        && (std::env::var_os("GITHUB_OUTPUT").is_some()
            || (o.format == "github" && run::env_switch("GITHUB_ACTIONS", true)))
    {
        return Err("--allow-uses is only available for local dry runs".into());
    }
    if o.max_age == 0 || o.max_age > run::DEFAULT_MAX_AGE {
        return Err("--max-age must be positive and no greater than 7d".into());
    }
    Ok(Some(o))
}

struct Composite<'a, S: attest::KeySource> {
    verifier: &'a attest::Verifier<S>,
    actions: &'a gha::resolve::ActionCheck<'a>,
    proofs: &'a proof::Store,
    now: u64,
    ceiling: u64,
}
impl<S: attest::KeySource> RecordCheck for Composite<'_, S> {
    fn check(&self, spec: &JobSpec, record: &job::JobRecord) -> Result<(), (Code, String)> {
        let verified = self.verifier.verify(spec, record)?;
        for (step, saved) in spec
            .steps
            .iter()
            .filter(|s| matches!(s, StepSpec::Traced { .. }))
            .zip(&record.steps)
        {
            if let StepSpec::Traced {
                index,
                key,
                max_age,
                ..
            } = step
            {
                let proof = self
                    .proofs
                    .load(key)
                    .into_iter()
                    .find(|p| p.digest() == saved.proof)
                    .ok_or((Code::ProofMissing, format!("step {index}: proof missing")))?;
                let age = max_age
                    .filter(|v| *v != 0)
                    .unwrap_or(self.ceiling)
                    .min(self.ceiling);
                if self.now.saturating_sub(proof.created.min(verified.iat())) > age {
                    return Err((
                        Code::Expired,
                        format!("step {index}: attested proof expired"),
                    ));
                }
            }
        }
        self.actions.check(spec, record)
    }
}
fn run_decision(code: Code, detail: impl Into<String>) -> Decision {
    Decision {
        skip: false,
        code,
        cause: None,
        detail: detail.into(),
        evidence: None,
        mismatches: vec![],
        refusals: Vec::new(),
    }
}
fn show(root: &Path, rev: &str, path: &str) -> Result<String, String> {
    if path.is_empty()
        || Path::new(path).is_absolute()
        || path.split('/').any(|p| p == ".." || p.is_empty())
    {
        return Err("invalid workflow path".into());
    }
    let out = std::process::Command::new("git")
        .current_dir(root)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(["show", &format!("{rev}:{path}")])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("cannot read workflow {path}"));
    }
    String::from_utf8(out.stdout).map_err(|_| "workflow is not UTF-8".into())
}
fn workflow_path(o: &Options) -> Result<String, String> {
    if let Some(path) = &o.workflow {
        return Ok(path.clone());
    }
    let repo = std::env::var("GITHUB_REPOSITORY").map_err(|_| "GITHUB_REPOSITORY is missing")?;
    let r = std::env::var("GITHUB_WORKFLOW_REF").map_err(|_| "GITHUB_WORKFLOW_REF is missing")?;
    r.strip_prefix(&format!("{repo}/"))
        .and_then(|s| s.rsplit_once('@').map(|(p, _)| p.to_string()))
        .ok_or_else(|| "invalid GITHUB_WORKFLOW_REF".into())
}
fn plan_override(w: &gha::workflow::Workflow, id: &str) -> Result<(), String> {
    let job = w.root["jobs"]
        .get(id)
        .and_then(Value::as_object)
        .ok_or("plan job does not exist")?;
    let mut layers = vec![
        job.get("env"),
        job.get("container").and_then(|c| c.get("env")),
    ];
    if let Some(steps) = job.get("steps") {
        for step in steps.as_array().ok_or("plan job steps must be an array")? {
            layers.push(step.get("env"));
        }
    }
    for layer in layers.into_iter().flatten() {
        let env = layer.as_object().ok_or("plan job env must be an object")?;
        for name in [
            "STOOP_FULL",
            "STOOP_OFF",
            "STOOP_SHADOW",
            "STOOP_NO_RECORD",
            "STOOP_MAX_AGE",
            "STOOP_STRICT_ACTIONS",
        ] {
            if env.contains_key(name) {
                return Err(format!("plan job overrides {name}"));
            }
        }
    }
    Ok(())
}
pub fn cmd(args: &[std::ffi::OsString]) -> i32 {
    let o = match parse(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            print!("{HELP}");
            return 0;
        }
        Err(e) => {
            eprintln!("stoop: {}\n\n{HELP}", output::escape(&e));
            return 2;
        }
    };
    let root = o
        .root
        .clone()
        .unwrap_or_else(|| run::find_root(&std::env::current_dir().unwrap_or_default()));
    let path = workflow_path(&o).unwrap_or_default();
    let mut plan = json!({"schema":"stoop.plan/1","workflow":"","path":path,"rev":"","plan_job":o.plan_job,"full":run::env_switch("STOOP_FULL", true) || run::env_switch("STOOP_SHADOW", true),"skip":[],"jobs":[]});
    let mut refusals = Vec::new();
    let result = build(
        &o,
        &root,
        &path,
        &mut plan,
        &mut refusals,
        sync::Limits::PLAN,
        attest::github,
    );
    let warning = result.err();
    if let Err(e) = output::emit(
        &plan,
        &refusals,
        &o.format,
        o.output.as_deref(),
        o.quiet,
        warning.as_deref(),
    ) {
        eprintln!(
            "::warning::stoop plan: cannot write output: {}",
            output::escape(&e)
        );
    }
    0
}

fn sync_plan(
    remote: &sync::Remote,
    specs: &[JobSpec],
    proofs: &proof::Store,
    jobs: &job::JobStore,
    limits: sync::Limits,
) -> Result<(usize, usize), String> {
    use std::collections::{BTreeMap, BTreeSet};
    let snapshot = remote.snapshot(limits)?;
    let mut job_keys = BTreeMap::new();
    for spec in specs {
        if let Some(key) = &spec.key {
            job_keys.insert(sync::ref_name(key), key.clone());
        }
    }
    let wanted_jobs: Vec<_> = job_keys
        .keys()
        .filter(|name| snapshot.contains(name))
        .cloned()
        .collect();
    snapshot.fetch(&wanted_jobs, |name, bytes| {
        let key = job_keys.get(name).ok_or("unexpected job ref")?;
        jobs.import(key, bytes).map_err(|e| e.to_string())?;
        Ok(())
    })?;
    let mut proof_keys: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for spec in specs {
        if spec.blocked.is_some() {
            continue;
        }
        let Some(key) = &spec.key else { continue };
        let mut records = jobs.load(key);
        records.sort_by(|a, b| b.retention_key().cmp(&a.retention_key()));
        for record in records {
            if record.started == 0 {
                continue;
            }
            if record.status == Some(job::RecordStatus::Failed) {
                break;
            }
            if record.status != Some(job::RecordStatus::Passed)
                || record
                    .event_path
                    .as_deref()
                    .is_none_or(|path| !Path::new(path).is_absolute())
                || !eval::steps_match(
                    spec.steps.iter().filter_map(|step| match step {
                        StepSpec::Traced { key, .. } => Some(key.as_str()),
                        _ => None,
                    }),
                    &record.steps,
                )
            {
                continue;
            }
            for step in record.steps {
                proof_keys
                    .entry(sync::ref_name(&step.key))
                    .or_default()
                    .insert(step.key);
            }
        }
    }
    let wanted_proofs: Vec<_> = proof_keys
        .keys()
        .filter(|name| snapshot.contains(name))
        .cloned()
        .collect();
    snapshot.fetch(&wanted_proofs, |name, bytes| {
        let key = proof::Store::key_of(bytes).ok_or("invalid proof ref")?;
        if !proof_keys.get(name).is_some_and(|keys| keys.contains(&key)) {
            return Err("proof ref does not match a requested key".into());
        }
        proofs.import(&key, bytes).map_err(|e| e.to_string())?;
        Ok(())
    })?;
    Ok((wanted_jobs.len() + wanted_proofs.len(), snapshot.len()))
}

fn build<S: attest::KeySource>(
    o: &Options,
    root: &Path,
    path: &str,
    out: &mut Value,
    refusals: &mut Vec<(String, Vec<String>)>,
    limits: sync::Limits,
    verifier_factory: impl FnOnce(attest::Policy, u64, u64) -> attest::Verifier<S>,
) -> Result<(), String> {
    if run::env_switch("STOOP_NO_RECORD", true) {
        return Ok(());
    }
    let tree_started = (o.explain && run::env_flag("STOOP_DEBUG")).then(std::time::Instant::now);
    let mut tree = crate::gittree::GitTree::load(root, &o.rev).map_err(|e| e.0)?;
    let tree_elapsed = tree_started.map(|started| started.elapsed());
    out["rev"] = json!(tree.commit());
    let text = show(root, tree.commit(), path)?;
    let workflow = gha::workflow::parse(path, &text)?;
    out["workflow"] = json!(workflow.name);
    let cx = gha::context::GhCtx::from_env()?;
    let cwd = std::env::current_dir().map_err(|e| format!("cannot read working directory: {e}"))?;
    let physical_root =
        std::fs::canonicalize(root).map_err(|e| format!("cannot resolve root: {e}"))?;
    let store_opts = run::Opts {
        store: o.store.clone(),
        ..Default::default()
    };
    let dir = run::store_for(&store_opts, &cwd, &physical_root);
    let scope = run::shared_scope(&physical_root, &dir);
    let mut specs = gha::workflow::job_specs_with_allow(&workflow, &cx, &o.plan_job, &o.allowed);
    if scope.is_some() {
        for spec in &mut specs {
            for step in &mut spec.steps {
                if let StepSpec::Traced { key, .. } = step {
                    *key = crate::stepkey::scoped(key, scope.as_deref());
                }
            }
        }
    }
    if o.explain {
        eprintln!("stoop: STOOP_ALLOW_USES actions are assumed side-effect free by the workflow author's assertion");
        if !o.allowed.is_empty() {
            eprintln!("stoop: --allow-uses is a local dry-run list; records made with a different effective list may not match");
        }
    }
    let mut global_error = plan_override(&workflow, &o.plan_job)
        .and_then(|()| gha::workflow::validate_plan_environment(&workflow, &o.plan_job))
        .err();
    if run::env_switch("GITHUB_ACTIONS", true)
        && std::env::var("GITHUB_JOB").ok().as_deref() != Some(o.plan_job.as_str())
    {
        global_error = Some("plan job differs from GITHUB_JOB".into());
    }
    if run::env_switch("GITHUB_ACTIONS", true)
        && std::env::var("GITHUB_SHA").ok().as_deref() != Some(tree.commit())
    {
        global_error = Some("planned revision differs from GITHUB_SHA".into());
    }
    if run::env_switch("GITHUB_ACTIONS", true) {
        if run::env_str("STOOP_JOB_WORKFLOW_REF") != run::env_str("GITHUB_WORKFLOW_REF")
            || run::env_str("STOOP_JOB_WORKFLOW_REF").is_none()
        {
            global_error = Some("STOOP_JOB_WORKFLOW_REF must equal GITHUB_WORKFLOW_REF".into());
        }
        let running = std::env::var("GITHUB_REPOSITORY")
            .ok()
            .zip(std::env::var("GITHUB_WORKFLOW_REF").ok())
            .and_then(|(repo, reference)| {
                reference
                    .strip_prefix(&format!("{repo}/"))
                    .and_then(|s| s.rsplit_once('@'))
                    .map(|(p, _)| p.to_string())
            });
        if running.as_deref() != Some(path) {
            global_error = Some("planned workflow differs from GITHUB_WORKFLOW_REF".into());
        }
    }
    let mut graph_error = false;
    for spec in &specs {
        if let Some(job) = workflow.root["jobs"].get(&spec.job) {
            let needs_plan = spec
                .needs
                .iter()
                .any(|n| n.eq_ignore_ascii_case(&o.plan_job));
            if needs_plan && job.get("uses").is_some() {
                graph_error = true;
                global_error = Some(format!(
                    "job {} may relay planner output through a reusable workflow",
                    spec.job
                ));
            }
        }
        if spec
            .needs
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&o.plan_job))
            && matches!(
                graph::check(&workflow, spec, &o.plan_job),
                Some((Code::NotGated, _))
            )
        {
            graph_error = true;
            global_error = Some(format!(
                "job {} needs the planner without its own recognized gate",
                spec.job
            ));
        }
        if spec
            .needs
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&o.plan_job))
            && workflow.root["jobs"]
                .get(&spec.job)
                .and_then(|j| j.get("outputs"))
                .is_some_and(|outputs| {
                    !outputs.is_null() && outputs.as_object().is_none_or(|o| !o.is_empty())
                })
        {
            graph_error = true;
            global_error = Some(format!("job {} may relay planner output", spec.job));
        }
    }
    let ceiling = match run::env_str("STOOP_MAX_AGE") {
        Some(raw) => match run::parse_age(&raw) {
            Ok(0) => o.max_age,
            Ok(age) => o.max_age.min(age),
            Err(error) => {
                global_error = Some(format!("STOOP_MAX_AGE: {error}"));
                o.max_age
            }
        },
        None => o.max_age,
    };
    let proofs = proof::Store::new(dir.clone());
    let jobs = job::JobStore::new(dir);
    if let Some(remote) = (std::env::var("STOOP_PASS_SEALED").as_deref() != Ok("1"))
        .then(|| o.sync.clone().or_else(|| run::env_str("STOOP_SYNC")))
        .flatten()
    {
        let sync_started =
            (o.explain && run::env_flag("STOOP_DEBUG")).then(std::time::Instant::now);
        match sync::Remote::from_spec(&remote, root, false)
            .and_then(|r| sync_plan(&r, &specs, &proofs, &jobs, limits))
        {
            Ok((fetched, total)) => {
                if o.explain {
                    eprintln!("stoop: sync: fetched {fetched} of {total} stoop refs");
                }
            }
            Err(e) => global_error = Some(format!("sync: {e}")),
        }
        if let Some(started) = sync_started {
            eprintln!("stoop: time: sync {} ms", started.elapsed().as_millis());
        }
    }
    let now = proof::now();
    let branch = cx
        .event
        .pointer("/repository/default_branch")
        .and_then(Value::as_str)
        .unwrap_or("");
    let policy = attest::Policy::default_branch(
        &std::env::var("GITHUB_REPOSITORY").unwrap_or_default(),
        &std::env::var("GITHUB_REPOSITORY_ID").unwrap_or_default(),
        &std::env::var("GITHUB_REPOSITORY_OWNER_ID").unwrap_or_default(),
        branch,
    );
    let verifier = verifier_factory(policy, now, ceiling);
    let resolver = gha::resolve::Git::from_env(root).with_revision(tree.commit());
    let actions =
        gha::resolve::ActionCheck::with_strict(&resolver, crate::journal::strict_actions());
    let check = Composite {
        verifier: &verifier,
        actions: &actions,
        proofs: &proofs,
        now,
        ceiling,
    };
    let event_path = run::env_str("GITHUB_EVENT_PATH");
    let event = event_path
        .as_ref()
        .and_then(|p| input::identify(Path::new(p), false, false));
    let mut ctx = eval::PlanCtx {
        tree: &mut tree,
        proofs: &proofs,
        jobs: &jobs,
        check: &check,
        now,
        max_age: ceiling,
        github_vars: cx.verified_vars(&o.plan_job),
        salt: run::env_salt(),
        event_path,
        event,
        explain: o.explain,
        prefilter: o.prefilter,
        protected_from_git: std::env::var("STOOP_PLAN_PROTECTED_FROM_GIT").as_deref() == Ok("1"),
    };
    let mut results = Vec::new();
    let mut skip = Vec::new();
    for spec in &specs {
        let gate = graph::check(&workflow, spec, &o.plan_job);
        let gated = gate
            .as_ref()
            .is_none_or(|(code, _)| *code != Code::NotGated);
        let decision = if !graph_error
            && (run::env_switch("STOOP_FULL", true)
                || run::env_switch("STOOP_OFF", true)
                || run::env_switch("STOOP_SHADOW", true))
        {
            let reason = if run::env_switch("STOOP_SHADOW", true) {
                "STOOP_SHADOW enabled"
            } else {
                "STOOP_FULL or STOOP_OFF enabled"
            };
            run_decision(Code::Full, reason)
        } else if let Some(error) = &global_error {
            run_decision(Code::Error, error.clone())
        } else if (spec.blocked.is_some() || spec.key.is_none())
            && gate
                .as_ref()
                .is_none_or(|(code, _)| *code != Code::NotGated)
        {
            eval::decide(spec, &mut ctx)
        } else if let Some((code, detail)) = gate {
            run_decision(code, detail)
        } else {
            eval::decide(spec, &mut ctx)
        };
        if decision.skip {
            skip.push(spec.job.clone());
        }
        results.push(output::job(
            &spec.job,
            gated,
            &decision,
            spec.key.as_deref(),
        ));
        if !decision.refusals.is_empty() {
            refusals.push((spec.job.clone(), decision.refusals));
        }
    }
    if let Some(tree_elapsed) = tree_elapsed {
        eprintln!(
            "stoop: time: tree {} ms; fetched objects {}",
            tree_elapsed.as_millis(),
            ctx.tree.fetched_objects()
        );
    }
    out["skip"] = json!(skip);
    out["jobs"] = json!(results);
    if let Some(error) = global_error {
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::tests as a;
    use crate::job::{RecordStatus, StepHow, StepRecord};
    use std::collections::BTreeMap;
    use std::process::Command;

    #[test]
    fn shadow_override_in_plan_job_blocks_planning() {
        for location in [
            "    env: {STOOP_SHADOW: '0'}\n    steps: []\n",
            "    steps:\n      - run: echo x\n        env: {STOOP_SHADOW: '0'}\n",
        ] {
            let text = format!(
                "name: fixture\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n{location}"
            );
            let workflow = gha::workflow::parse("ci.yml", &text).unwrap();
            assert_eq!(
                plan_override(&workflow, "stoop-plan").unwrap_err(),
                "plan job overrides STOOP_SHADOW"
            );
        }
    }

    #[test]
    fn check_role_override_in_plan_job_blocks_planning() {
        for layer in [
            "    env: {STOOP_NO_RECORD: '0'}\n    steps: []\n",
            "    steps:\n      - run: echo x\n        env: {STOOP_NO_RECORD: '0'}\n",
        ] {
            let text =
                format!("name: fixture\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n{layer}");
            let workflow = gha::workflow::parse("ci.yml", &text).unwrap();
            assert_eq!(
                plan_override(&workflow, "stoop-plan").unwrap_err(),
                "plan job overrides STOOP_NO_RECORD",
                "planner accepted a check-role override"
            );
        }
    }
    #[test]
    fn injected_planner_proves_an_attested_record() {
        if let Some(root) = std::env::var_os("STOOP_TEST_PLAN_CHILD") {
            let root = PathBuf::from(root);
            let mut args: Vec<std::ffi::OsString> = vec![
                "--workflow".into(),
                ".github/workflows/ci.yml".into(),
                "--format".into(),
                "json".into(),
            ];
            if let Some(mode) = std::env::var_os("STOOP_TEST_PREFILTER") {
                args.push("--prefilter".into());
                args.push(mode);
            }
            if std::env::var_os("STOOP_TEST_SYNC").is_some() {
                args.extend(["--sync".into(), "git".into()]);
            }
            let opts = parse(&args).unwrap().unwrap();
            let mut plan = json!({"skip": [], "jobs": []});
            build(
                &opts,
                &root,
                ".github/workflows/ci.yml",
                &mut plan,
                &mut Vec::new(),
                sync::Limits::PLAN,
                |policy, now, age| {
                    attest::Verifier::new(policy, a::Fixed(a::published()), now, age)
                },
            )
            .unwrap();
            if std::env::var_os("STOOP_TEST_CHECK_ROLE").is_some() {
                assert_eq!(
                    plan["skip"],
                    json!([]),
                    "check role skipped an admissible record"
                );
                assert_eq!(plan["jobs"], json!([]), "check role evaluated jobs");
            } else if std::env::var_os("STOOP_TEST_SHADOW").is_some() {
                assert_eq!(plan["skip"], json!([]));
                assert_eq!(plan["jobs"][0]["code"], "full");
                assert_eq!(plan["jobs"][0]["detail"], "STOOP_SHADOW enabled");
            } else if std::env::var_os("STOOP_TEST_NO_RECORD").is_some() {
                assert_eq!(plan["skip"], json!([]));
                assert_eq!(plan["jobs"][0]["code"], "no-record");
            } else {
                assert_eq!(plan["skip"], json!(["a"]));
                assert_eq!(plan["jobs"][0]["code"], "proved");
            }
            if std::env::var_os("STOOP_TEST_NO_RECORD").is_none()
                && std::env::var_os("STOOP_TEST_SHADOW").is_none()
                && std::env::var_os("STOOP_TEST_CHECK_ROLE").is_none()
            {
                let checked = &plan["jobs"][0]["legs"][0]["checked"];
                let counts = (
                    checked["by_oid"].as_u64(),
                    checked["hashed"].as_u64(),
                    checked["blob_reads"].as_u64(),
                );
                if std::env::var("STOOP_TEST_PREFILTER").as_deref() == Ok("off") {
                    assert_eq!(counts, (Some(0), Some(1), Some(1)));
                } else {
                    assert_eq!(counts, (Some(1), Some(0), Some(0)));
                }
            }
            return;
        }
        let root = std::env::temp_dir().join(format!("stoop-injected-plan-{}", std::process::id()));
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        let workflow_text = "name: fixture\ndefaults:\n  run:\n    shell: stoop sh {0}\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    steps: []\n  a:\n    needs: [stoop-plan]\n    if: ${{ !cancelled() && !contains(needs.stoop-plan.outputs.skip, ',a,') }}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@1111111111111111111111111111111111111111\n      - run: cat a.txt > /dev/null\n";
        let path = ".github/workflows/ci.yml";
        std::fs::write(root.join(path), workflow_text).unwrap();
        std::fs::write(
            root.join("a.txt"),
            include_bytes!("../../tests/fixtures/plan/a.txt"),
        )
        .unwrap();
        std::fs::write(
            root.join("b.txt"),
            include_bytes!("../../tests/fixtures/plan/b.txt"),
        )
        .unwrap();
        for args in [
            &["init", "-q"][..],
            &["add", "."][..],
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.org",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            ][..],
        ] {
            assert!(Command::new("git")
                .current_dir(&root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .status()
                .unwrap()
                .success());
        }
        let sha = String::from_utf8(
            Command::new("git")
                .current_dir(&root)
                .args(["rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        let blob = String::from_utf8(
            Command::new("git")
                .current_dir(&root)
                .args(["rev-parse", "HEAD:a.txt"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_string();
        let event = root.join("event.json");
        std::fs::write(&event, r#"{"repository":{"default_branch":"main"}}"#).unwrap();
        let api_root =
            std::env::temp_dir().join(format!("stoop-injected-action-api-{}", std::process::id()));
        let archive = api_root
            .join("repos/actions/checkout/tarball/1111111111111111111111111111111111111111");
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(archive, gha::actions::fixture_archive()).unwrap();
        let api = gha::actions::FixtureServer::new(api_root.clone());
        let workflow = gha::workflow::parse(path, workflow_text).unwrap();
        let cx = gha::context::GhCtx::from_parts(BTreeMap::new(), Value::Null);
        let spec = gha::workflow::job_spec(&workflow, &cx, "a", None);
        let key = spec.key.as_deref().unwrap();
        let step = match &spec.steps[1] {
            StepSpec::Traced { key, .. } => key,
            _ => panic!("expected traced step"),
        };
        let now = proof::now();
        let proof = proof::Proof {
            created: now,
            duration_ms: None,
            argv: vec![],
            cwd: Some(String::new()),
            scope: None,
            shell_identity: None,
            command_identity: None,
            actions_source: None,
            provenance: Some(crate::trace::Provenance {
                os: "linux".into(),
                arch: "x86_64".into(),
                tracer: "overlay-nfs".into(),
                version: crate::trace::version::OVERLAY_VERSION,
                contract: Some(2),
            }),
            env: BTreeMap::new(),
            collapsed_protected_read: false,
            inputs: vec![input::Input {
                path: "a.txt".into(),
                id: format!(
                    "f:{}",
                    blake3::hash(include_bytes!("../../tests/fixtures/plan/a.txt")).to_hex()
                ),
                oid: Some(format!("sha1:{blob}")),
                oid_basis: Some(crate::oid_attrs::OidBasis {
                    text: "unspecified".into(),
                    eol: "unspecified".into(),
                    filter: "unspecified".into(),
                    ident: "unspecified".into(),
                    working_tree_encoding: "unspecified".into(),
                    export_subst: "unspecified".into(),
                    crlf: "unspecified".into(),
                    autocrlf: "unset".into(),
                }),
            }],
            outputs: vec![],
            removed: vec![],
            ignore: Some(crate::ignore::Ignore::new(&[], None, &[]).patterns()),
            allow_network: Some(false),
            view: None,
            priors: Some(vec![]),
            unplannable: vec![],
            probes: BTreeMap::new(),
            env_excluded: vec![],
            restore: None,
            log: None,
            env_learned: None,
            env_relevance: Some(crate::env_relevance::EnvRelevance {
                hook_floor: Some(Default::default()),
                hook_enumeration_floor: Some(false),
                ..Default::default()
            }),
        };
        let store = root.join(".stoop");
        proof::Store::new(store.clone())
            .save(step, proof.clone())
            .unwrap();
        let mut record = a::record();
        record.created = now;
        record.started = now * 1000;
        record.status = Some(RecordStatus::Passed);
        record.commit = Some(sha.clone());
        record.event_path = Some(event.to_string_lossy().into_owned());
        record.actions =
            gha::actions::capture(&spec.actions, &gha::resolve::fake::Fake::new(), false).unwrap();
        record.steps = vec![StepRecord {
            key: step.clone(),
            proof: proof.digest(),
            how: StepHow::Ran,
        }];
        let mut claims = a::claims(&record);
        claims["aud"] = json!(attest::audience(key, &record).unwrap());
        claims["sha"] = json!(sha);
        claims["iat"] = json!(now);
        claims["nbf"] = json!(now);
        record.attest = Some(a::token(
            &a::header("test-key-1"),
            &claims,
            &a::pair(a::KEY_1),
        ));
        let jobs = job::JobStore::new(store);
        jobs.save(key, record).unwrap();
        let child_command = || {
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "plan::tests::injected_planner_proves_an_attested_record",
                    "--nocapture",
                ])
                .env("STOOP_TEST_PLAN_CHILD", &root)
                .env("GITHUB_JOB", "stoop-plan")
                .env("GITHUB_ACTIONS", "true")
                .env("GITHUB_REPOSITORY", a::REPO)
                .env("GITHUB_WORKFLOW_REF", a::WORKFLOW)
                .env("STOOP_JOB_WORKFLOW_REF", a::WORKFLOW)
                .env("GITHUB_REPOSITORY_ID", a::REPO_ID)
                .env("GITHUB_REPOSITORY_OWNER_ID", a::OWNER_ID)
                .env("GITHUB_SHA", &sha)
                .env("GITHUB_EVENT_PATH", &event)
                .env("GITHUB_API_URL", &api.url)
                .env("NO_PROXY", "127.0.0.1,localhost")
                .env("no_proxy", "127.0.0.1,localhost")
                .env_remove("STOOP_SYNC")
                .env_remove("STOOP_FULL")
                .env_remove("STOOP_SHADOW")
                .env_remove("STOOP_OFF")
                .env_remove("STOOP_NO_RECORD")
                .env_remove("STOOP_ENV_SALT")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_ALLOW_PROTOCOL", "file");
            command
        };
        let child = child_command().output().unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let shadow = child_command()
            .env("STOOP_TEST_SHADOW", "1")
            .env("STOOP_SHADOW", "1")
            .output()
            .unwrap();
        let check_store = root.join(".stoop");
        let before =
            std::fs::read(check_store.join("proofs").join(format!("{step}.json"))).unwrap();
        let check = child_command()
            .env("STOOP_NO_RECORD", "1")
            .env("STOOP_TEST_CHECK_ROLE", "1")
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "{}",
            String::from_utf8_lossy(&check.stderr)
        );
        assert_eq!(
            std::fs::read(check_store.join("proofs").join(format!("{step}.json"))).unwrap(),
            before
        );
        assert!(
            shadow.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&shadow.stdout),
            String::from_utf8_lossy(&shadow.stderr)
        );
        for mode in ["on", "off", "check"] {
            let child = child_command()
                .env("STOOP_TEST_PREFILTER", mode)
                .output()
                .unwrap();
            assert!(
                child.status.success(),
                "{mode}: {}\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
        }
        // Publish the admissible fixture to a local remote, then start with an untouched store.
        let proof_bytes =
            std::fs::read(check_store.join("proofs").join(format!("{step}.json"))).unwrap();
        let job_bytes = jobs.export(key).unwrap();
        let remote = root.join("fixture-remote.git");
        assert!(Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&remote)
            .status()
            .unwrap()
            .success());
        assert!(Command::new("git")
            .current_dir(&root)
            .args(["remote", "add", "origin"])
            .arg(&remote)
            .status()
            .unwrap()
            .success());
        for (ref_key, bytes) in [(key, job_bytes), (step.as_str(), proof_bytes)] {
            use std::io::Write;
            use std::process::Stdio;
            let mut child = Command::new("git")
                .arg("--git-dir")
                .arg(&remote)
                .args(["hash-object", "-w", "--stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(&bytes).unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success());
            let oid = String::from_utf8(output.stdout).unwrap();
            assert!(Command::new("git")
                .arg("--git-dir")
                .arg(&remote)
                .args(["update-ref", &sync::ref_name(ref_key), oid.trim()])
                .status()
                .unwrap()
                .success());
        }
        std::fs::remove_dir_all(&check_store).unwrap();
        std::fs::create_dir(&check_store).unwrap();
        std::fs::write(check_store.join("sentinel"), b"unchanged").unwrap();
        let no_import = child_command()
            .env("STOOP_NO_RECORD", "1")
            .env("STOOP_TEST_CHECK_ROLE", "1")
            .env("STOOP_TEST_SYNC", "1")
            .output()
            .unwrap();
        assert!(
            no_import.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&no_import.stdout),
            String::from_utf8_lossy(&no_import.stderr)
        );
        assert_eq!(
            std::fs::read_dir(&check_store).unwrap().count(),
            1,
            "check role imported an admissible record"
        );
        assert_eq!(
            std::fs::read(check_store.join("sentinel")).unwrap(),
            b"unchanged"
        );
        let imported = child_command()
            .env("STOOP_TEST_SYNC", "1")
            .output()
            .unwrap();
        assert!(
            imported.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&imported.stdout),
            String::from_utf8_lossy(&imported.stderr)
        );
        assert!(jobs.forget(key).unwrap());
        let child = child_command()
            .env("STOOP_TEST_NO_RECORD", "1")
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        drop(api);
        std::fs::remove_dir_all(api_root).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn prefilter_flag_takes_on_off_or_check() {
        for (value, mode) in [
            ("on", eval::Prefilter::On),
            ("off", eval::Prefilter::Off),
            ("check", eval::Prefilter::Check),
        ] {
            let args: Vec<std::ffi::OsString> = vec!["--prefilter".into(), value.into()];
            assert_eq!(parse(&args).unwrap().unwrap().prefilter, mode);
        }
        assert_eq!(parse(&[]).unwrap().unwrap().prefilter, eval::Prefilter::On);
        let bogus: Vec<std::ffi::OsString> = vec!["--prefilter".into(), "bogus".into()];
        assert!(parse(&bogus).is_err());
        assert_eq!(cmd(&bogus), 2);
    }
}

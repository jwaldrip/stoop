//! Plan managed pass reuse from command keys, input state, and job environment.
#[path = "keyplan.rs"]
mod keyplan;
use super::model::{self, Entry, Leg};
use crate::{
    gha::{
        context::GhCtx,
        workflow::{self, Workflow},
    },
    gittree::GitTree,
    job::{JobRecord, JobStore},
    plan::{
        eval::{PlanCtx, Prefilter},
        spec::Unverified,
    },
    proof::{self, Store},
    run,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs,
    io::Write,
    path::PathBuf,
    process::Command,
    time::{Duration, Instant},
};

const HELP: &str = "stoop plan --ci [--workflow PATH] [--plan-job ID] [--matrix JOB=FILE]... [--runner LABEL=PLATFORM]... [--neutral-setup ID]... [--setup-input PATH]... [--sparse-env NAME] [--budget SECS] [--max-age DUR] [--format text|json|github] [--output FILE]\nOnly a verified prior run with matching command proofs and evidence can skip. Declare tracked setup files or directories with --setup-input for jobs using --neutral-setup.";
const PREFIX: &str = "stoop: ci-pass-v1 ";
const PREFIX_V2: &str = "stoop: ci-pass-v2 ";
const REUSE_PREFIX: &str = "stoop: ci-reuse-v1 ";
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
/// successful named steps, verified receipts and matching proof fingerprints,
/// or from signed passes the policy admits.
pub(crate) struct VerifiedJob {
    pub(super) record: JobRecord,
    pub(crate) restore_safe: bool,
    /// The platform of a signed pass recorded on another machine.
    pub(crate) recorded_on: Option<(String, String)>,
}
impl VerifiedJob {
    pub(crate) fn record(&self) -> &JobRecord {
        &self.record
    }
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
    sparse_env: Option<String>,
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
            Some("--sparse-env") => {
                let name = next()?;
                if !model::valid_id(name) || opts.sparse_env.replace(name.to_owned()).is_some() {
                    return Err("expected one environment variable name for --sparse-env".into());
                }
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
            "--sparse-env" if iter.next().is_some_and(model::valid_id) => {}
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

struct Proven {
    /// The job log of the run that proved it. A signed pass has none.
    url: Option<String>,
    signed: Option<super::signed::Signed>,
    managed_source: bool,
    reused: Vec<String>,
    durations: Vec<Option<u64>>,
    managed: Vec<ManagedSelection>,
}

struct ManagedSelection {
    key: String,
    signature: String,
    hash: String,
    reuse: Option<()>,
}

struct Plan {
    report: Value,
    outputs: String,
    summary: String,
    log: Vec<Value>,
    used: BTreeSet<(String, String, String)>,
    // Only a plan that read candidates from the hosted service has one: the
    // same plans that report `pass_lookup`. A plan on the peer relay has no
    // candidate pages or blob downloads, and a line of zeros would read as
    // work that cost nothing instead of work that never happened.
    reach: Option<Value>,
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
            let source = result.as_ref().ok().and_then(|pass| pass.url.as_deref());
            let signed = result
                .as_ref()
                .ok()
                .and_then(|pass| pass.signed.as_ref())
                .map(|signed| json!(signed.commands));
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
                let url = pass.url.as_deref().unwrap_or_default();
                if let Some(signed) = &pass.signed {
                    let mut who: Vec<String> = signed
                        .commands
                        .iter()
                        .map(|by| {
                            format!(
                                "{} on {}/{}",
                                crate::plan::output::escape(&by.signer),
                                crate::plan::output::escape(&by.os),
                                crate::plan::output::escape(&by.arch),
                            )
                        })
                        .collect();
                    who.sort();
                    who.dedup();
                    summary.push_str(&format!(
                        "* `{}` `{}`: skip, signed by {}{recorded}\n",
                        job.id,
                        leg.key,
                        who.join(" and "),
                    ));
                } else if pass.reused.is_empty() {
                    let label = if pass.managed_source {
                        "original job"
                    } else {
                        "original job log"
                    };
                    summary.push_str(&format!(
                        "* `{}` `{}`: skip, [{label}]({url}){recorded}\n",
                        job.id, leg.key
                    ));
                } else {
                    let originals = pass.reused.iter().map(|source| {
                        let (run, attempt) = source.split_once('/').expect("verified origin");
                        let original = url.split("/actions/runs/").next().unwrap_or("");
                        format!("[run {run}, attempt {attempt}]({original}/actions/runs/{run}/attempts/{attempt})")
                    }).collect::<Vec<_>>().join(", ");
                    let label = if pass.managed_source {
                        "replay job"
                    } else {
                        "replay job log"
                    };
                    summary.push_str(&format!(
                        "* `{}` `{}`: skip, [{label}]({url}); recorded in {originals}{recorded}\n",
                        job.id, leg.key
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
            if let Some(signed) = signed {
                row["signed"] = signed.clone();
                log["entry"]["signed"] = signed;
            }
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
        {
            return Ok(run_all("full run"));
        }
        if !super::environment::valid_repository(&repo)
            || !run::env_switch("GITHUB_ACTIONS", true)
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
        if managed.is_none() {
            // Signed passes are opened by the same relay, which holds the key.
            // It is not started where an outsider can start the job.
            if root.join(crate::signed::POLICY_PATH).is_file() {
                eprintln!("stoop: signed passes not read: this job has no managed pass relay (forks and events an outsider can start get none)");
            }
            return Ok(run_all("stored pass service unavailable"));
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
            .env("GIT_NO_LAZY_FETCH", "1")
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
        let managed = managed.ok_or("stored pass service unavailable")?;
        let setup = super::environment::tree_entries(&root, sha, &o.setup_inputs)
            .ok_or("setup inputs unavailable")?;
        let gh = GhCtx::from_env()?;
        let proofs = Store::new(dir.clone());
        let jobs = JobStore::new(dir);
        let mut ctx = PlanCtx {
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
        Ok(keyplan::decide(
            keyplan::Inputs {
                o,
                workflow: &workflow,
                entries: &entries,
                root: &root,
                scope: &scope,
                current: &current.to_string(),
                setup: &setup,
            },
            &mut ctx,
            managed,
            Instant::now() + Duration::from_secs(o.budget),
        ))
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
#[path = "plan_tests.rs"]
mod tests;

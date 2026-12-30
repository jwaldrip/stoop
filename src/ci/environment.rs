//! Shared job-environment identity for planning and recording.
use super::{env_files, model};
use crate::gha::{
    matrix,
    workflow::{self, Workflow},
};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    process::Command,
};

#[derive(Default)]
pub(crate) struct PlanArgs {
    pub plan: String,
    pub runners: BTreeMap<String, String>,
    pub neutral: BTreeSet<String>,
    pub setup_inputs: BTreeSet<String>,
    /// The step variable that holds a job's sparse-checkout patterns.
    pub sparse_env: Option<String>,
    /// The plan step's `--matrix` values, as written.
    pub matrices: Vec<String>,
    /// The checkout that working directories resolve against.
    pub root: std::path::PathBuf,
}

/// The environment one command runs under.
pub(crate) struct CommandEnvironment {
    pub digest: String,
    /// What the workflow declares for the command, as written. A name a setup
    /// script writes holds the script's value instead and is absent.
    pub declared: BTreeMap<String, Value>,
    /// Names setup steps write to `GITHUB_ENV` before the command.
    pub written: BTreeSet<String>,
    /// The non-cone patterns the checkout is narrowed to before the command.
    pub sparse: Option<String>,
    /// The digest binds a lockfile, so what an install made cannot change under it.
    pub installs_bound: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
pub(crate) struct TreeEntry {
    pub path: String,
    pub mode: String,
    pub oid: String,
}

fn hidden_context(value: &Value) -> bool {
    match value {
        Value::String(s) => {
            let compact: String = s
                .chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(char::to_lowercase)
                .collect();
            compact.contains("vars.")
                || compact.contains("vars[")
                || compact.contains("secrets.")
                || compact.contains("secrets[")
        }
        Value::Array(a) => a.iter().any(hidden_context),
        Value::Object(m) => m.values().any(hidden_context),
        _ => false,
    }
}

pub(crate) fn for_leg(
    w: &Workflow,
    plan: &PlanArgs,
    id: &str,
    value: &Value,
    scope: Option<&str>,
    setup: &[TreeEntry],
) -> Result<BTreeMap<String, CommandEnvironment>, String> {
    let job = w.root["jobs"].get(id).ok_or("missing job")?;
    let steps = job["steps"].as_array().ok_or("missing steps")?;
    let (leg, runner) = model::environment_leg(w, plan, id, value.clone(), scope)?;
    if leg.unresolved.is_some() || leg.commands.is_empty() {
        return Err("unresolved command".into());
    }
    if hidden_context(&w.root["env"])
        || hidden_context(&w.root["defaults"])
        || hidden_context(&job["env"])
        || hidden_context(&job["defaults"])
        || hidden_context(&job["permissions"])
        || hidden_context(&job["runs-on"])
    {
        return Err("environment depends on an unavailable value".into());
    }
    let mut entries = setup.to_vec();
    entries.sort();
    if plan.neutral.contains(id) {
        let present: BTreeSet<_> = entries.iter().map(|entry| entry.path.clone()).collect();
        if present != plan.setup_inputs
            || entries.iter().any(|entry| {
                !valid_path(&entry.path)
                    || !matches!(entry.mode.as_str(), "100644" | "100755" | "040000")
                    || entry.oid.len() != 40
                    || !entry
                        .oid
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Err("setup inputs unavailable".into());
        }
    }
    if entries.windows(2).any(|pair| pair[0].path == pair[1].path) {
        return Err("duplicate setup input".into());
    }
    for env in [&w.root["env"], &job["env"]] {
        if !env.is_null() && !env.is_object() {
            return Err("environment is computed at run time".into());
        }
    }
    let mut prefix = Vec::new();
    let mut result = BTreeMap::new();
    let mut next = 0;
    let mut written = BTreeSet::new();
    for step in steps {
        if model::setup_condition_false(&step["if"], value) {
            continue;
        }
        if model::optional_lookup_step(job, step) {
            continue;
        }
        let is_stoop = step["uses"]
            .as_str()
            .is_some_and(|s| s.starts_with("jwaldrip/stoop@"));
        if !is_stoop && hidden_context(step) {
            return Err("setup depends on an unavailable value".into());
        }
        let body = step["run"].as_str();
        let command = next < leg.steps.len()
            && super::runner::command_step(job, &leg, next)
                .is_some_and(|(_, at)| std::ptr::eq(step, &steps[at]));
        if next > 0 && !command && !model::cleanup_only(step) {
            return Err("untraced step after command".into());
        }
        // What runs while commands are still ahead must leave an environment
        // the planner can establish.
        let runs_on_success = step["continue-on-error"] == true || !model::failure_only(step);
        if next < leg.commands.len() && runs_on_success && !is_stoop {
            const UNKNOWN: &str = "setup can change the environment before launch";
            if let Some(uses) = step["uses"].as_str() {
                let exports = env_files::action(uses).map_err(|()| UNKNOWN)?;
                if exports.is_some()
                    && !(env_files::fixed(&step["if"]) && env_files::fixed(&step["with"]))
                {
                    return Err(UNKNOWN.into());
                }
            } else if let Some(body) = body {
                let body = matrix::render(body, value).map_err(|_| "unresolved command")?;
                if env_files::mentions(&body) {
                    // A command that is skipped writes nothing, so a later one
                    // cannot rely on what it wrote.
                    if command && next + 1 < leg.commands.len() {
                        return Err(UNKNOWN.into());
                    }
                    if !command {
                        if !env_files::fixed(&step["if"]) {
                            return Err(UNKNOWN.into());
                        }
                        written.extend(
                            env_files::run_writes(&body, &step["env"]).map_err(|()| UNKNOWN)?,
                        );
                    }
                }
            }
        }
        let mut normalized = step.clone();
        let object = normalized.as_object_mut().ok_or("invalid step")?;
        object.remove("name");
        if is_stoop {
            // Only the lookup credential may differ: the step that mints it is optional.
            if let Some(with) = object.get_mut("with").and_then(Value::as_object_mut) {
                with.remove("github-token");
            }
        }
        prefix.push(normalized);
        if command {
            let contract = json!({"runner": runner, "permissions": job.get("permissions").unwrap_or(&w.root["permissions"]),
                "workflow_env": w.root["env"], "workflow_defaults": w.root["defaults"],
                "job_env": job["env"], "job_defaults": job["defaults"], "job_timeout": job["timeout-minutes"],
                "leg": model::leg_digest(value), "setup": if plan.neutral.contains(id) { &entries[..] } else { &[] }, "steps": prefix});
            let mut declared = BTreeMap::new();
            for env in [&w.root["env"], &job["env"]] {
                for (name, raw) in env.as_object().into_iter().flatten() {
                    if !written.contains(name) {
                        declared.insert(name.clone(), raw.clone());
                    }
                }
            }
            for (name, raw) in step["env"].as_object().into_iter().flatten() {
                declared.insert(name.clone(), raw.clone());
            }
            let mut hash = blake3::Hasher::new();
            hash.update(b"stoop-job-environment-v1\0");
            serde_json::to_writer(&mut hash, &contract).map_err(|_| "cannot encode environment")?;
            result.insert(
                leg.commands[next].clone(),
                CommandEnvironment {
                    digest: format!("je-{}", hash.finalize().to_hex()),
                    declared,
                    written: written.clone(),
                    sparse: sparse_patterns(plan, value, &prefix)?,
                    installs_bound: plan.neutral.contains(id)
                        && entries.iter().any(|entry| is_lockfile(&entry.path)),
                },
            );
            next += 1;
        }
    }
    if next != leg.commands.len() {
        return Err("command step not found".into());
    }
    Ok(result)
}

/// The patterns the last step before a command sets its checkout to, when the
/// planner was told which variable holds them. A conditional step, or a value the
/// workflow does not spell out, keeps the runner: the checkout would be unknown.
fn sparse_patterns(
    plan: &PlanArgs,
    leg: &Value,
    prefix: &[Value],
) -> Result<Option<String>, String> {
    const UNKNOWN: &str = "the sparse checkout cannot be established";
    let Some(name) = plan.sparse_env.as_deref() else {
        return Ok(None);
    };
    let Some(step) = prefix
        .iter()
        .rev()
        .find(|step| !step["env"][name].is_null())
    else {
        return Ok(None);
    };
    step["env"][name]
        .as_str()
        .filter(|_| step["if"].is_null())
        .and_then(|value| matrix::render(value, leg).ok())
        .filter(|value| !value.contains("${{"))
        .map(Some)
        .ok_or_else(|| UNKNOWN.into())
}

fn is_lockfile(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("pnpm-lock.yaml" | "package-lock.json" | "yarn.lock" | "bun.lock" | "bun.lockb")
    )
}

fn git(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args(args)
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

pub(super) fn valid_repository(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let valid = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    parts.next().is_some_and(valid) && parts.next().is_some_and(valid) && parts.next().is_none()
}

fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|part| {
            !matches!(part, "" | "." | ".." | ".git")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

pub(super) fn plan_args(w: &Workflow) -> Option<(PlanArgs, BTreeSet<String>)> {
    let jobs = w.root["jobs"].as_object()?;
    let mut found = None;
    for (id, job) in jobs {
        for step in job["steps"].as_array().into_iter().flatten() {
            let Some(body) = step["run"].as_str() else {
                continue;
            };
            let Some(rest) = body.strip_prefix("stoop plan --ci ") else {
                continue;
            };
            if found.is_some() || step["id"] != "plan" {
                return None;
            }
            let mut args = PlanArgs {
                plan: id.clone(),
                ..Default::default()
            };
            let mut setup = BTreeSet::new();
            let mut words = rest.split_ascii_whitespace();
            while let Some(flag) = words.next() {
                let value = words.next()?;
                match flag {
                    "--runner" => model::add_runner(&mut args.runners, value).ok()?,
                    "--neutral-setup"
                        if model::valid_id(value) && args.neutral.insert(value.into()) => {}
                    "--setup-input" if valid_path(value) && setup.insert(value.to_owned()) => {}
                    "--sparse-env" if model::valid_id(value) && args.sparse_env.is_none() => {
                        args.sparse_env = Some(value.into())
                    }
                    "--matrix"
                        if value
                            .split_once('=')
                            .is_some_and(|(id, path)| model::valid_id(id) && valid_path(path)) =>
                    {
                        args.matrices.push(value.into())
                    }
                    "--format" | "--budget" | "--max-age" | "--output" => {}
                    "--plan-job" if value == id => {}
                    _ => return None,
                }
            }
            args.setup_inputs = setup.clone();
            found = Some((args, setup));
        }
    }
    found
}

fn recorded(
    w: &Workflow,
    plan: &PlanArgs,
    id: &str,
    matrix: &Value,
    key: &str,
    scope: Option<&str>,
    setup: &[TreeEntry],
) -> Option<String> {
    Some(
        for_leg(w, plan, id, matrix, scope, setup)
            .ok()?
            .remove(key)?
            .digest,
    )
}

pub(crate) fn tree_entries(
    root: &Path,
    sha: &str,
    paths: &BTreeSet<String>,
) -> Option<Vec<TreeEntry>> {
    let mut entries = Vec::new();
    for path in paths {
        if !valid_path(path) {
            return None;
        }
        let bytes = git(root, &["ls-tree", sha, "--", path])?;
        let text = std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?;
        let (header, actual) = text.split_once('\t')?;
        if actual != path {
            return None;
        }
        let mut parts = header.split_ascii_whitespace();
        let mode = parts.next()?;
        let kind = parts.next()?;
        let oid = parts.next()?;
        if parts.next().is_some()
            || !matches!(
                (mode, kind),
                ("100644", "blob") | ("100755", "blob") | ("040000", "tree")
            )
            || oid.len() != 40
            || !oid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        entries.push(TreeEntry {
            path: path.clone(),
            mode: mode.into(),
            oid: oid.into(),
        });
    }
    Some(entries)
}

pub(crate) fn current(root: &Path, key: &str) -> Option<String> {
    let sha = crate::run::env_str("GITHUB_SHA")?;
    if sha.len() != 40
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || crate::run::env_str("GITHUB_WORKFLOW_SHA")? != sha
    {
        return None;
    }
    if std::str::from_utf8(&git(root, &["rev-parse", "HEAD"])?)
        .ok()?
        .trim()
        != sha
    {
        return None;
    }
    let repo = crate::run::env_str("GITHUB_REPOSITORY")?;
    if !valid_repository(&repo) {
        return None;
    }
    let reference = crate::run::env_str("GITHUB_WORKFLOW_REF")?;
    let (path, _) = reference
        .strip_prefix(&repo)?
        .strip_prefix('/')?
        .split_once('@')?;
    if !valid_path(path) || !path.starts_with(".github/workflows/") {
        return None;
    }
    let spec = format!("{sha}:{path}");
    let bytes = git(root, &["show", &spec])?;
    let w = workflow::parse(path, std::str::from_utf8(&bytes).ok()?).ok()?;
    let (mut plan, paths) = plan_args(&w)?;
    plan.root = root.to_path_buf();
    let id = crate::run::env_str("GITHUB_JOB")?;
    let job = w.root["jobs"].get(&id)?;
    let is_matrix = job.pointer("/strategy/matrix").is_some();
    let matrix = if is_matrix {
        let bound_context =
            job.pointer("/env/STOOP_MATRIX_CONTEXT") == Some(&json!("${{ toJSON(matrix) }}"));
        let raw = bound_context
            .then(|| crate::run::env_str("STOOP_MATRIX_CONTEXT"))
            .flatten()
            .or_else(|| {
                job["steps"].as_array()?.iter().find(|s| {
                    s["uses"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("jwaldrip/stoop@"))
                        && s.pointer("/with/matrix") == Some(&json!("${{ toJSON(matrix) }}"))
                })?;
                crate::run::env_str("STOOP_MATRIX")
            })?;
        let value: Value = serde_json::from_str(&raw).ok()?;
        if !value.is_object() {
            return None;
        }
        value
    } else {
        json!({})
    };
    let entries = if plan.neutral.contains(&id) {
        tree_entries(root, &sha, &paths)?
    } else {
        Vec::new()
    };
    let store = crate::run::env_str("STOOP_STORE").map(std::path::PathBuf::from);
    let scope = store
        .as_deref()
        .and_then(|store| crate::run::shared_scope(root, store));
    recorded(&w, &plan, &id, &matrix, key, scope.as_deref(), &entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_text(matrix: &str, matrix_input: &str) -> String {
        let name = if matrix.contains("fromJSON") {
            "    name: ${{ matrix.leg.id }}\n"
        } else {
            ""
        };
        format!(
            "on: push\njobs:\n  stoop-plan:\n    steps:\n      - id: plan\n        run: stoop plan --ci --format github\n  unit:\n{name}    runs-on: ubuntu-latest\n{matrix}    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: jwaldrip/stoop@v0\n        with:\n          scope: unit\n{matrix_input}      - run: cargo test\n        shell: stoop sh {{0}}\n"
        )
    }

    fn fixture(matrix: &str, matrix_input: &str) -> Workflow {
        workflow::parse(
            ".github/workflows/check.yml",
            &fixture_text(matrix, matrix_input),
        )
        .unwrap()
    }

    fn parity(w: Workflow, value: Value) {
        let (plan, _) = plan_args(&w).unwrap();
        let (key, digest) = digest(&w, &plan, &value);
        assert_eq!(
            recorded(&w, &plan, "unit", &value, &key, None, &[]).as_deref(),
            Some(digest.as_str())
        );
        assert!(digest.starts_with("je-") && digest.len() == 67);
        let mut changed = w.clone();
        changed.root["jobs"]["unit"]["env"] = json!({"MODE":"changed"});
        assert_ne!(self::digest(&changed, &plan, &value).1, digest);
    }

    fn digest(w: &Workflow, plan: &PlanArgs, value: &Value) -> (String, String) {
        let planned = for_leg(w, plan, "unit", value, None, &[]).unwrap();
        assert_eq!(planned.len(), 1);
        let (key, command) = planned.into_iter().next().unwrap();
        (key, command.digest)
    }

    /// The fixture with `step` inserted before the command.
    fn with_setup(step: Value) -> Workflow {
        let mut w = fixture("", "");
        w.root["jobs"]["unit"]["steps"]
            .as_array_mut()
            .unwrap()
            .insert(2, step);
        w
    }

    fn refused(w: &Workflow) -> bool {
        let (plan, _) = plan_args(&fixture("", "")).unwrap();
        for_leg(w, &plan, "unit", &json!({}), None, &[]).is_err()
    }

    #[test]
    fn setup_that_exports_run_context_keeps_the_runner() {
        for step in [
            json!({"run":"echo \"MODE=$GITHUB_EVENT_NAME\" >> \"$GITHUB_ENV\""}),
            json!({"run":"echo MODE=a >> \"$GITHUB_ENV\"", "if":"env.WHEN == '1'"}),
            json!({"uses":"someone/export-context@11bd71901bbe5b1630ceea73d27597364c9af683"}),
            json!({"uses":"actions/setup-node@11bd71901bbe5b1630ceea73d27597364c9af683",
                "with":{"node-version":"${{ steps.pick.outputs.version }}"}}),
        ] {
            assert!(refused(&with_setup(step.clone())), "{step}");
        }
        for step in [
            json!({"run":"echo \"$RUNNER_TEMP/bin\" >> \"$GITHUB_PATH\""}),
            json!({"uses":"actions/setup-node@11bd71901bbe5b1630ceea73d27597364c9af683",
                "with":{"node-version":"22"}}),
        ] {
            assert!(!refused(&with_setup(step.clone())), "{step}");
        }
        // A name the script writes is the script's value, not the declared one.
        let mut w = with_setup(json!({"run":"echo MODE=fixed >> \"$GITHUB_ENV\""}));
        w.root["jobs"]["unit"]["env"] = json!({"MODE":"declared", "OTHER":"kept"});
        let (plan, _) = plan_args(&w).unwrap();
        let planned = for_leg(&w, &plan, "unit", &json!({}), None, &[]).unwrap();
        let declared = &planned.values().next().unwrap().declared;
        assert_eq!(declared.keys().collect::<Vec<_>>(), ["OTHER"]);
    }

    #[test]
    fn a_named_step_variable_gives_the_commands_checkout() {
        let step = json!({"env":{"SPARSE":"/*\n!/docs/\n"}, "run":"printf '%s' \"$SPARSE\""});
        let mut w = with_setup(step);
        w.root["jobs"]["stoop-plan"]["steps"][0]["run"] =
            json!("stoop plan --ci --format github --sparse-env SPARSE");
        let sparse = |w: &Workflow, plan: &PlanArgs| {
            let planned = for_leg(w, plan, "unit", &json!({}), None, &[]).unwrap();
            planned.into_values().next().unwrap().sparse
        };
        let (plan, _) = plan_args(&w).unwrap();
        assert_eq!(sparse(&w, &plan).as_deref(), Some("/*\n!/docs/\n"));
        assert_eq!(sparse(&w, &PlanArgs::default()), None);
        // A step that may not run leaves the checkout unknown.
        w.root["jobs"]["unit"]["steps"][2]["if"] = json!("success()");
        assert!(for_leg(&w, &plan, "unit", &json!({}), None, &[]).is_err());
    }

    #[test]
    fn only_steps_that_cannot_fail_the_job_may_follow_the_command() {
        let after = |step: Value| {
            let mut w = fixture("", "");
            w.root["jobs"]["unit"]["steps"]
                .as_array_mut()
                .unwrap()
                .push(step);
            refused(&w)
        };
        assert!(after(json!({"run":"exit 1", "if":"always()"})));
        assert!(after(json!({"run":"exit 1", "if":"${{ always() }}"})));
        assert!(!after(
            json!({"run":"exit 1", "if":"always()", "continue-on-error":true})
        ));
        assert!(!after(json!({"run":"exit 1", "if":"failure()"})));
        assert!(!after(json!({"run":"exit 1", "if":"cancelled()"})));
    }

    #[test]
    fn action_pins_and_timeouts_change_the_environment() {
        let w = fixture("", "");
        let (plan, _) = plan_args(&w).unwrap();
        let before = digest(&w, &plan, &json!({})).1;
        let changes: [fn(&mut Value); 3] = [
            |job| {
                job["steps"][1]["uses"] =
                    json!("jwaldrip/stoop@11bd71901bbe5b1630ceea73d27597364c9af683")
            },
            |job| job["timeout-minutes"] = json!(1),
            |job| job["steps"][0]["timeout-minutes"] = json!(1),
        ];
        for (index, change) in changes.into_iter().enumerate() {
            let mut changed = w.clone();
            change(&mut changed.root["jobs"]["unit"]);
            assert_ne!(digest(&changed, &plan, &json!({})).1, before, "{index}");
        }
    }

    #[test]
    fn recorder_child() {
        let Ok(root) = std::env::var("STOOP_PARITY_ROOT") else {
            return;
        };
        let key = std::env::var("STOOP_PARITY_KEY").unwrap();
        let expected = std::env::var("STOOP_PARITY_DIGEST").unwrap();
        assert_eq!(
            current(Path::new(&root), &key).as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn recorder_and_planner_agree_on_plain_and_matrix_jobs() {
        let cases = [
            ("", "", json!({}), ""),
            ("    strategy:\n      matrix:\n        version: [one, two]\n", "          matrix: ${{ toJSON(matrix) }}\n", json!({"version":"one"}), ""),
            ("    strategy:\n      matrix: ${{ fromJSON(needs.stoop-plan.outputs.matrix-unit) }}\n", "          matrix: ${{ toJSON(matrix) }}\n", json!({"leg":{"id":"one","run":"cargo test"}}), ""),
            // The recorder runs inside the command's working directory.
            ("", "", json!({}), "packages/unit"),
        ];
        for (index, (matrix, input, value, directory)) in cases.into_iter().enumerate() {
            let mut text = fixture_text(matrix, input);
            if !directory.is_empty() {
                text.push_str(&format!("        working-directory: {directory}\n"));
            }
            let w = workflow::parse(".github/workflows/check.yml", &text).unwrap();
            let root = std::env::temp_dir().join(format!(
                "stoop-environment-parity-{}-{index}",
                std::process::id()
            ));
            std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
            std::fs::create_dir_all(root.join(directory)).unwrap();
            std::fs::write(root.join(".github/workflows/check.yml"), &text).unwrap();
            let (mut plan, _) = plan_args(&w).unwrap();
            plan.root = root.clone();
            if directory.is_empty() {
                parity(w.clone(), value.clone());
            }
            let (key, digest) = digest(&w, &plan, &value);
            let git = |args: &[&str]| {
                let output = Command::new("git")
                    .current_dir(&root)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                output.stdout
            };
            git(&["init", "-q"]);
            git(&["add", ".github/workflows/check.yml"]);
            git(&[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "commit",
                "-qm",
                "fixture",
            ]);
            let sha = String::from_utf8(git(&["rev-parse", "HEAD"]))
                .unwrap()
                .trim()
                .to_owned();
            let mut child = Command::new(std::env::current_exe().unwrap());
            child
                .args([
                    "--exact",
                    "ci::environment::tests::recorder_child",
                    "--nocapture",
                ])
                .current_dir(root.join(directory))
                .env("STOOP_PARITY_ROOT", &root)
                .env("STOOP_PARITY_KEY", &key)
                .env("STOOP_PARITY_DIGEST", &digest)
                .env("GITHUB_SHA", &sha)
                .env("GITHUB_WORKFLOW_SHA", &sha)
                .env("GITHUB_REPOSITORY", "owner/repo")
                .env(
                    "GITHUB_WORKFLOW_REF",
                    "owner/repo/.github/workflows/check.yml@refs/heads/main",
                )
                .env("GITHUB_JOB", "unit")
                .env_remove("STOOP_STORE")
                .env_remove("STOOP_MATRIX")
                .env_remove("STOOP_MATRIX_CONTEXT");
            if value != json!({}) {
                child.env("STOOP_MATRIX", value.to_string());
            }
            let status = child.status().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(
                status.success(),
                "recorder child failed for fixture {index}"
            );
        }
    }

    #[test]
    fn setup_and_trailing_untraced_steps_fail_closed() {
        let base = fixture("", "");
        let (plan, _) = plan_args(&base).unwrap();
        let mut secret = base.clone();
        secret.root["jobs"]["unit"]["steps"][0]["env"] = json!({"TOKEN":"${{ secrets.TOKEN }}"});
        assert!(for_leg(&secret, &plan, "unit", &json!({}), None, &[]).is_err());
        let mut trailing = base.clone();
        trailing.root["jobs"]["unit"]["steps"]
            .as_array_mut()
            .unwrap()
            .push(json!({"run":"exit 1"}));
        assert!(for_leg(&trailing, &plan, "unit", &json!({}), None, &[]).is_err());
    }
}

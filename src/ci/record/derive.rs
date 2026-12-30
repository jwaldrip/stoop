//! What `stoop pass record` works out for itself where `.stoop-passes.toml`
//! says nothing: what CI published for recorders, the workflow that plans, how
//! its plan job writes the inventory and what its legs install.
use super::isolated;
use crate::{
    ci::{
        environment::{self, PlanArgs},
        model::{self, Leg},
        runner,
    },
    gha::workflow::{self, Workflow},
    run,
    signed::{self, Policy},
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::{Command, Stdio},
};

/// The artifact the action uploads from the default branch's plan job.
const ARTIFACT: &str = "stoop-signed-ci-v1";
const ARTIFACT_PAGES: u32 = 5;
/// Events that run the repository's own code, never a fork's.
const TRUSTED_EVENTS: &[&str] = &["merge_group", "push", "schedule", "workflow_dispatch"];

/// What a record must be made for: the key CI opens it with and the variables
/// its runners set.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    v: u32,
    pub recipient: String,
    pub runner_variables: BTreeSet<String>,
}

/// The policy's recipient if it pins one, else what CI published, with the
/// policy's runner variables added either way.
pub(super) fn target(policy: &Policy) -> Result<Target, String> {
    let mut target = match policy.pinned_recipient() {
        Some(recipient) => Target {
            v: 1,
            recipient: recipient.to_owned(),
            runner_variables: BTreeSet::new(),
        },
        None => serde_json::from_slice::<Target>(&published(&policy.repository)?)
            .ok()
            .filter(|target| target.v == 1 && signed::recipient_key(&target.recipient).is_ok())
            .ok_or("CI published a signed-ci.json this stoop cannot read")?,
    };
    target
        .runner_variables
        .extend(policy.runner_variables.iter().cloned());
    Ok(target)
}

fn gh(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("gh")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| {
            "cannot run gh; install it and run `gh auth login`, or set recipient in .stoop-passes.toml"
        })?;
    if !output.status.success() {
        return Err(format!(
            "gh {} failed: {}",
            args[0],
            run::safe(String::from_utf8_lossy(&output.stderr).trim())
        ));
    }
    Ok(output.stdout)
}

fn api(path: &str) -> Result<Value, String> {
    serde_json::from_slice(&gh(&["api", path])?).map_err(|_| "gh api did not print JSON".into())
}

/// The newest `signed-ci.json` that the default branch's own run uploaded. A run
/// of a fork, or of a pull request, must never be able to choose the recipient.
fn published(repository: &str) -> Result<Vec<u8>, String> {
    const MISSING: &str = "CI has not published the recipient for signed passes; it does on its \
                           next default-branch plan";
    // Tests stand in a local file for the artifact.
    if let Some(local) = cfg!(debug_assertions)
        .then(|| run::env_str("STOOP_TEST_PASS_CI"))
        .flatten()
    {
        return fs::read(local).map_err(|_| MISSING.into());
    }
    let about = api(&format!("repos/{repository}"))?;
    let branch = about["default_branch"]
        .as_str()
        .ok_or("cannot read the default branch")?;
    for page in 1..=ARTIFACT_PAGES {
        let list = api(&format!(
            "repos/{repository}/actions/artifacts?name={ARTIFACT}&per_page=100&page={page}"
        ))?;
        let artifacts = list["artifacts"].as_array().map_or(&[][..], Vec::as_slice);
        if artifacts.is_empty() {
            break;
        }
        let mut runs: Vec<(&str, u64)> = artifacts
            .iter()
            .filter(|artifact| artifact["expired"] == false)
            .filter_map(|artifact| {
                let run = &artifact["workflow_run"];
                let own = run["repository_id"].as_u64()?;
                (run["head_repository_id"].as_u64()? == own && run["head_branch"] == branch)
                    .then_some((artifact["created_at"].as_str()?, run["id"].as_u64()?))
            })
            .collect();
        runs.sort_by(|a, b| b.cmp(a));
        for (_, id) in runs {
            let event = api(&format!("repos/{repository}/actions/runs/{id}"))?;
            if !event["event"]
                .as_str()
                .is_some_and(|event| TRUSTED_EVENTS.contains(&event))
            {
                continue;
            }
            let into = crate::sys::CheckScratch::new()?;
            let folder = into.0.to_str().ok_or("temporary path is not UTF-8")?;
            gh(&[
                "run",
                "download",
                &id.to_string(),
                "--repo",
                repository,
                "--name",
                ARTIFACT,
                "--dir",
                folder,
            ])?;
            return fs::read(into.0.join("signed-ci.json")).map_err(|_| MISSING.into());
        }
    }
    Err(MISSING.into())
}

fn parse(repo: &Path, path: &str) -> Result<Workflow, String> {
    let text = fs::read_to_string(repo.join(path)).map_err(|_| "cannot read the workflow")?;
    workflow::parse(path, &text)
}

/// The `named` workflow, else the only one in the commit with a plan step.
pub(super) fn workflow(
    repo: &Path,
    named: Option<&str>,
) -> Result<(Workflow, PlanArgs, BTreeSet<String>), String> {
    if let Some(path) = named {
        let workflow = parse(repo, path)?;
        let (args, setup) =
            environment::plan_args(&workflow).ok_or("the workflow has no readable plan step")?;
        return Ok((workflow, args, setup));
    }
    let mut found: Vec<_> = fs::read_dir(repo.join(".github/workflows"))
        .map_err(|_| "the commit has no .github/workflows")?
        .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
        .filter_map(|name| {
            let workflow = parse(repo, &format!(".github/workflows/{name}")).ok()?;
            let (args, setup) = environment::plan_args(&workflow)?;
            Some((workflow, args, setup))
        })
        .collect();
    found.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    if found.len() > 1 {
        let paths: Vec<&str> = found.iter().map(|one| one.0.path.as_str()).collect();
        return Err(format!(
            "several workflows plan; choose one with --workflow PATH: {}",
            paths.join(" ")
        ));
    }
    found
        .pop()
        .ok_or_else(|| "no workflow has a readable `stoop plan --ci` step".into())
}

/// Writes the matrices the plan reads and the commit lacks, the way the plan job
/// does: its `run` steps before the plan that name one of those files, or the
/// folder of one.
pub(super) fn inventory(
    workflow: &Workflow,
    args: &PlanArgs,
    repo: &Path,
    scratch: &Path,
) -> Result<(), String> {
    let missing: Vec<&str> = args
        .matrices
        .iter()
        .filter_map(|matrix| Some(matrix.split_once('=')?.1.trim_start_matches("./")))
        .filter(|path| !repo.join(path).is_file())
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let job = &workflow.root["jobs"][&args.plan];
    let steps = job["steps"].as_array().map_or(&[][..], Vec::as_slice);
    for step in steps.iter().take_while(|step| step["id"] != "plan") {
        let Some(script) = step["run"].as_str() else {
            continue;
        };
        let names_one = missing.iter().any(|path| {
            script.contains(path)
                || Path::new(path)
                    .parent()
                    .and_then(Path::to_str)
                    .is_some_and(|folder| !folder.is_empty() && script.contains(folder))
        });
        if !names_one || model::setup_condition_false(&step["if"], &json!({})) {
            continue;
        }
        let name = run::safe(step["name"].as_str().unwrap_or("an inventory step"));
        let fail = |why: &str| {
            format!(
                "the plan job's step '{name}' {why}; set prepare.inventory in .stoop-passes.toml"
            )
        };
        if script.contains("${{") {
            return Err(fail("uses an expression stoop cannot fill in"));
        }
        fs::create_dir_all(scratch).map_err(|e| e.to_string())?;
        let file = scratch.join("inventory.sh");
        fs::write(&file, script).map_err(|e| e.to_string())?;
        let file = file.to_str().ok_or("temporary path is not UTF-8")?;
        let mut command = isolated(&["bash".into(), "-e".into(), file.into()], repo, scratch)?;
        command
            .env("GITHUB_WORKSPACE", repo)
            .env("RUNNER_TEMP", scratch.join("tmp"));
        for file in ["ENV", "OUTPUT", "PATH", "STEP_SUMMARY"] {
            command.env(format!("GITHUB_{file}"), scratch.join(file));
        }
        // Only what reads the same everywhere; an expression stays unset.
        for env in [&workflow.root["env"], &job["env"], &step["env"]] {
            for (variable, value) in env.as_object().into_iter().flatten() {
                let value = match value {
                    Value::String(text) if !text.contains("${{") => text.clone(),
                    Value::Bool(_) | Value::Number(_) => value.to_string(),
                    _ => continue,
                };
                if !matches!(variable.as_str(), "HOME" | "PATH" | "TMPDIR") {
                    command.env(variable, value);
                }
            }
        }
        if let Some(directory) = [
            step,
            &job["defaults"]["run"],
            &workflow.root["defaults"]["run"],
        ]
        .iter()
        .find_map(|from| from["working-directory"].as_str())
        {
            command.current_dir(repo.join(directory));
        }
        eprintln!("stoop: writing the inventory: {name}");
        if !command
            .status()
            .map_err(|e| format!("cannot run bash: {e}"))?
            .success()
        {
            return Err(fail("failed here"));
        }
    }
    Ok(())
}

/// A package manager: its install verbs, its lockfiles and the frozen install of
/// the whole workspace.
type Manager = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

const MANAGERS: &[Manager] = &[
    (
        "pnpm",
        &["install", "i"],
        &["pnpm-lock.yaml"],
        &["pnpm", "install", "--frozen-lockfile"],
    ),
    (
        "npm",
        &["ci", "install", "i"],
        &["package-lock.json", "npm-shrinkwrap.json"],
        &["npm", "ci"],
    ),
    (
        "yarn",
        &["install"],
        &["yarn.lock"],
        &["yarn", "install", "--immutable"],
    ),
    (
        "bun",
        &["install", "i"],
        &["bun.lock", "bun.lockb"],
        &["bun", "install", "--frozen-lockfile"],
    ),
];

fn runs(script: &str, program: &str, verbs: &[&str]) -> bool {
    script
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .any(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            words
                .windows(2)
                .any(|pair| pair[0] == program && verbs.contains(&pair[1].trim_end_matches(';')))
        })
}

/// The frozen installs at the root that the steps before these legs' commands
/// call for.
pub(super) fn installs(
    workflow: &Workflow,
    repo: &Path,
    legs: &[(&str, &Leg)],
) -> Vec<Vec<String>> {
    let mut wanted = BTreeSet::new();
    for &(job, leg) in legs {
        let job = &workflow.root["jobs"][job];
        let Some((steps, at)) = leg
            .commands
            .len()
            .checked_sub(1)
            .and_then(|last| runner::command_step(job, leg, last))
        else {
            continue;
        };
        for step in &steps[..at] {
            let Some(script) = step["run"].as_str() else {
                continue;
            };
            if model::setup_condition_false(&step["if"], &leg.value) {
                continue;
            }
            for &(program, verbs, locks, install) in MANAGERS {
                if locks.iter().any(|lock| repo.join(lock).is_file())
                    && runs(script, program, verbs)
                {
                    wanted.insert(install);
                }
            }
        }
    }
    wanted
        .into_iter()
        .map(|argv| argv.iter().map(|&word| word.to_owned()).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_an_install_command_calls_for_an_install() {
        let runs = |script| super::runs(script, "pnpm", &["install", "i"]);
        assert!(runs(
            "set -e\npnpm install --frozen-lockfile ${{ matrix.args }}"
        ));
        assert!(!runs("# pnpm install is not wanted\npnpm run build"));
        assert!(!runs("echo pnpm-install"));
    }
}

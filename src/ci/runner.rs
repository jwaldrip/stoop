//! What CI gives a leg that a recording machine does not: the tools its setup
//! installs, its time limits and the runner's variables. A signed pass counts
//! only where each of these can be compared.
use super::{
    environment::CommandEnvironment,
    model::{self, Leg},
    portable,
    signed::{declared_value, HOST_ENV},
};
use crate::{
    env_relevance,
    gha::workflow::Workflow,
    gittree::{Entry, GitTree},
    proof::Proof,
    signed::{Tool, SETUP_ACTIONS},
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// Variables the recorder sets to what the runner gives every `run` step of this
/// repository, so a command behaves the same and need not be compared.
const EMULATED: &[&str] = &[
    "CI",
    "GITHUB_ACTIONS",
    "GITHUB_API_URL",
    "GITHUB_GRAPHQL_URL",
    "GITHUB_JOB",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_OWNER",
    "GITHUB_SERVER_URL",
    "GITHUB_WORKFLOW",
    "RUNNER_ARCH",
    "RUNNER_OS",
];

/// Runner variables a recording cannot reproduce: run identity, paths of the
/// runner and what common setup actions export.
const RUNNER_ONLY: &[&str] = &[
    "GITHUB_ACTION",
    "GITHUB_ACTION_PATH",
    "GITHUB_ACTION_REPOSITORY",
    "GITHUB_ACTOR",
    "GITHUB_ACTOR_ID",
    "GITHUB_BASE_REF",
    "GITHUB_ENV",
    "GITHUB_EVENT_NAME",
    "GITHUB_EVENT_PATH",
    "GITHUB_HEAD_REF",
    "GITHUB_OUTPUT",
    "GITHUB_PATH",
    "GITHUB_REF",
    "GITHUB_REF_NAME",
    "GITHUB_REF_PROTECTED",
    "GITHUB_REF_TYPE",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_REPOSITORY_OWNER_ID",
    "GITHUB_RETENTION_DAYS",
    "GITHUB_RUN_ATTEMPT",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_NUMBER",
    "GITHUB_SHA",
    "GITHUB_STATE",
    "GITHUB_STEP_SUMMARY",
    "GITHUB_TRIGGERING_ACTOR",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_WORKFLOW_SHA",
    "GITHUB_WORKSPACE",
    "ImageOS",
    "ImageVersion",
    "NODE_AUTH_TOKEN",
    "NPM_CONFIG_USERCONFIG",
    "PNPM_HOME",
    "RUNNER_DEBUG",
    "RUNNER_ENVIRONMENT",
    "RUNNER_NAME",
    "RUNNER_TOOL_CACHE",
    "RUNNER_WORKSPACE",
];

/// The shell keeps these itself, on both machines.
const SHELL_OWN: &[&str] = &["OLDPWD", "PWD", "SHLVL", "_"];

/// A recording must take under this fraction of CI's time limit: the runner is
/// another machine and setup also counts against the job's limit.
const LIMIT_SHARE: f64 = 2.0;
const DEFAULT_JOB_MINUTES: f64 = 360.0;
/// Larger inputs are not searched for names, so they refuse the pass.
const MAX_SCANNED: u64 = 64 * 1024 * 1024;

/// The runner's values of the variables a recording reproduces.
pub(super) fn emulated(
    workflow: &Workflow,
    job: &str,
    leg: &Leg,
    repository: &str,
) -> Vec<(&'static str, String)> {
    let (os, arch) = leg
        .platform
        .as_deref()
        .and_then(|platform| platform.split_once('/'))
        .unwrap_or(("linux", "x86_64"));
    let owner = repository.split('/').next().unwrap_or_default();
    EMULATED
        .iter()
        .map(|&name| {
            let value = match name {
                "CI" | "GITHUB_ACTIONS" => "true",
                "GITHUB_API_URL" => "https://api.github.com",
                "GITHUB_GRAPHQL_URL" => "https://api.github.com/graphql",
                "GITHUB_JOB" => job,
                "GITHUB_REPOSITORY" => repository,
                "GITHUB_REPOSITORY_OWNER" => owner,
                "GITHUB_SERVER_URL" => "https://github.com",
                "GITHUB_WORKFLOW" => workflow.root["name"].as_str().unwrap_or(&workflow.path),
                "RUNNER_ARCH" => match arch {
                    "aarch64" => "ARM64",
                    _ => "X64",
                },
                _ => match os {
                    "macos" => "macOS",
                    "windows" => "Windows",
                    _ => "Linux",
                },
            };
            (name, value.to_owned())
        })
        .collect()
}

/// `text` without the `$GITHUB_WORKSPACE/` in front of paths into the checkout:
/// those name files, which are compared as inputs wherever the checkout sits.
/// Any other use of the variable keeps its name.
fn checkout_paths_relative(text: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    static INTO_CHECKOUT: std::sync::LazyLock<regex::bytes::Regex> =
        std::sync::LazyLock::new(|| {
            regex::bytes::Regex::new(
                r"\$(?:GITHUB_WORKSPACE|\{GITHUB_WORKSPACE\})/(\.?[A-Za-z0-9_-][A-Za-z0-9._/-]*)",
            )
            .expect("constant workspace pattern")
        });
    INTO_CHECKOUT.replace_all(text, |found: &regex::bytes::Captures<'_>| {
        if found[1].split(|b| *b == b'/').any(|part| part == b"..") {
            found[0].to_vec()
        } else {
            found[1].to_vec()
        }
    })
}

/// Whether the command prints its environment: `printenv`, `env` with no program
/// to run, or a shell builtin that lists variables.
fn prints_environment(command: &str) -> bool {
    env_relevance::shell_dumps(command.as_bytes())
        || command
            .split([';', '|', '&', '(', ')', '{', '}', '`', '\n'])
            .any(|simple| {
                let mut words = simple.split_whitespace();
                while let Some(word) = words.next() {
                    match word.rsplit('/').next() {
                        Some("printenv") => return true,
                        Some("env") => loop {
                            let Some(next) = words.next() else {
                                return true;
                            };
                            match next {
                                "-C" | "--chdir" | "-u" | "--unset" => {
                                    words.next();
                                }
                                _ if next.starts_with('>') => return true,
                                _ if next.starts_with('-') || next.contains('=') => {}
                                // The program `env` runs.
                                _ => break,
                            }
                        },
                        _ => {}
                    }
                }
                false
            })
}

/// Whether `text` holds `name` as a whole word.
fn names_word(names: &[String]) -> Result<regex::bytes::RegexSet, String> {
    regex::bytes::RegexSet::new(names.iter().map(|name| {
        format!(
            r"(?-u)(?:\A|[^A-Za-z0-9_]){}(?:[^A-Za-z0-9_]|\z)",
            regex::escape(name)
        )
    }))
    .map_err(|_| "cannot search for runner variables".into())
}

/// Refuse a proof of a command that may read a variable CI sets and the recording
/// did not: its text or a file it read names it, or it reads the whole environment.
/// With `platform`, the proof is from another platform, so naming the platform
/// refuses it too.
pub(super) fn reads_runner_only(
    tree: &mut GitTree,
    leg: &Leg,
    script: &str,
    environment: &CommandEnvironment,
    set_in_ci: &BTreeSet<String>,
    proof: &Proof,
    platform: bool,
) -> Result<(), String> {
    let relevance = proof
        .env_relevance
        .as_ref()
        .ok_or("it does not say which variables it read")?;
    // A shell that prints its environment sees the runner's. The recorder also
    // counts the whole environment for shell-like text in other languages; the
    // names below cover what such a file reads.
    const DUMPS: &str = "it prints the whole environment, which differs on the runner";
    if relevance.full_environment
        && (prints_environment(script)
            || proof
                .inputs
                .iter()
                .any(|input| input.path.starts_with("/proc/") && input.path.ends_with("/environ")))
    {
        return Err(DUMPS.into());
    }
    let unrendered = environment
        .declared
        .iter()
        .filter(|(_, raw)| declared_value(leg, raw).is_none())
        .map(|(name, _)| name.as_str());
    let names: Vec<String> = set_in_ci
        .iter()
        .chain(&environment.written)
        .map(String::as_str)
        .chain(RUNNER_ONLY.iter().copied())
        .filter(|name| {
            // The recorder supplies its own value for these, so one that setup
            // overwrites is one it did not reproduce.
            (!HOST_ENV.contains(name) || environment.written.contains(*name))
                && !EMULATED.contains(name)
                && !SHELL_OWN.contains(name)
                && !name.starts_with("STOOP_")
                && !name.starts_with("INPUT_")
                && (environment.written.contains(*name)
                    || !environment.declared.contains_key(*name))
        })
        .chain(unrendered)
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let matcher = names_word(&names)?;
    let refuse = |index: usize, place: &str| {
        Err(format!(
            "{} is set only on the runner and {place} names it",
            names[index]
        ))
    };
    let command = checkout_paths_relative(script.as_bytes());
    if let Some(index) = matcher.matches(&command).iter().next() {
        return refuse(index, "the command");
    }
    let platforms = platform
        .then(|| regex::bytes::Regex::new(portable::PLATFORM_NAMES))
        .transpose()
        .map_err(|_| "cannot search for platform names")?;
    let names_platform = |text: &[u8], place: &str| match &platforms {
        Some(names) if names.is_match(text) => Err(format!(
            "{place} asks which platform it runs on, so another platform's result may differ"
        )),
        _ => Ok(()),
    };
    names_platform(&command, "the command")?;
    let mut files = Vec::new();
    for input in env_relevance::content_inputs(&proof.inputs, &relevance.metadata_only) {
        if Path::new(&input.path).is_absolute() {
            continue;
        }
        if let Some(Entry::Blob { oid, .. }) = tree.entry(&input.path) {
            files.push((input.path.clone(), oid.clone()));
        }
    }
    let oids: Vec<String> = files.iter().map(|(_, oid)| oid.clone()).collect();
    tree.ensure_present(&oids).map_err(|e| e.0)?;
    for (path, oid) in files {
        let bytes = tree.blob_bounded(&oid, MAX_SCANNED).map_err(|e| e.0)?;
        if relevance.full_environment
            && shell_script(&path, &bytes)
            && env_relevance::shell_dumps(&bytes)
        {
            return Err(format!("{DUMPS} ({path})"));
        }
        if let Some(index) = matcher
            .matches(&checkout_paths_relative(&bytes))
            .iter()
            .next()
        {
            return refuse(index, &path);
        }
        names_platform(&bytes, &path)?;
    }
    Ok(())
}

/// Whether a file is run by a shell, by its name or its first line.
fn shell_script(path: &str, bytes: &[u8]) -> bool {
    let extension = Path::new(path).extension().and_then(|e| e.to_str());
    if matches!(extension, Some("sh" | "bash" | "zsh")) {
        return true;
    }
    let line = bytes.split(|b| *b == b'\n').next().unwrap_or_default();
    line.starts_with(b"#!") && line.windows(2).any(|pair| pair == b"sh")
}

/// The job's steps and the position of the one that runs command `i`.
pub(super) fn command_step<'a>(
    job: &'a Value,
    leg: &Leg,
    i: usize,
) -> Option<(&'a [Value], usize)> {
    let steps = job["steps"].as_array()?;
    // Display names are not unique in GitHub Actions. Never bind evidence to
    // an arbitrary occurrence, including an ordinary, untraced setup step.
    for name in &leg.steps {
        if steps
            .iter()
            .filter(|step| {
                !model::setup_condition_false(&step["if"], &leg.value)
                    && !model::optional_lookup_step(job, step)
                    && model::step_name(step, &leg.value).as_deref() == Some(name)
            })
            .count()
            != 1
        {
            return None;
        }
    }
    let mut next = 0;
    for (at, step) in steps.iter().enumerate() {
        if model::setup_condition_false(&step["if"], &leg.value)
            || model::optional_lookup_step(job, step)
        {
            continue;
        }
        let name = model::step_name(step, &leg.value);
        if name.is_some() && name.as_deref() == leg.steps.get(next).map(String::as_str) {
            if next == i {
                return Some((steps, at));
            }
            next += 1;
        }
    }
    None
}

/// Whether the step surely runs for this leg: its condition's negation is false.
pub(super) fn surely_runs(condition: &Value, leg: &Value) -> bool {
    match condition {
        Value::Null => true,
        Value::Bool(run) => *run,
        Value::String(text) => {
            let text = text.trim();
            let expr = text
                .strip_prefix("${{")
                .and_then(|s| s.strip_suffix("}}"))
                .unwrap_or(text)
                .trim();
            // Negating one comparison of a joined condition says nothing about the whole.
            if expr.contains("&&") || expr.contains("||") {
                return false;
            }
            // GitHub never finds an object or a list equal to a string.
            if let Some((left, right)) = expr.split_once(" != ") {
                let compound = left
                    .trim()
                    .strip_prefix("matrix.")
                    .and_then(|path| path.split('.').try_fold(leg, |value, key| value.get(key)))
                    .is_some_and(|value| value.is_object() || value.is_array());
                let literal = right
                    .trim()
                    .strip_prefix('\'')
                    .and_then(|right| right.strip_suffix('\''))
                    .is_some_and(|inner| !inner.replace("''", "").contains('\''));
                if compound && literal {
                    return true;
                }
            }
            let negated = if let Some((left, right)) = expr.split_once(" == ") {
                format!("{left} != {right}")
            } else if let Some((left, right)) = expr.split_once(" != ") {
                format!("{left} == {right}")
            } else if let Some(rest) = expr.strip_prefix('!') {
                rest.trim().to_owned()
            } else {
                format!("!{expr}")
            };
            model::setup_condition_false(&Value::String(negated), leg)
        }
        _ => false,
    }
}

/// A step input by name, which GitHub matches in any case.
fn input<'a>(step: &'a Value, name: &str) -> Option<&'a Value> {
    step["with"]
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// `run:<hash>` of a step's script, environment, shell and directory as this leg
/// renders them.
fn script_pin(job: &Value, step: &Value, script: &str, leg: &Leg) -> Option<String> {
    let env: Vec<(&String, Option<String>)> = step["env"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, raw)| (name, declared_value(leg, raw)))
        .collect();
    if env.iter().any(|(_, value)| value.is_none()) {
        return None;
    }
    let bytes = serde_json::to_vec(&json!([
        script,
        env,
        step["shell"],
        step["working-directory"],
        job["defaults"]["run"],
    ]))
    .ok()?;
    Some(format!("run:{}", blake3::hash(&bytes).to_hex()))
}

/// Whether the setup before command `i` installs exactly the pinned version of
/// `name`: a setup action's version input, or the pinned script.
pub(super) fn installs(
    job: &Value,
    leg: &Leg,
    i: usize,
    name: &str,
    tool: &Tool,
) -> Result<(), String> {
    let (steps, at) = command_step(job, leg, i).ok_or("the command step is not found")?;
    let version = tool.expect.trim_start_matches('v');
    let exact = |text: &str| {
        let text = text.trim().trim_start_matches('v');
        text == version
            && text.split('.').count() >= 3
            && text.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    };
    let mut installed = false;
    let mut scripts = Vec::new();
    for step in &steps[..at] {
        if model::setup_condition_false(&step["if"], &leg.value) {
            continue;
        }
        let certain = surely_runs(&step["if"], &leg.value)
            && matches!(step["continue-on-error"], Value::Null | Value::Bool(false));
        if let Some(uses) = step["uses"].as_str() {
            let action = uses
                .split('@')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let Some(&(_, _, version_input)) = SETUP_ACTIONS.iter().find(|(owner, setup, _)| {
                *setup == action && (*setup == tool.pin || *owner == name)
            }) else {
                continue;
            };
            // The last setup of a tool is the one the command finds.
            installed = certain
                && action == tool.pin
                && input(step, &format!("{version_input}-file")).is_none()
                && input(step, version_input)
                    .and_then(|raw| declared_value(leg, raw))
                    .is_some_and(|value| exact(&value));
        } else if let Some(run) = step["run"].as_str() {
            let Ok(script) = crate::gha::matrix::render(run, &leg.value) else {
                continue;
            };
            if !script.contains(version) {
                continue;
            }
            match script_pin(job, step, &script, leg) {
                Some(pin) if pin == tool.pin => installed = certain,
                Some(pin) => scripts.push(pin),
                None => {}
            }
        }
    }
    if installed {
        return Ok(());
    }
    let hint = if tool.pin.starts_with("run:") && !scripts.is_empty() {
        format!(
            "; steps naming {version} before it have pin {}",
            scripts.join(", ")
        )
    } else {
        String::new()
    };
    Err(format!("the job does not install the pinned {name}{hint}"))
}

/// What the steps before a command install, as far as stoop can tell.
pub(super) struct Installed {
    /// Tool name to the exact version the job installs.
    pub tools: BTreeMap<String, String>,
    /// Why the command's programs may be others than these.
    pub unknown: Option<String>,
}

impl Installed {
    /// A version that CI does not establish cannot be compared on either platform.
    pub(super) fn refusal(&self, _script: &str, _cross: bool) -> Option<String> {
        self.unknown.clone()
    }
}

/// Read the tools the steps before command `i` install from the job itself: a
/// setup action with an exact version, or a script that changes `PATH` and
/// checks the version it installed. The last install of a tool wins.
pub(super) fn installed(
    workflow: &Workflow,
    job: &str,
    leg: &Leg,
    i: usize,
    tree: &mut GitTree,
) -> Result<Installed, String> {
    let job = &workflow.root["jobs"][job];
    let (steps, at) = command_step(job, leg, i).ok_or("the command step is not found")?;
    let mut found = Installed {
        tools: BTreeMap::new(),
        unknown: None,
    };
    for step in &steps[..at] {
        if model::setup_condition_false(&step["if"], &leg.value) {
            continue;
        }
        let certain = surely_runs(&step["if"], &leg.value)
            && matches!(step["continue-on-error"], Value::Null | Value::Bool(false));
        if let Some(uses) = step["uses"].as_str() {
            let action = uses
                .split('@')
                .next()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let Some(&(name, _, input_name)) =
                SETUP_ACTIONS.iter().find(|(_, setup, _)| *setup == action)
            else {
                continue;
            };
            match action_version(step, leg, name, input_name, tree)? {
                Some(version) if certain => {
                    found.tools.insert(name.to_owned(), version);
                }
                _ => {
                    found.tools.remove(name);
                    found.unknown = Some(format!("{action} may not install one known {name}"));
                }
            }
        } else if let Some(run) = step["run"].as_str() {
            if !run.contains("GITHUB_PATH") {
                continue;
            }
            let script = crate::gha::matrix::render(run, &leg.value)
                .map_err(|_| "a setup script cannot be read")?;
            let (versions, all_checked) = added_to_path(&script);
            if certain && all_checked && stops_on_failure(workflow, job, step, &script) {
                found.tools.extend(versions);
            } else {
                for (name, _, _) in &asserted_versions(&script) {
                    found.tools.remove(name);
                }
                let step = step["name"].as_str().unwrap_or("a setup step");
                found.unknown = Some(format!(
                    "'{step}' changes PATH without checking the version it installs"
                ));
            }
        }
    }
    Ok(found)
}

/// The exact version a setup action installs: its version input, the version
/// file it names, or `packageManager` for pnpm.
fn action_version(
    step: &Value,
    leg: &Leg,
    name: &str,
    input_name: &str,
    tree: &mut GitTree,
) -> Result<Option<String>, String> {
    let file = input(step, &format!("{input_name}-file"));
    if let Some(raw) = input(step, input_name) {
        return Ok(file
            .is_none()
            .then(|| declared_value(leg, raw))
            .flatten()
            .and_then(|value| portable::exact_version(&value)));
    }
    let (path, manifest) = match file {
        Some(raw) => match declared_value(leg, raw) {
            Some(path) => (path, false),
            None => return Ok(None),
        },
        None if name == "pnpm" => ("package.json".to_owned(), true),
        None => return Ok(None),
    };
    let Some(Entry::Blob { oid, .. }) = tree.entry(path.trim_start_matches("./")) else {
        return Ok(None);
    };
    let oid = oid.clone();
    tree.ensure_present(std::slice::from_ref(&oid))
        .map_err(|e| e.0)?;
    let bytes = tree.blob_bounded(&oid, MAX_SCANNED).map_err(|e| e.0)?;
    let text = if manifest {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|package| {
                let manager = package["packageManager"].as_str()?.strip_prefix("pnpm@")?;
                Some(manager.split('+').next().unwrap_or(manager).to_owned())
            })
    } else {
        String::from_utf8(bytes.to_vec()).ok()
    };
    Ok(text.and_then(|text| portable::exact_version(&text)))
}

/// The tools a script puts on `PATH` at a version it checks, and whether every
/// folder it adds is one a tool was checked in.
fn added_to_path(script: &str) -> (Vec<(String, String)>, bool) {
    // This is an allowlist of complete scripts, not a shell parser. In
    // particular, never infer from a test merely appearing in shell text.
    let lines: Vec<_> = script.lines().map(str::trim).collect();
    let Some(check) = lines.get(lines.len().saturating_sub(2)) else {
        return (Vec::new(), false);
    };
    let Some(version) = check
        .strip_prefix(r#"test "$("$dir/bin/node" --version)" = v"#)
        .and_then(portable::exact_version)
        .filter(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
    else {
        return (Vec::new(), false);
    };
    let check = format!(r#"test "$("$dir/bin/node" --version)" = v{version}"#);
    let path = r#"printf '%s\n' "$dir/bin" >> "$GITHUB_PATH""#;
    let echo = r#"echo "$dir/bin" >> "$GITHUB_PATH""#;
    if lines
        .last()
        .is_none_or(|line| *line != path && *line != echo)
        || lines[lines.len() - 2] != check
    {
        return (Vec::new(), false);
    }
    let prefix = &lines[..lines.len() - 2];
    let simple = prefix.is_empty() || prefix == ["set -euo pipefail"];
    if !simple && !node_archive_setup(prefix, &version) {
        return (Vec::new(), false);
    }
    (vec![("node".into(), version)], true)
}

/// The checked Node archive setup used in Phoneware CI. Every shell token is
/// fixed except the validated version, release number and checksum.
fn node_archive_setup(lines: &[&str], version: &str) -> bool {
    if lines.len() != 13 {
        return false;
    }
    let dir = format!(r#"dir="$RUNNER_TEMP/node-{version}-linux-x64""#);
    let archive = format!(r#"archive="$dir/node-{version}-linux-x64.tar.gz""#);
    let url_prefix =
        format!("https://github.com/actions/node-versions/releases/download/{version}-");
    let url_suffix = format!("/node-{version}-linux-x64.tar.gz || {{");
    let release = lines[6]
        .strip_prefix(&url_prefix)
        .and_then(|s| s.strip_suffix(&url_suffix));
    let checksum = lines[10]
        .strip_prefix(r#"printf '%s  %s\n' '"#)
        .and_then(|s| s.strip_suffix(r#"' "$archive" | sha256sum --check"#));
    lines[0] == "set -euo pipefail"
        && lines[1] == dir
        && lines[2] == r#"mkdir -m 0700 -- "$dir""#
        && lines[3] == archive
        && lines[4]
            == r#"curl -q --fail --location --proto '=https' --silent --show-error --connect-timeout 10 --max-time 60 \"#
        && lines[5] == r#"--retry 2 --retry-delay 2 --retry-all-errors --output "$archive" \"#
        && release.is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        && lines[7] == "echo '::error::Node download exhausted its retries'"
        && lines[8] == "exit 1"
        && lines[9] == "}"
        && checksum.is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        && lines[11] == r#"tar -xzf "$archive" -C "$dir""#
        && lines[12] == r#"rm "$archive""#
}

/// The versions a script asserts as `(tool, folder, version)`: a `test` or `[`
/// line, whose failure nothing swallows, comparing `FOLDER/TOOL --version` for
/// equality with one exact version.
fn asserted_versions(script: &str) -> Vec<(String, String, String)> {
    let mut found = Vec::new();
    for line in script.lines().map(str::trim) {
        if !(line.starts_with("test ") || line.starts_with("[ ") || line.starts_with("[[ "))
            || ["||", "&&", "!"].iter().any(|op| line.contains(op))
            || !(line.contains(" = ") || line.contains(" == "))
        {
            continue;
        }
        let words: Vec<&str> = line
            .split(|c: char| c.is_whitespace() || "\"'()=[];|<>".contains(c))
            .map(|word| word.trim_start_matches('$'))
            .filter(|word| !word.is_empty())
            .collect();
        // Split on `$(`, so keep the `$` of a variable inside a folder.
        let asked = line
            .split(|c: char| c.is_whitespace() || "\"'()=[];|<>".contains(c))
            .filter(|word| !word.is_empty() && *word != "$")
            .collect::<Vec<_>>()
            .windows(2)
            .find_map(|pair| {
                let (folder, program) = pair[0].rsplit_once('/')?;
                let name = match (program, pair[1]) {
                    ("node" | "pnpm" | "bun", "--version") => program,
                    ("python" | "python3", "--version") => "python",
                    ("go", "version") => "go",
                    _ => return None,
                };
                Some((name.to_owned(), folder.to_owned()))
            });
        let versions: BTreeSet<String> = words
            .iter()
            .filter_map(|word| portable::exact_version(word))
            .collect();
        if let (Some((name, folder)), 1, Some(version)) = (asked, versions.len(), versions.first())
        {
            found.push((name, folder, version.clone()));
        }
    }
    found
}

/// Whether a failing command ends the script of this step.
fn stops_on_failure(workflow: &Workflow, job: &Value, step: &Value, script: &str) -> bool {
    let shell = step["shell"]
        .as_str()
        .or_else(|| job["defaults"]["run"]["shell"].as_str())
        .or_else(|| workflow.root["defaults"]["run"]["shell"].as_str());
    let by_shell = match shell {
        // Only templates known to execute the script count. An arbitrary shell
        // may contain `-e` and still suppress execution (for example `bash -ne`).
        None
        | Some("bash")
        | Some("bash -e {0}")
        | Some("bash --noprofile --norc -e -o pipefail {0}") => true,
        Some("bash {0}") => false,
        Some(_) => return false,
    };
    let by_script = script.lines().map(str::trim).any(|line| {
        line.strip_prefix("set -").is_some_and(|flags| {
            flags
                .split_whitespace()
                .next()
                .is_some_and(|f| f.contains('e'))
        })
    });
    (by_shell || by_script) && !script.lines().any(|line| line.trim().starts_with("set +e"))
}

/// A `timeout-minutes` value of this leg.
fn minutes(value: &Value, leg: &Leg) -> Result<Option<f64>, String> {
    if value.is_null() {
        return Ok(None);
    }
    declared_value(leg, value)
        .and_then(|text| text.trim().parse::<f64>().ok())
        .filter(|minutes| minutes.is_finite() && *minutes > 0.0)
        .map(Some)
        .ok_or_else(|| "a time limit of the job is not known".into())
}

fn within(wall_ns: u64, limit: f64, what: &str) -> Result<(), String> {
    if wall_ns as f64 <= limit * 60.0 * 1e9 / LIMIT_SHARE {
        return Ok(());
    }
    Err(format!(
        "it took more than half of the {what}'s {limit} minute limit"
    ))
}

/// Commands that took `wall_ns` in all leave room under the job's time limit.
pub(super) fn within_job(job: &Value, leg: &Leg, wall_ns: u64) -> Result<(), String> {
    let limit = minutes(&job["timeout-minutes"], leg)?.unwrap_or(DEFAULT_JOB_MINUTES);
    within(wall_ns, limit, "job")
}

/// Command `i`, which took `wall_ns`, leaves room under its step's and job's limits.
pub(super) fn within_limits(job: &Value, leg: &Leg, i: usize, wall_ns: u64) -> Result<(), String> {
    within_job(job, leg, wall_ns)?;
    let (steps, at) = command_step(job, leg, i).ok_or("the command step is not found")?;
    match minutes(&steps[at]["timeout-minutes"], leg)? {
        Some(limit) => within(wall_ns, limit, "step"),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_paths_into_the_checkout_reduce_to_relative_inputs() {
        let reduced = |text: &str| {
            String::from_utf8(checkout_paths_relative(text.as_bytes()).into_owned()).unwrap()
        };
        assert_eq!(
            reduced(
                r#"env NODE_OPTIONS="--require $GITHUB_WORKSPACE/scripts/t.cjs" cat ${GITHUB_WORKSPACE}/.nvmrc"#
            ),
            r#"env NODE_OPTIONS="--require scripts/t.cjs" cat .nvmrc"#
        );
        for kept in [
            r#"test "${GITHUB_WORKSPACE##*/}" = repo"#,
            "basename $GITHUB_WORKSPACE",
            "cat $GITHUB_WORKSPACE/../other",
            "ls $GITHUB_WORKSPACE/",
        ] {
            assert_eq!(reduced(kept), kept);
        }
    }

    #[test]
    fn env_running_a_program_prints_nothing() {
        for quiet in [
            "env -C packages/a node --run test",
            "env NODE_OPTIONS=x -u DEBUG node t.js",
            "set -euo pipefail\nexport MODE=a",
        ] {
            assert!(!prints_environment(quiet), "{quiet}");
        }
        for loud in [
            "env | grep GITHUB_",
            "printenv > seen",
            "env -u DEBUG >seen",
            "export -p",
            "a && env",
        ] {
            assert!(prints_environment(loud), "{loud}");
        }
    }

    #[test]
    fn a_label_is_not_an_install_and_a_later_setup_wins() {
        let leg = leg();
        let tool = |pin: &str| Tool {
            version: vec!["node".into(), "--version".into()],
            expect: "v22.24.0".into(),
            pin: pin.into(),
        };
        let job = |setup: Value| {
            let mut steps = setup.as_array().cloned().unwrap_or_default();
            steps.push(json!({"name": "Test", "run": "node t.js"}));
            json!({"steps": steps})
        };
        let installs = |setup: Value, pin: &str| installs(&job(setup), &leg, 0, "node", &tool(pin));
        let setup = |version: &str| json!({"uses": "actions/setup-node@0123", "with": {"node-version": version}});
        let action = "actions/setup-node";
        assert!(installs(json!([setup("22.24.0")]), action).is_ok());
        // The label names the pin, the action installs another version.
        let labelled = json!({"name": "Node 22.24.0", "uses": "actions/setup-node@0123", "with": {"node-version": "20"}});
        assert!(installs(json!([labelled]), action).is_err());
        assert!(installs(json!([setup("22")]), action).is_err());
        assert!(installs(json!([setup("22.24.0"), setup("20.0.0")]), action).is_err());
        // Setup after the command does not count.
        let mut after = job(json!([]));
        after["steps"]
            .as_array_mut()
            .unwrap()
            .push(setup("22.24.0"));
        assert!(super::installs(&after, &leg, 0, "node", &tool(action)).is_err());
        let unsure = json!({"uses": "actions/setup-node@0123", "if": "env.NEW == '1'", "with": {"node-version": "22.24.0"}});
        assert!(installs(json!([unsure]), action).is_err());

        let script = "curl -o node-v22.24.0.tar.gz https://nodejs.invalid";
        let run = json!({"run": script});
        let pin = script_pin(&job(json!([])), &run, script, &leg).unwrap();
        assert!(installs(json!([run]), &pin).is_ok());
        let comment = json!({"run": "echo 'was 22.24.0'; install node 20"});
        assert!(installs(json!([comment]), &pin).is_err());
        let replaced = json!([{"run": script}, setup("20.0.0")]);
        assert!(installs(replaced, &pin).is_err());
        let matrix = json!({"leg": {"install": {"packages": ["a"]}, "other": "none"}});
        assert!(surely_runs(
            &json!("${{ matrix.leg.install != 'none' }}"),
            &matrix
        ));
        assert!(!surely_runs(&json!("matrix.leg.other != 'none'"), &matrix));
        // One true comparison says nothing about a joined condition.
        for joined in [
            "matrix.leg.install != 'none' && matrix.leg.other == 'required'",
            "matrix.leg.other == 'none' && matrix.leg.other == 'required'",
        ] {
            assert!(!surely_runs(&json!(joined), &matrix), "{joined}");
        }
        // The same script in another folder is another install.
        let moved = json!({"run": script, "working-directory": "tools"});
        assert!(installs(json!([moved]), &pin).is_err());
    }

    #[test]
    fn an_unknown_ci_version_refuses_both_platforms() {
        let installed = Installed {
            tools: BTreeMap::new(),
            unknown: Some("node version is not exact".into()),
        };
        assert!(installed.refusal("node t.js", false).is_some());
        assert!(installed.refusal("node t.js", true).is_some());
    }

    #[test]
    fn installs_are_read_from_steps_that_prove_their_version() {
        let leg = leg();
        let mut tree = GitTree::load(std::path::Path::new(env!("CARGO_MANIFEST_DIR")), "HEAD")
            .expect("the source checkout");
        let mut read = |setup: Value| {
            let mut steps = setup.as_array().cloned().unwrap_or_default();
            steps.push(json!({"name": "Test", "run": "node t.js"}));
            let workflow = Workflow {
                name: String::new(),
                path: ".github/workflows/check.yml".into(),
                root: json!({"jobs": {"unit": {"steps": steps}}}),
            };
            let found = installed(&workflow, "unit", &leg, 0, &mut tree).unwrap();
            let tools: Vec<String> = found
                .tools
                .iter()
                .map(|(name, version)| format!("{name}@{version}"))
                .collect();
            (tools, found.unknown.is_some())
        };
        let checked = json!({"name": "Set up Node", "shell": "bash -e {0}", "run":
            "set -euo pipefail\ntest \"$(\"$dir/bin/node\" --version)\" = v22.24.0\nprintf '%s\\n' \"$dir/bin\" >> \"$GITHUB_PATH\""});
        let check = r#"test "$("$dir/bin/node" --version)" = v22.24.0"#;
        let add = r#"echo "$dir/bin" >> "$GITHUB_PATH""#;
        let pnpm = json!({"uses": "pnpm/action-setup@0123", "with": {"version": "10.25.0"}});
        let node = |found: &str| (vec![found.to_owned()], false);
        assert_eq!(read(json!([checked])), node("node@22.24.0"));
        assert_eq!(
            read(json!([pnpm, checked])),
            (vec!["node@22.24.0".into(), "pnpm@10.25.0".into()], false)
        );
        let unproven = (Vec::new(), true);
        for script in [
            // A comment or a printed line asserts nothing.
            format!("# {check}\n{add}"),
            "echo \"node --version is v22.24.0\" >> \"$GITHUB_PATH\"".to_owned(),
            // A swallowed failure or an inequality asserts nothing.
            format!("{check} || true\n{add}"),
            format!("set +e\n{check}\n{add}"),
            format!("{}\n{add}", check.replace(" = ", " != ")),
            // Checking one binary says nothing about another folder.
            format!("{check}\necho \"$other/bin\" >> \"$GITHUB_PATH\""),
            format!("{check}\n{add}\necho \"$other\" >> \"$GITHUB_PATH\""),
            format!("test \"$(node --version)\" = v22.24.0\n{add}"),
            format!("if false; then\n{check}\nfi\n{add}"),
            format!("cat <<'EOF'\n{check}\nEOF\n{add}"),
            format!("false && {{\n{check}\n}}\n{add}"),
            format!("false && {{ :;\n{check}\n}}\n{add}"),
            format!("false && ( :;\n{check}\n)\n{add}"),
            format!("f() {{\n{check}\n}}\n{add}"),
            format!("while false; do\n{check}\ndone\n{add}"),
            format!("false && \\\n{check}\n{add}"),
            format!("if(false); then\n{check}\nfi\n{add}"),
            format!("{add}\n{check}"),
        ] {
            assert_eq!(read(json!([{"run": script}])), unproven, "{script}");
        }
        let no_errexit = json!({"shell": "bash {0}", "run": format!("{check}\n{add}")});
        assert_eq!(read(json!([no_errexit])), unproven);
        let syntax_only =
            json!({"shell": "bash -ne {0}", "run": format!("set -euo pipefail\n{check}\n{add}")});
        assert_eq!(read(json!([syntax_only])), unproven);
        let phoneware = r#"set -euo pipefail
dir="$RUNNER_TEMP/node-22.24.0-linux-x64"
mkdir -m 0700 -- "$dir"
archive="$dir/node-22.24.0-linux-x64.tar.gz"
curl -q --fail --location --proto '=https' --silent --show-error --connect-timeout 10 --max-time 60 \
  --retry 2 --retry-delay 2 --retry-all-errors --output "$archive" \
  https://github.com/actions/node-versions/releases/download/22.24.0-48338058216/node-22.24.0-linux-x64.tar.gz || {
    echo '::error::Node download exhausted its retries'
    exit 1
  }
printf '%s  %s\n' 'b66ad78c49f585ad681043b560a050821249d567aa3a0af8b38d6b4987677506' "$archive" | sha256sum --check
tar -xzf "$archive" -C "$dir"
rm "$archive"
test "$("$dir/bin/node" --version)" = v22.24.0
printf '%s\n' "$dir/bin" >> "$GITHUB_PATH""#;
        assert_eq!(
            read(json!([{"shell": "bash -e {0}", "run": phoneware}])),
            node("node@22.24.0")
        );
        assert_eq!(
            read(json!([{"shell": "bash -ne {0}", "run": phoneware}])),
            unproven
        );
        let mut unsure = checked.clone();
        unsure["if"] = json!("env.NEW == '1'");
        assert_eq!(read(json!([unsure])), unproven);
        // A later unchecked install of the same tool wins.
        let setup = |version: &str| json!({"uses": "actions/setup-node@0123", "with": {"node-version": version}});
        assert_eq!(read(json!([checked, setup("20")])), unproven);
        assert_eq!(read(json!([checked, setup("20.1.0")])), node("node@20.1.0"));
    }

    #[test]
    fn command_step_refuses_an_ordinary_step_with_the_same_name() {
        let leg = leg();
        let job = json!({"steps": [
            {"name": "Test", "run": "echo setup"},
            {"uses": "actions/setup-node@123", "with": {"node-version": "22.24.0"}},
            {"name": "Test", "run": "node t.js"}
        ]});
        assert!(command_step(&job, &leg, 0).is_none());
    }

    fn leg() -> Leg {
        let workflow = crate::gha::workflow::parse(
            ".github/workflows/check.yml",
            "on: push\njobs:\n  unit:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Test\n        run: node t.js\n",
        )
        .unwrap();
        let entries = model::planning_inventory(
            &workflow,
            "plan",
            &Default::default(),
            None,
            &Default::default(),
            &Default::default(),
        )
        .unwrap();
        entries[0].legs[0].clone()
    }
}

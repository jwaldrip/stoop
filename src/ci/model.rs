//! One inventory for setup and planning. A command key identifies work, not
//! the job that ran it. A job key separately binds the execution contract.
use crate::gha::{
    matrix,
    workflow::{cwd_key, Workflow},
};
use crate::stepkey;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Serialize)]
pub(crate) struct Entry {
    pub id: String,
    pub legs: Vec<Leg>,
    pub reason: Option<String>,
    pub gated: bool,
    #[serde(skip)]
    pub transport: String,
    #[serde(skip)]
    pub matrix: Option<Value>,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Leg {
    pub key: String,
    pub commands: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<String>,
    #[serde(skip)]
    pub digest: Option<String>,
    #[serde(skip)]
    pub platform: Option<String>,
    pub name: String,
    pub dimension: Option<String>,
    #[serde(skip)]
    pub value: Value,
    #[serde(skip)]
    pub runner: String,
    #[serde(skip)]
    pub declared_runner_class: Option<&'static str>,
    #[serde(skip)]
    pub steps: Vec<String>,
    #[serde(skip)]
    pub identities: Vec<Option<String>>,
    #[serde(skip)]
    pub directories: Vec<String>,
    #[serde(skip)]
    pub max_ages: Vec<Option<u64>>,
    #[serde(skip)]
    pub ignores: Vec<Vec<String>>,
    #[serde(skip)]
    pub restore_safe: bool,
    /// What each command runs, for a recorder outside Actions. `None` for a command
    /// that is not a `stoop sh` step.
    #[serde(skip)]
    pub scripts: Vec<Option<Script>>,
}

/// Only the unix recorder and planner read these.
#[derive(Clone, Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Script {
    pub body: String,
    /// The `stoop sh` options of the step's shell.
    pub flags: Vec<String>,
}

pub(crate) fn add_matrix(matrices: &mut BTreeMap<String, Value>, arg: &str) -> Result<(), String> {
    let (id, path) = arg.split_once('=').ok_or("expected --matrix JOB=FILE")?;
    if !valid_id(id) || matrices.contains_key(id) {
        return Err("invalid or duplicate matrix job".into());
    }
    let meta = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect matrix file")?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return Err("invalid matrix file".into());
    }
    let mut value: Value =
        serde_json::from_slice(&std::fs::read(path).map_err(|_| "cannot read matrix file")?)
            .map_err(|_| "invalid matrix JSON")?;
    if value.is_array() {
        value = json!({"include": value});
    }
    matrix::expand(&value)?;
    matrices.insert(id.to_owned(), value);
    Ok(())
}

pub(crate) fn valid_id(id: &str) -> bool {
    id.as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn needs(job: &Value, id: &str) -> bool {
    let matches = |v: &Value| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(id));
    matches(&job["needs"])
        || job["needs"]
            .as_array()
            .is_some_and(|a| a.iter().any(matches))
}

pub(crate) fn add_runner(map: &mut BTreeMap<String, String>, arg: &str) -> Result<(), String> {
    let (label, platform) = arg
        .split_once('=')
        .ok_or("expected --runner LABEL=PLATFORM")?;
    if label.is_empty()
        || !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        || !matches!(platform, "linux/x86_64" | "linux/aarch64")
        || map.contains_key(label)
    {
        return Err("invalid or duplicate runner declaration".into());
    }
    map.insert(label.to_owned(), platform.to_owned());
    Ok(())
}

fn digest(prefix: &str, domain: &[u8], bytes: &[u8]) -> String {
    let mut hash = blake3::Hasher::new();
    hash.update(domain);
    hash.update(bytes);
    format!("{prefix}{}", &hash.finalize().to_hex()[..32])
}

pub(crate) fn leg_digest(value: &Value) -> String {
    // serde_json's default map representation sorts keys recursively.
    // Queue priority never changes the machine, so it never changes the leg.
    let value = unprioritized_value(value);
    digest("l-", b"stoop-ci-leg-v1\0", value.to_string().as_bytes())
}

fn unprioritized_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(crate::report::price::unprioritized(text).to_owned()),
        Value::Array(items) => Value::Array(items.iter().map(unprioritized_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (key.clone(), unprioritized_value(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(crate) fn universe_digest(legs: &[String]) -> String {
    digest("u-", b"stoop-ci-universe-v1\0", legs.join("\n").as_bytes())
}

pub(crate) fn emitted_digest(value: &str) -> String {
    digest("e-", b"", value.as_bytes())
}

fn valid_condition(condition: &str, plan: &str) -> bool {
    let compact: String = condition
        .chars()
        .filter(|c| !c.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect();
    if condition.trim().is_empty()
        || condition.contains("${{")
        || condition.contains("}}")
        || compact.contains(&format!("needs.{}", plan.to_ascii_lowercase()))
        || compact.contains("needs[")
    {
        return false;
    }
    let mut depth = 0i32;
    let mut quoted = false;
    let mut previous_pipe = false;
    for c in condition.chars() {
        match c {
            '\'' => quoted = !quoted,
            '(' if !quoted => depth += 1,
            ')' if !quoted => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            '|' if !quoted && depth == 0 && previous_pipe => return false,
            _ => {}
        }
        previous_pipe = c == '|';
    }
    depth == 0 && !quoted
}

pub(crate) fn gated(job: &Value, plan: &str, id: &str) -> bool {
    let count = match &job["needs"] {
        Value::String(s) => usize::from(s.eq_ignore_ascii_case(plan)),
        Value::Array(a) => a
            .iter()
            .filter(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case(plan)))
            .count(),
        _ => 0,
    };
    if count != 1 {
        return false;
    }
    let Some(expr) = job["if"]
        .as_str()
        .and_then(|s| s.trim().strip_prefix("${{"))
        .and_then(|s| s.trim().strip_suffix("}}"))
        .map(str::trim)
    else {
        return false;
    };
    let Some(head) = expr.strip_prefix("!cancelled() && ") else {
        return false;
    };
    let fixed = format!(
        "(needs.{plan}.result != 'success' || !contains(needs.{plan}.outputs.skip, ',{id},'))"
    );
    let dynamic = format!(
        "needs.{plan}.result == 'success' && !contains(needs.{plan}.outputs.skip, ',{id},')"
    );
    let uses_dynamic = job
        .pointer("/strategy/matrix")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            s.trim() == format!("${{{{ fromJSON(needs.{plan}.outputs.matrix-{id}) }}}}")
        });
    let tail = if uses_dynamic { &dynamic } else { &fixed };
    head == tail
        || head
            .strip_suffix(tail)
            .and_then(|s| s.strip_suffix("&& "))
            .is_some_and(|c| valid_condition(c.trim(), plan))
}

/// Only undo our own exact transport. In particular, never treat arbitrary
/// fromJSON expressions or an arbitrary needs output as a literal universe.
fn universe(job: &Value, plan: &str, id: &str) -> Result<Option<Value>, String> {
    let Some(value) = job.pointer("/strategy/matrix") else {
        return Ok(None);
    };
    if value.is_object() {
        return Ok(Some(value.clone()));
    }
    let prefix = format!(
        "${{{{ fromJSON(needs.{plan}.result == 'success' && needs.{plan}.outputs.matrix-{id} || '"
    );
    let literal = value
        .as_str()
        .and_then(|s| s.strip_prefix(&prefix))
        .and_then(|s| s.strip_suffix("') }}"))
        .ok_or("dynamic matrix needs --matrix JOB=FILE")?;
    let parsed: Value =
        serde_json::from_str(&literal.replace("''", "'")).map_err(|_| "invalid matrix fallback")?;
    if !parsed.is_object() || literal.replace("''", "'").replace('\'', "''") != literal {
        return Err("ambiguous matrix fallback".into());
    }
    Ok(Some(parsed))
}

fn scalar(v: &Value, leg: &Value) -> Result<String, String> {
    match v {
        Value::String(s) => matrix::render(s, leg),
        Value::Bool(_) | Value::Number(_) => Ok(v.to_string()),
        _ => Err("expected a static scalar".into()),
    }
}

fn env(layers: [&Value; 3], leg: &Value) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    for layer in layers {
        let Some(map) = layer.get("env") else {
            continue;
        };
        for (name, value) in map.as_object().ok_or("dynamic environment")? {
            if (name == "STOOP_REPORT" && matches!(value.as_str(), Some("end" | "off")))
                || (name == "STOOP_RELAY" && matches!(value.as_str(), Some("on" | "off")))
                || (name == "STOOP_MATRIX_CONTEXT" && value == "${{ toJSON(matrix) }}")
            {
                continue;
            }
            if !valid_id(name) || name.to_ascii_uppercase().starts_with("STOOP_") {
                return Err("unsupported environment override".into());
            }
            vars.insert(name.clone(), scalar(value, leg)?);
        }
    }
    Ok(vars)
}

pub(super) fn display_name(id: &str, job: &Value, leg: &Value) -> Result<String, String> {
    let name = if let Some(name) = job.get("name") {
        scalar(name, leg)?
    } else if let Some(axes) = leg.as_object().filter(|o| !o.is_empty()) {
        let parts = axes
            .values()
            .map(|v| scalar(v, leg))
            .collect::<Result<Vec<_>, _>>()?;
        format!("{id} ({})", parts.join(", "))
    } else {
        id.to_owned()
    };
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err("invalid job display name".into());
    }
    Ok(name)
}

fn action(steps: &[Value]) -> Option<&Value> {
    steps.iter().find(|s| {
        s["uses"]
            .as_str()
            .is_some_and(|u| u.starts_with("jwaldrip/stoop@"))
    })
}

fn default<'a>(w: &'a Workflow, job: &'a Value, step: &'a Value, name: &str) -> Option<&'a Value> {
    step.get(name)
        .or_else(|| job["defaults"]["run"].get(name))
        .or_else(|| w.root["defaults"]["run"].get(name))
}

// Decode only literal shell words. Globs, substitutions, redirections and
// environment expansion need a real runner; never execute a user script here.
fn literal_run(body: &str) -> Option<(crate::run::Opts, Vec<std::ffi::OsString>)> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for c in body.strip_prefix("stoop run ")?.chars() {
        match (quote, c) {
            (None, ' ' | '\t') => {
                if started {
                    words.push(std::ffi::OsString::from(std::mem::take(&mut word)));
                    started = false;
                }
                continue;
            }
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            (Some('\''), _) => word.push(c),
            (_, '$' | '`' | '\\' | '\n' | '\r' | '\0') => return None,
            (
                None,
                '*' | '?' | '[' | ']' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '~' | '#' | '{'
                | '}',
            ) => return None,
            _ => word.push(c),
        }
        started = true;
    }
    if quote.is_some() {
        return None;
    }
    if started {
        words.push(word.into());
    }
    let (opts, args) = crate::parse(&words).ok()?;
    if args.is_empty() || opts.root.is_some() || opts.store.is_some() || opts.key.is_some() {
        return None;
    }
    Some((opts, args))
}

// GitHub changes to the working directory before invoking a shell. A path
// through a symlink cannot be fingerprinted from its lexical spelling.
fn checkout_cwd(root: &std::path::Path, path: &str) -> Result<String, String> {
    use std::path::{Component, Path};
    let cwd = cwd_key(path)?;
    // The recorder runs inside the step's directory, so resolve from the root.
    let mut prefix = root.to_path_buf();
    for c in Path::new(path).components() {
        match c {
            Component::CurDir => continue,
            Component::Normal(component) => prefix.push(component),
            _ => return Err("non-local working directory".into()),
        }
        let metadata =
            std::fs::symlink_metadata(&prefix).map_err(|_| "working directory unavailable")?;
        if !metadata.is_dir() || metadata.is_symlink() {
            return Err("working directory is not a physical directory".into());
        }
    }
    Ok(cwd)
}

struct InventoryContext<'a> {
    w: &'a Workflow,
    plan: &'a str,
    identity_env: &'a [String],
    supplied: &'a BTreeMap<String, Value>,
    scope: Option<&'a str>,
    optional_matrices: &'a BTreeSet<String>,
    runners: &'a BTreeMap<String, String>,
    neutral: &'a BTreeSet<String>,
    planning: bool,
    /// Where working directories resolve. Empty means the process directory.
    root: &'a std::path::Path,
}

struct JobContext<'a> {
    inventory: &'a InventoryContext<'a>,
    id: &'a str,
    job: &'a Value,
    gated: bool,
    dynamic: bool,
}

/// The name GitHub shows for a run step, as the inventory records commands.
pub(super) fn step_name(step: &Value, leg: &Value) -> Option<String> {
    let body = matrix::render(step["run"].as_str()?, leg).ok()?;
    Some(
        step.get("name")
            .and_then(Value::as_str)
            .and_then(|name| matrix::render(name, leg).ok())
            .unwrap_or_else(|| format!("Run {}", body.lines().next().unwrap_or_default().trim())),
    )
}

/// A step that cannot turn a job whose commands succeeded into a failed one.
pub(super) fn cleanup_only(step: &Value) -> bool {
    step["continue-on-error"] == true || failure_only(step) || cannot_fail(step)
}

/// `program plain-arguments || true` under an explicit bash or sh shell
/// succeeds whatever the program does. Anything the shell would expand, a
/// second statement, or a builtin that ends the shell can still fail the step.
fn cannot_fail(step: &Value) -> bool {
    if !matches!(
        step["shell"].as_str(),
        Some("bash" | "sh" | "bash -e {0}" | "sh -e {0}")
    ) || step.get("working-directory").is_some()
        || step.get("timeout-minutes").is_some()
    {
        return false;
    }
    let Some(command) = step["run"]
        .as_str()
        .and_then(|run| run.trim().strip_suffix(" || true"))
    else {
        return false;
    };
    let plain = |c: char| c.is_ascii_alphanumeric() || " _./-=:@".contains(c);
    let program = command.split_ascii_whitespace().next().unwrap_or_default();
    command.chars().all(plain)
        && !program.is_empty()
        && !program.contains('=')
        && !ENDS_SHELL.contains(&program)
}

/// First words that can fail the step despite `|| true`: builtins that end the
/// shell (POSIX special builtins exit `sh` on error) and reserved words, which
/// turn the line into a syntax error or a compound command.
const ENDS_SHELL: &[&str] = &[
    ".", ":", "break", "builtin", "case", "command", "continue", "coproc", "do", "done", "elif",
    "else", "esac", "eval", "exec", "exit", "export", "fi", "for", "function", "if", "in",
    "logout", "readonly", "return", "select", "set", "shift", "source", "then", "time", "times",
    "trap", "unset", "until", "while",
];

/// A step that runs only when the job has already failed or been cancelled.
pub(super) fn failure_only(step: &Value) -> bool {
    let Some(mut condition) = step["if"].as_str().map(str::trim) else {
        return false;
    };
    if let Some(inner) = condition
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
    {
        condition = inner.trim();
    }
    matches!(
        condition.to_ascii_lowercase().as_str(),
        "failure()" | "cancelled()"
    )
}

fn leg_model(context: &JobContext<'_>, value: Value) -> Result<Leg, String> {
    let w = context.inventory.w;
    let id = context.id;
    let job = context.job;
    let declared = context.inventory.identity_env;
    let dynamic = context.dynamic;
    let scope = context.inventory.scope;
    let runners = context.inventory.runners;
    let steps = job["steps"].as_array().ok_or("no steps")?;
    let installed = action(steps);
    let with = installed.map(|a| &a["with"]);
    let input = with.and_then(|m| m.get("matrix"));
    let dimension = if value == json!({}) {
        if input.is_some() {
            return Err("matrix input on a non-matrix job".into());
        }
        None
    } else {
        match input.and_then(Value::as_str) {
            Some("${{ toJSON(matrix.leg.id) }}")
                if value.pointer("/leg/id").is_some_and(Value::is_string)
                    && value.as_object().is_some_and(|v| v.len() == 1) =>
            {
                Some(matrix::dimension(&value)?)
            }
            Some("${{ toJSON(matrix) }}") => Some(value.to_string()),
            None if input.is_none() && !dynamic => Some(value.to_string()),
            // Setup previews the identity it will insert. Planning must still
            // require an actual producer binding before using that identity.
            None if input.is_none() => Some(matrix::dimension(&value)?),
            _ => return Err("matrix input does not identify the full leg".into()),
        }
    };
    let mut names: BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    if let Some(input) = with.and_then(|m| m.get("identity-env")) {
        names.extend(
            input
                .as_str()
                .ok_or("invalid identity-env")?
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        );
    }
    let name = display_name(id, job, &value)?;
    let runner = if job["runs-on"].is_array() {
        job["runs-on"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| scalar(v, &value))
            .collect::<Result<Vec<_>, _>>()
            .map(|v| json!(v).to_string())?
    } else if let Some(array) = matrix_array(&job["runs-on"], &value) {
        array.to_string()
    } else {
        scalar(&job["runs-on"], &value)?
    };
    // Queue priority never changes the machine: a job keeps its key and platform
    // mapping when one event runs it ahead of others.
    let runner = without_priority(runner);
    // A platform mapping selects a compatible execution environment. Price
    // the declaration before replacing it with the platform's standard label.
    let labels = runner_labels(&runner).unwrap_or_default();
    let platform = runner_platform(&labels, runners);
    let declared_runner_class = crate::report::price::classify(&labels, None, false);
    let mut commands = Vec::new();
    let mut unresolved = if context.inventory.planning && dynamic && input.is_none() {
        Some("matrix identity is missing".to_owned())
    } else if platform.is_none() {
        Some("runner platform undeclared".to_owned())
    } else {
        None
    };
    if std::iter::once(job).chain(steps).any(|item| {
        item.get("timeout-minutes").is_some_and(|v| {
            scalar(v, &value)
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .is_none()
        })
    }) {
        unresolved = Some("timeout depends on a runtime expression".into());
    }
    let mut primary = Vec::new();
    let mut identities = Vec::new();
    let mut directories = Vec::new();
    let mut max_ages = Vec::new();
    let mut ignores = Vec::new();
    let mut scripts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut restore_safe = true;
    for step in steps {
        if !primary.is_empty() && cleanup_only(step) {
            restore_safe = false;
            continue;
        }
        if step
            .get("uses")
            .and_then(Value::as_str)
            .is_some_and(|uses| {
                uses.split_once('@').is_none_or(|(name, _)| {
                    let name = name.to_ascii_lowercase();
                    !(matches!(
                        name.as_str(),
                        "actions/checkout" | "jwaldrip/stoop" | "actions/cache/restore"
                    ) || name.starts_with("actions/setup-"))
                })
            })
        {
            // Unknown actions can have post hooks that save workspace paths.
            restore_safe = false;
        }
        let Some(body) = step.get("run") else {
            if !primary.is_empty() {
                restore_safe = false;
            }
            continue;
        };
        let shell = default(w, job, step, "shell")
            .map(|s| scalar(s, &value))
            .transpose()?
            .unwrap_or_default();
        let body = body.as_str().ok_or("invalid run step")?;
        let ordinary = installed.is_some() && !shell.split_ascii_whitespace().any(|s| s == "stoop");
        if ordinary && body != "${{ matrix.leg.run }}" && !body.starts_with("stoop run ") {
            if !primary.is_empty() {
                restore_safe = false;
            }
            continue;
        }
        let body = matrix::render(body, &value)?;
        if step.get("if").is_some() {
            unresolved = Some("conditional Stoop command".into());
            continue;
        }
        if shell
            .split_ascii_whitespace()
            .any(|word| word == "--allow-id-token")
            || body
                .split_ascii_whitespace()
                .any(|word| word == "--allow-id-token")
        {
            unresolved = Some("--allow-id-token command".into());
            continue;
        }
        let invocation = if ordinary {
            if !body.starts_with("stoop run ") {
                if !primary.is_empty() {
                    restore_safe = false;
                }
                continue;
            }
            let Some(parsed) = literal_run(&body) else {
                unresolved = Some("command arguments must be expanded on the runner".to_owned());
                continue;
            };
            Some(parsed)
        } else {
            None
        };
        let wd = default(w, job, step, "working-directory")
            .map(|s| scalar(s, &value))
            .transpose()?
            .unwrap_or_default();
        let cwd = checkout_cwd(context.inventory.root, &wd)?;
        let mut shell_options = None;
        if !ordinary && !shell.is_empty() {
            let words: Vec<_> = shell.split_ascii_whitespace().collect();
            if words.last() != Some(&"{0}")
                || !words.windows(2).any(|pair| pair == ["stoop", "sh"])
                || words.iter().filter(|&&w| w == "{0}").count() != 1
                || words.iter().any(|word| {
                    *word != "{0}"
                        && !word.bytes().all(|b| {
                            b.is_ascii_alphanumeric()
                                || matches!(b, b'_' | b'-' | b'.' | b'/' | b'=')
                        })
                })
            {
                return Err("shell arguments cannot be resolved before launch".into());
            }
            let index = words
                .windows(2)
                .position(|pair| pair == ["stoop", "sh"])
                .unwrap();
            let args: Vec<std::ffi::OsString> = words[index + 2..words.len() - 1]
                .iter()
                .map(|word| std::ffi::OsString::from(*word))
                .collect();
            let supported = words[index + 2..words.len() - 1]
                .iter()
                .filter(|word| word.starts_with("--"))
                .all(|word| {
                    matches!(
                        *word,
                        "--allow-network" | "--ignore" | "--max-age" | "--identity-env"
                    )
                });
            match crate::parse(&args) {
                Ok((opts, rest))
                    if supported
                        && rest.is_empty()
                        && !opts.no_record
                        && !opts.allow_id_token
                        && opts.probes.is_empty() =>
                {
                    shell_options = Some(opts)
                }
                _ if context.inventory.planning => {
                    unresolved.get_or_insert_with(|| {
                        "shell options cannot be evaluated before launch".into()
                    });
                }
                _ => {}
            }
        }
        let mut step_names = names.clone();
        if let Some((opts, _)) = &invocation {
            step_names.extend(opts.identity_env.iter().map(String::as_str));
        }
        let mut opts = shell.split_ascii_whitespace();
        while let Some(option) = opts.next() {
            if option == "--identity-env" {
                step_names.insert(opts.next().ok_or("missing identity-env name")?);
            }
        }
        let vars = env([&w.root, job, step], &value)?;
        if step_names.iter().any(|name| !vars.contains_key(*name)) {
            unresolved =
                Some("identity value is not declared in the workflow environment".to_owned());
            continue;
        }
        let selected = step_names
            .into_iter()
            .map(|s| (s.to_owned(), vars.get(s).cloned()))
            .collect();
        // The same shard identity the step derives when it runs without a matrix.
        let shard = stepkey::shard_matrix(|name| vars.get(name).cloned());
        let identity =
            stepkey::identity_matrix(dimension.as_deref().or(shard.as_deref()), &selected)?;
        let key = if let Some((_, args)) = invocation {
            stepkey::partition_key(
                &crate::run::default_key(&args, &cwd, scope),
                identity.as_deref(),
            )
        } else {
            let key = stepkey::sh_key(body.as_bytes(), &cwd, &[], identity.as_deref());
            match scope {
                Some(scope) => stepkey::scoped(&key, Some(scope)),
                None => key,
            }
        };
        if !seen.insert(key.clone()) {
            return Err("duplicate command identity within job".into());
        }
        let step_name = step
            .get("name")
            .map(|v| scalar(v, &value))
            .transpose()?
            .unwrap_or_else(|| format!("Run {}", body.lines().next().unwrap_or_default().trim()));
        if step_name.is_empty() || primary.contains(&step_name) {
            return Err("ambiguous primary step name".into());
        }
        primary.push(step_name);
        commands.push(key);
        scripts.push((!ordinary && !shell.is_empty()).then(|| {
            let words: Vec<_> = shell.split_ascii_whitespace().collect();
            let start = words
                .windows(2)
                .position(|pair| pair == ["stoop", "sh"])
                .map_or(words.len(), |at| at + 2);
            Script {
                body: body.clone(),
                flags: words[start..words.len().saturating_sub(1).max(start)]
                    .iter()
                    .map(|word| (*word).to_owned())
                    .collect(),
            }
        }));
        identities.push(identity);
        directories.push(cwd);
        max_ages.push(shell_options.as_ref().and_then(|o| o.max_age));
        ignores.push(shell_options.map(|o| o.ignore).unwrap_or_default());
    }
    if commands.is_empty() && unresolved.is_none() {
        unresolved = Some("no Stoop command".into());
    }
    // The universe, dependency gate and presentation labels aren't execution
    // identity. Adding a sibling must not rename existing work.
    let execution: Vec<_> = steps
        .iter()
        .map(|step| {
            step.as_object()
                .into_iter()
                .flatten()
                .filter(|(k, _)| *k != "name")
                .collect::<BTreeMap<_, _>>()
        })
        .collect();
    let contract = (
        &w.root["env"],
        &w.root["defaults"],
        &job["env"],
        &job["defaults"],
        &runner,
        &commands,
        &execution,
        &dimension,
    );
    let mut hash = blake3::Hasher::new();
    hash.update(b"stoop-ci-job-v1\0");
    serde_json::to_writer(&mut hash, &contract).map_err(|_| "cannot encode job contract")?;
    let key = format!("job-{}", &hash.finalize().to_hex()[..32]);
    Ok(Leg {
        key,
        commands,
        unresolved,
        digest: dynamic.then(|| leg_digest(&value)),
        platform: platform.clone(),
        name,
        dimension,
        value,
        runner: match platform.as_deref() {
            Some("linux/x86_64") => "ubuntu-latest".into(),
            Some("linux/aarch64") => "ubuntu-24.04-arm".into(),
            _ => runner,
        },
        declared_runner_class,
        steps: primary,
        identities,
        directories,
        max_ages,
        ignores,
        restore_safe,
        scripts,
    })
}

fn matrix_array<'a>(expression: &Value, leg: &'a Value) -> Option<&'a Value> {
    let text = expression
        .as_str()?
        .trim()
        .strip_prefix("${{")?
        .strip_suffix("}}")?
        .trim();
    let mut parts = text.split('.');
    if parts.next()? != "matrix" {
        return None;
    }
    let mut result = leg;
    let mut count = 0;
    for part in parts {
        if part.is_empty()
            || !part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        {
            return None;
        }
        result = result.get(part)?;
        count += 1;
    }
    (count > 0 && result.is_array()).then_some(result)
}

fn without_priority(runner: String) -> String {
    use crate::report::price::unprioritized;
    match runner_labels(&runner) {
        Some(labels) if runner.starts_with('[') => {
            json!(labels.iter().map(|l| unprioritized(l)).collect::<Vec<_>>()).to_string()
        }
        Some(labels) => unprioritized(&labels[0]).to_owned(),
        None => runner,
    }
}

fn runner_labels(runner: &str) -> Option<Vec<String>> {
    if runner.starts_with('[') {
        serde_json::from_str(runner).ok()
    } else if runner.is_empty() {
        None
    } else {
        Some(vec![runner.to_owned()])
    }
}

fn runner_platform(labels: &[String], declared: &BTreeMap<String, String>) -> Option<String> {
    // Namespace supplies a feature assignment alongside the pool, not a
    // second platform. The pool still needs an explicit declaration. Keep
    // both labels in the job key and in the dynamic matrix receipt.
    if let [a, b] = labels {
        let (pool, feature) = if a.starts_with("namespace-features:") {
            (b, a)
        } else {
            (a, b)
        };
        if let Some(setting) = feature.strip_prefix("namespace-features:") {
            let (key, value) = setting.split_once('=')?;
            let token = |s: &str| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            };
            if !pool.starts_with("nscloud-")
                || !pool.ends_with("-with-features")
                || !token(key)
                || !token(value)
            {
                return None;
            }
            return declared.get(pool).cloned();
        }
    }
    let mut platform: Option<&str> = None;
    for label in labels {
        let p = match label.as_str() {
            "ubuntu-latest" | "ubuntu-22.04" | "ubuntu-24.04" | "ubuntu-26.04" => "linux/x86_64",
            "ubuntu-latest-arm" | "ubuntu-22.04-arm" | "ubuntu-24.04-arm" | "ubuntu-26.04-arm" => {
                "linux/aarch64"
            }
            _ => declared.get(label)?.as_str(),
        };
        if platform.is_some_and(|previous| previous != p) {
            return None;
        }
        platform = Some(p);
    }
    platform.map(str::to_owned)
}

fn read_only(permissions: &Value) -> bool {
    permissions.is_null()
        || permissions == "read-all"
        || permissions.as_object().is_some_and(|map| {
            map.iter()
                .all(|(key, v)| v == "read" || v == "none" || (key == "id-token" && v == "write"))
        })
}

// Only automatically wrap a plain check. An unfamiliar command can still
// use the Action and step reuse, but setup cannot infer its side effects.
fn plain_check(body: &str) -> bool {
    let mut lines = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .peekable();
    lines.peek().is_some()
        && lines.all(|line| {
            if line.contains([';', '&', '|', '`', '>', '<']) || line.contains("$(") {
                return false;
            }
            let mut words = line.split_ascii_whitespace();
            let tool = words.next().unwrap_or_default();
            let mut task = words.next();
            if task == Some("run") {
                task = words.next();
            }
            match tool {
                "cargo" | "go" | "npm" | "pnpm" | "yarn" | "bun" | "make" | "uv" => matches!(
                    task,
                    Some(
                        "test"
                            | "lint"
                            | "typecheck"
                            | "check"
                            | "clippy"
                            | "vet"
                            | "pytest"
                            | "build"
                    )
                ),
                "node" => task == Some("--test"),
                "python" | "python3" => {
                    task == Some("-m") && matches!(words.next(), Some("unittest" | "pytest"))
                }
                "pytest" | "ruff" | "eslint" | "tsc" | "vitest" | "jest" | "test" | "printf" => {
                    true
                }
                _ => false,
            }
        })
}

// Setup expressions may depend on stable job inputs, but never on the event,
// branch, or another job's output. Literal shell text is not interpreted.
fn safe_setup_expression(expr: &str) -> bool {
    let mut chars = expr.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '\'' {
                    if chars.peek() == Some(&'\'') {
                        chars.next();
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return false;
            }
        } else if c.is_ascii_alphabetic() || c == '_' {
            let mut word = String::from(c);
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
            {
                word.push(chars.next().unwrap());
            }
            let word = word.to_ascii_lowercase();
            // A literal array index selects data already covered by the leg
            // digest. Dynamic indexing can introduce another context.
            if word.starts_with("matrix.") {
                while chars.next_if_eq(&'[').is_some() {
                    if !chars.peek().is_some_and(char::is_ascii_digit) {
                        return false;
                    }
                    while chars.next_if(char::is_ascii_digit).is_some() {}
                    if chars.next() != Some(']') {
                        return false;
                    }
                }
            }
            if let Some((root, _)) = word.split_once('.') {
                if root == "github" {
                    if word != "github.token" {
                        return false;
                    }
                } else if !matches!(
                    root,
                    "matrix" | "steps" | "vars" | "secrets" | "env" | "runner" | "job" | "strategy"
                ) {
                    return false;
                }
            } else if !matches!(
                word.as_str(),
                "matrix"
                    | "true"
                    | "false"
                    | "null"
                    | "always"
                    | "success"
                    | "failure"
                    | "cancelled"
                    | "join"
                    | "format"
                    | "contains"
                    | "startswith"
                    | "endswith"
                    | "tojson"
                    | "fromjson"
            ) {
                return false;
            }
        } else if matches!(c, '[' | ']' | '"' | '`') {
            return false;
        }
    }
    true
}

fn managed_setup(step: &Value) -> bool {
    step["uses"]
        .as_str()
        .is_some_and(|uses| uses.starts_with("jwaldrip/stoop@"))
        && step.pointer("/with/shared-passes") == Some(&json!("managed"))
        && step["env"] == json!({"STOOP_SECRET_KEY": "${{ secrets.STOOP_SECRET_KEY }}"})
}

fn valid_setup_action_ref(kind: &str, reference: &str) -> bool {
    (kind == "jwaldrip/stoop" && reference == "v0")
        || (reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit()))
}

// Only `${{` opens an Actions expression. Other braces in shell text,
// including a tool's own templates, are literal.
fn setup_literal_tail(mut text: &str) -> Option<&str> {
    while let Some((_, rest)) = text.split_once("${{") {
        let (expr, tail) = rest.split_once("}}")?;
        if !safe_setup_expression(expr) {
            return None;
        }
        text = tail;
    }
    Some(text)
}

// Conditions are expressions themselves, including on optional setup steps.
fn safe_setup_condition(s: &str) -> bool {
    safe_setup_expression(s) && setup_literal_tail(s).is_some_and(|tail| !tail.contains("}}"))
}

fn setup_value_safe(value: &Value) -> bool {
    match value {
        Value::String(s) => setup_literal_tail(s).is_some(),
        Value::Array(a) => a.iter().all(setup_value_safe),
        Value::Object(m) => m.values().all(setup_value_safe),
        _ => true,
    }
}

// Only prove an inactive setup when its condition is a direct matrix value or
// a simple same-type comparison. Unknown conditions are treated as active.
pub(super) fn setup_condition_false(condition: &Value, leg: &Value) -> bool {
    if condition == false {
        return true;
    }
    let Some(mut expr) = condition.as_str().map(str::trim) else {
        return false;
    };
    if let Some(inner) = expr.strip_prefix("${{").and_then(|s| s.strip_suffix("}}")) {
        expr = inner.trim();
    }
    let (negate, expr) = if let Some(rest) = expr.strip_prefix('!') {
        (true, rest.trim())
    } else {
        (false, expr)
    };
    if expr.contains(['&', '|', '(', ')', '[', ']']) || expr.contains("${{") || expr.contains("}}")
    {
        return false;
    }
    let (path, comparison) = if let Some((left, right)) = expr.split_once(" == ") {
        (left.trim(), Some((false, right.trim())))
    } else if let Some((left, right)) = expr.split_once(" != ") {
        (left.trim(), Some((true, right.trim())))
    } else {
        (expr, None)
    };
    let Some(path) = path.strip_prefix("matrix.") else {
        return false;
    };
    let empty = Value::String(String::new());
    let mut value = leg;
    for part in path.split('.') {
        let Some(object) = value.as_object() else {
            return false;
        };
        let mut matches = object
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(part));
        let Some((_, found)) = matches.next() else {
            value = &empty;
            break;
        };
        if matches.next().is_some() {
            return false;
        }
        value = found;
    }
    if negate && comparison.is_some() {
        return false;
    }
    let result = if let Some((unequal, right)) = comparison {
        let equals =
            if let Some(literal) = right.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
                let Some(actual) = value.as_str() else {
                    return false;
                };
                actual.eq_ignore_ascii_case(&literal.replace("''", "'"))
            } else if right == "true" || right == "false" {
                let Some(actual) = value.as_bool() else {
                    return false;
                };
                actual == (right == "true")
            } else {
                return false;
            };
        equals != unequal
    } else {
        match value {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Number(n) => n.as_f64().is_some_and(|n| n != 0.0),
            Value::String(s) => !s.is_empty(),
            _ => true,
        }
    };
    !(result ^ negate)
}

// A failed token lookup may only affect the Stoop action's read-only lookup
// credential. Do not extend this exception to arbitrary nonblocking steps.
pub(super) fn optional_lookup_step(job: &Value, step: &Value) -> bool {
    let Some(uses) = step["uses"].as_str() else {
        return false;
    };
    let Some(pin) = uses.strip_prefix("actions/create-github-app-token@") else {
        return false;
    };
    let Some(id) = step["id"].as_str().filter(|id| valid_id(id)) else {
        return false;
    };
    if pin.len() != 40
        || !pin.bytes().all(|b| b.is_ascii_hexdigit())
        || step["continue-on-error"] != true
        || step.as_object().is_none_or(|m| {
            m.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "id" | "name" | "if" | "uses" | "with" | "continue-on-error"
                )
            })
        })
        || step["if"]
            .as_str()
            .is_some_and(|s| !safe_setup_condition(s))
    {
        return false;
    }
    let Some(inputs) = step["with"].as_object() else {
        return false;
    };
    if inputs.keys().any(|k| {
        !matches!(
            k.as_str(),
            "app-id" | "private-key" | "owner" | "repositories" | "permission-actions"
        )
    }) || inputs.get("permission-actions") != Some(&json!("read"))
        || inputs.get("owner") != Some(&json!("${{ github.repository_owner }}"))
        || !inputs.contains_key("app-id")
        || !inputs.contains_key("private-key")
        || inputs
            .iter()
            .any(|(k, v)| k != "owner" && !setup_value_safe(v))
    {
        return false;
    }
    let token = format!("${{{{ steps.{id}.outputs.token || github.token }}}}");
    let Some(action) = job["steps"].as_array().and_then(|steps| action(steps)) else {
        return false;
    };
    if action.pointer("/with/github-token") != Some(&json!(token)) {
        return false;
    }
    let rendered = job.to_string().to_ascii_lowercase();
    let token = token.to_ascii_lowercase();
    if rendered.matches(&token).count() != 1 {
        return false;
    }
    let remainder = rendered.replace(&token, "");
    let compact: String = remainder.chars().filter(|c| !c.is_whitespace()).collect();
    !compact.contains("steps.") && !compact.contains("steps[") && !compact.contains("tojson(steps)")
}

fn neutral_steps(
    context: &JobContext<'_>,
    steps: &[Value],
    legs: &mut [Leg],
) -> Result<(), String> {
    let w = context.inventory.w;
    let job = context.job;
    let gated = context.gated;
    let mut checkout = false;
    let mut stoop = false;
    let mut after_command = false;
    for step in steps {
        let fields = step.as_object().ok_or("invalid step")?;
        let optional_lookup = optional_lookup_step(job, step);
        let traced = legs
            .iter()
            .any(|leg| step_name(step, &leg.value).is_some_and(|name| leg.steps.contains(&name)));
        let tolerated =
            optional_lookup || (after_command && !traced && step["continue-on-error"] == true);
        after_command |= traced;
        if fields.keys().any(|k| {
            !matches!(
                k.as_str(),
                "name"
                    | "id"
                    | "run"
                    | "uses"
                    | "with"
                    | "env"
                    | "working-directory"
                    | "shell"
                    | "timeout-minutes"
                    | "if"
            ) && !(k == "continue-on-error" && tolerated)
        }) {
            return Err("conditional or non-blocking step".into());
        }
        let values_safe = if managed_setup(step) {
            fields
                .iter()
                .all(|(key, value)| key == "env" || setup_value_safe(value))
        } else {
            setup_value_safe(step)
        };
        if !optional_lookup
            && (!values_safe
                || step["if"]
                    .as_str()
                    .is_some_and(|s| !safe_setup_condition(s)))
        {
            for leg in legs.iter_mut() {
                if !setup_condition_false(&step["if"], &leg.value) {
                    leg.unresolved
                        .get_or_insert_with(|| "setup depends on run context".into());
                }
            }
        }
        if let Some(uses) = step["uses"].as_str() {
            if step.get("run").is_some() || uses.starts_with("./") || uses.starts_with("docker://")
            {
                return Err("unmodeled setup or external effect".into());
            }
            let (kind, pin) = uses.rsplit_once('@').ok_or("unversioned action")?;
            if !valid_setup_action_ref(kind, pin) {
                return Err("setup must use immutable action pins (or jwaldrip/stoop@v0)".into());
            }
            if kind == "actions/checkout" {
                if !checkout && step.get("if").is_some() {
                    for leg in legs.iter_mut() {
                        leg.unresolved
                            .get_or_insert_with(|| "conditional checkout".into());
                    }
                }
                checkout = true;
            }
            if kind == "jwaldrip/stoop" {
                if !checkout || stoop {
                    return Err("incomplete check setup".into());
                }
                if step.get("env").and_then(Value::as_object).is_some_and(|m| {
                    m.keys().any(|key| {
                        matches!(
                            key.to_ascii_uppercase().as_str(),
                            "STOOP_OFF" | "STOOP_FULL" | "STOOP_SHADOW"
                        )
                    })
                }) {
                    return Err("Stoop mode override is not known to the planner".into());
                }
                if step.get("if").is_some() {
                    for leg in legs.iter_mut() {
                        leg.unresolved
                            .get_or_insert_with(|| "conditional Stoop setup".into());
                    }
                }
                // Every input has a default, `scope` the job ID, so `with` may be absent.
                let empty = serde_json::Map::new();
                let inputs = match step.get("with") {
                    Some(with) => with.as_object().ok_or("unsupported Stoop configuration")?,
                    None => &empty,
                };
                if inputs.keys().any(|k| {
                    !matches!(
                        k.as_str(),
                        "scope"
                            | "matrix"
                            | "identity-env"
                            | "relay"
                            | "lookup-timeout"
                            | "mode"
                            | "relay-retention-days"
                            | "github-token"
                            | "shared-passes"
                    )
                }) || inputs
                    .get("shared-passes")
                    .is_some_and(|v| v != "managed" || !managed_setup(step))
                    || step["with"].get("mode").is_some_and(|m| {
                        if m == "on" || m == "" {
                            return false;
                        }
                        if m != "${{ vars.STOOP_MODE }}" || !context.inventory.planning {
                            return true;
                        }
                        let plan_steps = w.root["jobs"][context.inventory.plan]["steps"].as_array();
                        let matches: Vec<_> = plan_steps
                            .into_iter()
                            .flatten()
                            .filter(|s| s["id"] == "plan")
                            .collect();
                        matches.len() != 1
                            || matches[0].pointer("/env/STOOP_PLANNER_MODE")
                                != Some(&json!("${{ vars.STOOP_MODE }}"))
                    })
                {
                    return Err("unsupported Stoop configuration".into());
                }
                stoop = true;
            }
        } else if step.get("run").is_none() {
            return Err("missing command".into());
        }
    }
    if !checkout || !stoop || (gated && legs.is_empty()) {
        return Err("incomplete check setup".into());
    }
    // A Stoop shell that cannot be resolved is not safe to infer.
    for step in steps.iter().filter(|s| s.get("run").is_some()) {
        if let Some(shell) = default(w, job, step, "shell") {
            for leg in legs.iter_mut() {
                if let Ok(shell) = scalar(shell, &leg.value) {
                    if shell.split_ascii_whitespace().any(|s| s == "stoop") {
                        let words: Vec<_> = shell.split_ascii_whitespace().collect();
                        if words.last() != Some(&"{0}")
                            || !words.windows(2).any(|p| p == ["stoop", "sh"])
                            || words.iter().filter(|&&w| w == "{0}").count() != 1
                            || words.iter().any(|word| {
                                *word != "{0}"
                                    && !word.bytes().all(|b| {
                                        b.is_ascii_alphanumeric()
                                            || matches!(b, b'_' | b'-' | b'.' | b'/' | b'=')
                                    })
                            })
                        {
                            leg.unresolved.get_or_insert_with(|| {
                                "command uses an unsupported shell or options".into()
                            });
                        }
                    }
                } else {
                    leg.unresolved.get_or_insert_with(|| {
                        "command uses an unsupported shell or options".into()
                    });
                }
            }
        }
    }
    Ok(())
}

fn eligible(context: &JobContext<'_>, legs: &mut [Leg]) -> Result<(), String> {
    let w = context.inventory.w;
    let id = context.id;
    let job = context.job;
    let plan = context.inventory.plan;
    let gated = context.gated;
    let planning = context.inventory.planning;
    let neutral = context.inventory.neutral.contains(id);
    let dynamic = context.dynamic;
    if !planning && legs.iter().any(|leg| leg.unresolved.is_some()) {
        return Err("one or more commands require runtime expansion".into());
    }
    if !planning && !gated && (job.get("if").is_some() || job.get("needs").is_some()) {
        return Err("existing condition or dependencies".into());
    }
    if w.root.pointer("/defaults/run/working-directory").is_some() {
        return Err("workflow changes the planner checkout directory".into());
    }
    if job["strategy"]["matrix"].is_string() && !gated && !planning {
        return Err("dynamic matrix inventory only".into());
    }
    if planning && !job["needs"].is_null() {
        let jobs = w.root["jobs"].as_object().ok_or("missing jobs")?;
        let dependencies = match &job["needs"] {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().map(|v| v.as_str().unwrap_or("")).collect(),
            _ => return Err("invalid dependencies".into()),
        };
        if dependencies.iter().any(|dep| !jobs.contains_key(*dep)) {
            return Err("unknown dependency".into());
        }
    }
    if gated {
        let dependencies = match &job["needs"] {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().map(|v| v.as_str().unwrap_or("")).collect(),
            _ => return Err("invalid dependencies".into()),
        };
        let jobs = w.root["jobs"].as_object().ok_or("missing jobs")?;
        if dependencies.iter().any(|dep| !jobs.contains_key(*dep)) {
            return Err("unknown dependency".into());
        }
        for dependent in jobs.values().filter(|j| needs(j, id)) {
            let condition = dependent["if"].as_str().unwrap_or("").trim();
            let condition = condition
                .strip_prefix("${{")
                .map(str::trim_start)
                .unwrap_or(condition);
            if !needs(dependent, plan)
                || !(condition.starts_with("always()") || condition.starts_with("!cancelled()"))
            {
                return Err("dependent does not account for the planner".into());
            }
        }
    } else if !planning
        && w.root["jobs"]
            .as_object()
            .unwrap()
            .values()
            .any(|j| needs(j, id))
    {
        return Err("another job depends on this result".into());
    }
    let on = &w.root["on"];
    let events = match on {
        Value::String(s) => vec![s.as_str()],
        Value::Array(list) => list
            .iter()
            .map(|v| v.as_str().unwrap_or_default())
            .collect(),
        Value::Object(map) => map.keys().map(String::as_str).collect(),
        _ => return Err("unknown workflow trigger".into()),
    };
    if events.is_empty()
        || events.iter().any(|e| {
            !matches!(
                *e,
                "push" | "pull_request" | "merge_group" | "schedule" | "workflow_dispatch"
            )
        })
    {
        return Err("unsupported workflow trigger".into());
    }
    if !read_only(job.get("permissions").unwrap_or(&w.root["permissions"])) {
        return Err("job can write outside the checkout".into());
    }
    if job.as_object().ok_or("invalid job")?.keys().any(|key| {
        !matches!(
            key.as_str(),
            "name"
                | "runs-on"
                | "needs"
                | "if"
                | "permissions"
                | "env"
                | "strategy"
                | "defaults"
                | "steps"
                | "timeout-minutes"
        )
    }) {
        return Err("job has outputs, side effects or unsupported settings".into());
    }
    let steps = job["steps"].as_array().ok_or("no steps")?;
    if !planning
        && std::iter::once(job).chain(steps).any(|s| {
            s.get("timeout-minutes").is_some_and(|v| {
                legs.iter().any(|leg| {
                    scalar(v, &leg.value)
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .is_none()
                })
            })
        })
    {
        return Err("timeout depends on a runtime expression".into());
    }
    if job
        .get("strategy")
        .and_then(Value::as_object)
        .is_some_and(|m| {
            m.iter().any(|(k, v)| match k.as_str() {
                "matrix" => false,
                "fail-fast" => !v.is_boolean(),
                "max-parallel" => v.as_u64().is_none(),
                _ => true,
            })
        })
    {
        return Err("dynamic matrix strategy controls".into());
    }
    let installed = action(steps).is_some();
    if planning
        && dynamic
        && job.pointer("/env/STOOP_MATRIX_CONTEXT") != Some(&json!("${{ toJSON(matrix) }}"))
        && action(steps).and_then(|step| step.pointer("/with/matrix"))
            != Some(&json!("${{ toJSON(matrix) }}"))
    {
        return Err("matrix context binding is missing".into());
    }
    if neutral {
        return neutral_steps(context, steps, legs);
    }
    let (mut checkout, mut stoop, mut runs) = (false, false, 0);
    for step in steps {
        if runs > 0 && cleanup_only(step) {
            continue;
        }
        if step.as_object().ok_or("invalid step")?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "name"
                    | "id"
                    | "run"
                    | "uses"
                    | "with"
                    | "env"
                    | "working-directory"
                    | "shell"
                    | "timeout-minutes"
            )
        }) {
            return Err("conditional or non-blocking step".into());
        }
        if let Some(uses) = step["uses"].as_str() {
            if runs != 0 || step.get("run").is_some() {
                return Err("action after the command".into());
            }
            let (kind, pin) = uses.split_once('@').ok_or("unversioned action")?;
            if (step.get("env").is_some() && !managed_setup(step))
                || !valid_setup_action_ref(kind, pin)
            {
                return Err(
                    "setup must use immutable action pins without environment overrides".into(),
                );
            }
            let inputs = step
                .get("with")
                .map(|v| v.as_object().ok_or("invalid action inputs"))
                .transpose()?;
            match kind {
                "actions/checkout" if !checkout && !stoop => {
                    if inputs.is_some_and(|m| {
                        m.keys()
                            .any(|k| !matches!(k.as_str(), "persist-credentials" | "fetch-depth"))
                    }) {
                        return Err("non-default checkout".into());
                    }
                    if step["with"].to_string().contains("${{") {
                        return Err("dynamic checkout".into());
                    }
                    checkout = true;
                }
                "jwaldrip/stoop" if checkout && !stoop => {
                    let malformed = step.get("with").is_some_and(|with| !with.is_object());
                    if malformed
                        || inputs.is_some_and(|m| {
                            m.keys().any(|k| {
                                !matches!(
                                    k.as_str(),
                                    "scope"
                                        | "matrix"
                                        | "identity-env"
                                        | "relay"
                                        | "lookup-timeout"
                                        | "mode"
                                        | "relay-retention-days"
                                        | "github-token"
                                        | "shared-passes"
                                )
                            }) || m
                                .get("shared-passes")
                                .is_some_and(|v| v != "managed" || !managed_setup(step))
                        })
                    {
                        return Err("unsupported Stoop configuration".into());
                    }
                    if step["with"]
                        .get("mode")
                        .is_some_and(|m| m != "on" && m != "")
                    {
                        return Err("non-default Stoop mode".into());
                    }
                    if gated
                        && job.pointer("/strategy/matrix").is_some()
                        && step["with"].get("matrix").is_none()
                        && job.pointer("/env/STOOP_MATRIX_CONTEXT")
                            != Some(&json!("${{ toJSON(matrix) }}"))
                    {
                        return Err("matrix identity is missing".into());
                    }
                    stoop = true;
                }
                _ => return Err("unmodeled setup or external effect".into()),
            }
        } else {
            let body = step["run"].as_str().ok_or("missing command")?;
            if !checkout || (installed && !stoop) {
                return Err("checkout and setup must precede the command".into());
            }
            let shell = default(w, job, step, "shell").and_then(Value::as_str);
            if installed {
                if !matches!(shell, Some("stoop sh {0}")) {
                    return Err("command uses an unsupported shell or options".into());
                }
            } else if shell.is_some() || runs > 0 {
                return Err("only a single plain check can be wrapped automatically".into());
            }
            if !plain_check(body)
                || legs.iter().any(|leg| {
                    !matrix::render(body, &leg.value).is_ok_and(|script| plain_check(&script))
                })
            {
                return Err("cannot establish a check-only command".into());
            }
            runs += 1;
        }
    }
    if runs == 0 || (gated && !stoop) {
        return Err("incomplete check setup".into());
    }
    if gated && !needs(job, plan) {
        return Err("missing planner dependency".into());
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn environment_leg(
    w: &Workflow,
    args: &super::environment::PlanArgs,
    id: &str,
    value: Value,
    scope: Option<&str>,
) -> Result<(Leg, String), String> {
    let job = w.root["jobs"].get(id).ok_or("missing job")?;
    let dynamic = job
        .pointer("/strategy/matrix")
        .is_some_and(Value::is_string);
    let supplied = BTreeMap::new();
    let optional_matrices = BTreeSet::new();
    let inventory = InventoryContext {
        w,
        plan: &args.plan,
        identity_env: &[],
        supplied: &supplied,
        scope,
        optional_matrices: &optional_matrices,
        runners: &args.runners,
        neutral: &args.neutral,
        planning: true,
        root: &args.root,
    };
    let context = JobContext {
        inventory: &inventory,
        id,
        job,
        gated: gated(job, &args.plan, id),
        dynamic,
    };
    let leg = leg_model(&context, value.clone())?;
    let runner = if job["runs-on"].is_array() {
        job["runs-on"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| scalar(v, &value))
            .collect::<Result<Vec<_>, _>>()
            .map(|v| json!(v).to_string())?
    } else if let Some(array) = matrix_array(&job["runs-on"], &value) {
        array.to_string()
    } else {
        scalar(&job["runs-on"], &value)?
    };
    Ok((leg, without_priority(runner)))
}

pub(crate) fn inventory_with(
    w: &Workflow,
    plan: &str,
    identity_env: &[String],
    supplied: &BTreeMap<String, Value>,
    scope: Option<&str>,
    optional_matrices: &BTreeSet<String>,
) -> Result<Vec<Entry>, String> {
    inventory_impl(&InventoryContext {
        w,
        plan,
        identity_env,
        supplied,
        scope,
        optional_matrices,
        runners: &BTreeMap::new(),
        neutral: &BTreeSet::new(),
        planning: false,
        root: std::path::Path::new(""),
    })
}

pub(crate) fn planning_inventory(
    w: &Workflow,
    plan: &str,
    supplied: &BTreeMap<String, Value>,
    scope: Option<&str>,
    runners: &BTreeMap<String, String>,
    neutral: &BTreeSet<String>,
) -> Result<Vec<Entry>, String> {
    inventory_impl(&InventoryContext {
        w,
        plan,
        identity_env: &[],
        supplied,
        scope,
        optional_matrices: &BTreeSet::new(),
        runners,
        neutral,
        planning: true,
        root: std::path::Path::new(""),
    })
}

fn inventory_impl(context: &InventoryContext<'_>) -> Result<Vec<Entry>, String> {
    let w = context.w;
    let plan = context.plan;
    let identity_env = context.identity_env;
    let supplied = context.supplied;
    let optional_matrices = context.optional_matrices;
    let planning = context.planning;
    if !valid_id(plan) {
        return Err("invalid plan job id".into());
    }
    for name in identity_env {
        stepkey::validate_identity_name(name)?;
    }
    let jobs = w.root["jobs"].as_object().ok_or("missing jobs")?;
    let mut ids = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut keys = BTreeMap::new();
    let mut entries = Vec::new();
    for (id, job) in jobs {
        if !valid_id(id) || !ids.insert(id.to_ascii_lowercase()) {
            return Err("invalid or duplicate job id".into());
        }
        if id == plan {
            continue;
        }
        let gated = gated(job, plan, id);
        if !gated
            && ((!planning && needs(job, plan))
                || job["if"]
                    .as_str()
                    .is_some_and(|s| s.contains(&format!("needs.{plan}.outputs.skip")))
                || job
                    .pointer("/strategy/matrix")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.contains(&format!("needs.{plan}.outputs.matrix-"))))
        {
            return Err(format!("{id}: existing planner gate drifted"));
        }
        let mut entry = Entry {
            id: id.clone(),
            gated,
            transport: if supplied.contains_key(id) {
                "dynamic"
            } else if job.pointer("/strategy/matrix").is_some() {
                "literal"
            } else {
                "fixed"
            }
            .into(),
            legs: Vec::new(),
            reason: None,
            matrix: None,
        };
        let dynamic = supplied.contains_key(id);
        let expected_dynamic = format!("${{{{ fromJSON(needs.{plan}.outputs.matrix-{id}) }}}}");
        if gated
            && !dynamic
            && job.pointer("/strategy/matrix").and_then(Value::as_str)
                == Some(expected_dynamic.as_str())
        {
            return Err(format!("{id}: dynamic matrix needs --matrix JOB=FILE"));
        }
        let job_context = JobContext {
            inventory: context,
            id,
            job,
            gated,
            dynamic,
        };
        let expected_matrix = format!("${{{{ fromJSON(needs.{plan}.outputs.matrix-{id}) }}}}");
        if dynamic
            && ((!planning && gated)
                || !job
                    .pointer("/strategy/matrix")
                    .is_some_and(Value::is_string)
                || (gated
                    && job.pointer("/strategy/matrix").and_then(Value::as_str)
                        != Some(expected_matrix.as_str())))
        {
            return Err(format!("{id}: --matrix requires an ungated dynamic matrix"));
        }
        let matrix = if dynamic {
            Ok(supplied.get(id).cloned())
        } else {
            universe(job, plan, id)
        };
        let result = (|| -> Result<(), String> {
            entry.matrix = matrix?;
            let values = match &entry.matrix {
                None => vec![json!({})],
                Some(m) => {
                    if !dynamic && m.to_string().len() > 16 * 1024 {
                        return Err("matrix exceeds the inline fallback limit".into());
                    }
                    matrix::expand(m)?
                }
            };
            for value in values {
                let leg = match leg_model(&job_context, value.clone()) {
                    Ok(leg) => leg,
                    Err(reason)
                        if reason.contains("duplicate") || reason.contains("ambiguous primary") =>
                    {
                        return Err(reason)
                    }
                    Err(reason) => Leg {
                        key: format!("job-{}", &leg_digest(&value)[2..]),
                        commands: Vec::new(),
                        unresolved: Some(reason),
                        digest: dynamic.then(|| leg_digest(&value)),
                        platform: None,
                        name: display_name(id, job, &value)
                            .unwrap_or_else(|_| format!("{id} ({})", leg_digest(&value))),
                        dimension: None,
                        value,
                        runner: String::new(),
                        declared_runner_class: None,
                        steps: Vec::new(),
                        identities: Vec::new(),
                        directories: Vec::new(),
                        max_ages: Vec::new(),
                        ignores: Vec::new(),
                        restore_safe: false,
                        scripts: Vec::new(),
                    },
                };
                entry.legs.push(leg);
            }
            if let Some(matrix) = &entry.matrix {
                if !planning && !gated && !dynamic && !optional_matrices.contains(id) {
                    return Err("matrix contexts retained; only use --optional-matrix for non-required legs".into());
                }
                if !dynamic
                    && job.get("name").is_none()
                    && matrix.as_object().is_some_and(|axes| {
                        axes.len() != 1
                            || axes.contains_key("include")
                            || axes.contains_key("exclude")
                    })
                {
                    return Err(
                        "multi-axis and include matrices need explicit unique job names".into(),
                    );
                }
            }
            eligible(&job_context, &mut entry.legs)
        })();
        if let Err(reason) = result {
            if reason.contains("duplicate")
                || reason.contains("ambiguous primary")
                || (!planning && gated && !dynamic)
            {
                return Err(format!("{id}: {reason}"));
            }
            entry.reason = Some(reason);
        }
        if entry.reason.is_none() || dynamic {
            for leg in &entry.legs {
                if !names.insert(leg.name.to_ascii_lowercase()) {
                    return Err(format!(
                        "{id}: ambiguous job display name; name each matrix leg"
                    ));
                }
                for command in &leg.commands {
                    if let Some(previous) = keys.insert(command.clone(), id) {
                        return Err(format!("{previous} and {id}: duplicate command key {command}; distinguish the work with --identity-env"));
                    }
                }
            }
        }
        entries.push(entry);
    }
    if supplied
        .keys()
        .any(|id| !jobs.contains_key(id) || id == plan)
    {
        return Err("unknown matrix job".into());
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory(text: &str) -> Result<Vec<Entry>, String> {
        let w = crate::gha::workflow::parse(".github/workflows/test.yml", text).unwrap();
        inventory_with(
            &w,
            "stoop-plan",
            &[],
            &BTreeMap::new(),
            None,
            &BTreeSet::from(["unit".to_owned()]),
        )
    }

    const TEST: &str = "on: push\njobs:\n  unit:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Run\n        run: cargo test\n";

    #[test]
    fn restored_outputs_cannot_be_consumed_after_the_last_traced_step() {
        let source = TEST.replace(
            "      - name: Run\n        run: cargo test",
            "      - uses: jwaldrip/stoop@v0\n        with:\n          scope: unit\n      - name: Run\n        run: cargo test\n        shell: stoop sh {0}",
        );
        let neutral = BTreeSet::from(["unit".to_owned()]);
        for (suffix, safe) in [
            ("", true),
            ("      - run: cat out/file\n", false),
            ("      - uses: actions/upload-artifact@v4\n", false),
            ("      - uses: actions/cache@v4\n", false),
        ] {
            let workflow = crate::gha::workflow::parse(
                ".github/workflows/test.yml",
                &format!("{source}{suffix}"),
            )
            .unwrap();
            let entries = planning_inventory(
                &workflow,
                "planner",
                &BTreeMap::new(),
                None,
                &BTreeMap::new(),
                &neutral,
            )
            .unwrap();
            let entry = entries.iter().find(|entry| entry.id == "unit").unwrap();
            assert_eq!(entry.legs[0].restore_safe, safe, "{suffix}");
        }
        for (action, safe) in [
            ("actions/cache@v4", false),
            ("actions/cache/save@v4", false),
            ("actions/cache/restore@v4", true),
            ("actions/setup-node@v4", true),
            ("swatinem/rust-cache@v2", false),
            ("example/unknown@v1", false),
        ] {
            let text = source.replace(
                "      - name: Run",
                &format!("      - uses: {action}\n      - name: Run"),
            );
            let workflow =
                crate::gha::workflow::parse(".github/workflows/test.yml", &text).unwrap();
            let entries = planning_inventory(
                &workflow,
                "planner",
                &BTreeMap::new(),
                None,
                &BTreeMap::new(),
                &neutral,
            )
            .unwrap();
            let entry = entries.iter().find(|entry| entry.id == "unit").unwrap();
            assert_eq!(entry.legs[0].restore_safe, safe, "{action}");
        }
    }

    #[test]
    fn managed_v0_is_eligible_with_or_without_neutral_setup() {
        let source = TEST.replace(
            "      - name: Run\n        run: cargo test",
            "      - uses: jwaldrip/stoop@v0\n        with:\n          scope: unit\n          shared-passes: managed\n        env:\n          STOOP_SECRET_KEY: ${{ secrets.STOOP_SECRET_KEY }}\n      - name: Run\n        run: cargo test\n        shell: stoop sh {0}",
        );
        let runners = BTreeMap::new();
        let supplied = BTreeMap::new();
        for neutral in [BTreeSet::new(), BTreeSet::from(["unit".to_owned()])] {
            for (text, eligible) in [
                (source.clone(), true),
                (
                    source.replace(
                        "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
                        "actions/checkout@v0",
                    ),
                    false,
                ),
                (
                    source.replace("jwaldrip/stoop@v0", "jwaldrip/stoop@v1"),
                    false,
                ),
                (
                    source.replace("secrets.STOOP_SECRET_KEY", "secrets.OTHER"),
                    false,
                ),
            ] {
                let workflow =
                    crate::gha::workflow::parse(".github/workflows/test.yml", &text).unwrap();
                let entries =
                    planning_inventory(&workflow, "planner", &supplied, None, &runners, &neutral)
                        .unwrap();
                let entry = entries.iter().find(|entry| entry.id == "unit").unwrap();
                assert_eq!(
                    entry.reason.is_none() && entry.legs.iter().all(|leg| leg.unresolved.is_none()),
                    eligible,
                    "{:?}",
                    entry.reason
                );
            }
        }
    }

    #[test]
    fn a_tolerated_step_may_follow_a_command_whose_shell_comes_from_the_matrix() {
        let source = "on: push\njobs:\n  unit:\n    name: ${{ matrix.leg.id }}\n    needs: [planner]\n    if: ${{ !cancelled() && needs.planner.result == 'success' && !contains(needs.planner.outputs.skip, ',unit,') }}\n    runs-on: ubuntu-24.04\n    strategy:\n      matrix: ${{ fromJSON(needs.planner.outputs.matrix-unit) }}\n    defaults:\n      run:\n        shell: ${{ matrix.leg.shell }}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - uses: jwaldrip/stoop@v0\n        with:\n          scope: unit\n          matrix: ${{ toJSON(matrix) }}\n      - name: Run\n        run: ${{ matrix.leg.run }}\n      - name: Report\n        if: always()\n        continue-on-error: true\n        shell: bash\n        run: node report.mjs\n  planner:\n    runs-on: ubuntu-24.04\n    steps: []\n";
        let supplied = BTreeMap::from([(
            "unit".to_owned(),
            json!({"include":[{"leg":{"id":"one","run":"cargo test","shell":"stoop sh {0}"}}]}),
        )]);
        let neutral = BTreeSet::from(["unit".to_owned()]);
        let workflow = crate::gha::workflow::parse(".github/workflows/test.yml", source).unwrap();
        let entries = planning_inventory(
            &workflow,
            "planner",
            &supplied,
            None,
            &BTreeMap::new(),
            &neutral,
        )
        .unwrap();
        let unit = entries.iter().find(|entry| entry.id == "unit").unwrap();
        assert!(unit.reason.is_none(), "{:?}", unit.reason);
        assert!(unit.legs[0].unresolved.is_none());
    }

    /// The planner keeps one job environment per command key, so two jobs may
    /// never share one: a second job's environment would stand in for the first.
    #[test]
    fn jobs_never_share_a_command_key() {
        let twice = "on: push\njobs:\n  unit:\n    runs-on: ubuntu-24.04\n    env: {MODE: a}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Run\n        run: cargo test\n  other:\n    runs-on: ubuntu-24.04\n    env: {MODE: b}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Run\n        run: cargo test\n";
        let refused = inventory(twice).unwrap_err();
        assert!(refused.contains("duplicate command key"), "{refused}");
    }

    #[test]
    fn a_name_is_not_work_and_runner_only_settings_are_not_known_at_setup() {
        let a = inventory(TEST).unwrap();
        let b = inventory(&TEST.replace("name: Run", "name: Verify")).unwrap();
        assert!(a[0].reason.is_none() && b[0].reason.is_none());
        assert_eq!(a[0].legs[0].commands, b[0].legs[0].commands);
        assert_eq!(a[0].legs[0].key, b[0].legs[0].key);
        let c = inventory(&TEST.replace("cargo test", "cargo clippy")).unwrap();
        assert_ne!(a[0].legs[0].key, c[0].legs[0].key);
        for variant in [
            TEST.replace("11bd71901bbe5b1630ceea73d27597364c9af683", "v4"),
            TEST.replace(
                "      - name: Run",
                "        env: {EXTRA: changed}\n      - name: Run",
            ),
            TEST.replace(
                "    steps:",
                "    timeout-minutes: ${{ strategy.job-total }}\n    steps:",
            ),
            TEST.replace(
                "        run: cargo test",
                "        timeout-minutes: ${{ strategy.job-index }}\n        run: cargo test",
            ),
            TEST.replace(
                "        run: cargo test",
                "        shell: stoop sh {0} one\n        run: cargo test",
            ),
        ] {
            assert!(
                inventory(&variant).unwrap()[0].reason.is_some(),
                "{variant}"
            );
        }
        let w = crate::gha::workflow::parse(".github/workflows/test.yml", TEST).unwrap();
        let missing = inventory_with(
            &w,
            "plan",
            &["JAVA_HOME".to_owned()],
            &BTreeMap::new(),
            None,
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(missing[0].legs[0].unresolved.is_some());
        assert!(missing[0].legs[0].commands.is_empty());
    }

    #[test]
    fn a_removed_condition_or_changed_dependency_is_drift() {
        for managed in [
            "    needs: [stoop-plan]\n    if: success()",
            "    if: ${{ !contains(needs.stoop-plan.outputs.skip, ',unit,') }}",
        ] {
            assert!(
                inventory(&TEST.replace("    steps:", &format!("{managed}\n    steps:")))
                    .unwrap_err()
                    .contains("drift")
            );
        }
    }

    #[test]
    fn setup_may_test_a_matrix_list_without_admitting_run_context() {
        assert!(safe_setup_expression("matrix.leg.tools[0] != null"));
        assert!(safe_setup_expression("matrix.leg.tools[12] == 'node'"));
        for expr in [
            "matrix.leg.tools[github.run_number]",
            "matrix.leg.tools[0] && github.ref",
            "matrix.leg.tools[]",
            "matrix.leg.tools[2",
            "github['event']",
            "steps.setup.outputs.files[0]",
        ] {
            assert!(!safe_setup_expression(expr), "{expr}");
        }
    }

    #[test]
    fn tool_templates_are_literal_but_embedded_actions_expressions_are_checked() {
        for text in [
            "docker inspect -f '{{.State.Pid}}' emulator",
            r#"echo '{"a":{"b":1}}'"#,
            "{{.A}} ${{ matrix.leg.id }} {{.B}}",
            r#"{{index . "${{ matrix.leg.id }}"}}"#,
        ] {
            assert!(setup_value_safe(&json!(text)), "{text}");
        }
        for text in [
            "{{.A}} ${{ github.ref }}",
            "${{ github.ref }} {{.A}}",
            "{{index . '${{ needs.build.outputs.ref }}'}}",
            "${{ 'a }} b' }}",
            "${{ format('{{0}}', matrix.leg.id) }}",
            "{{.A}} ${{ matrix.leg.id }",
        ] {
            assert!(!setup_value_safe(&json!(text)), "{text}");
        }
        assert!(!setup_condition_false(
            &json!("${{ matrix.a }} ${{ matrix.b }}"),
            &json!({"a":false, "b":true})
        ));
        let comparison = json!("${{ matrix.leg.kind == '{special}' }}");
        assert!(setup_condition_false(
            &comparison,
            &json!({"leg":{"kind":"normal"}})
        ));
        assert!(!setup_condition_false(
            &comparison,
            &json!({"leg":{"kind":"{special}"}})
        ));
    }

    #[test]
    fn dynamic_legs_keep_individual_reasons_and_context() {
        let text = r#"
on: pull_request
jobs:
  prepare:
    runs-on: ubuntu-latest
    steps:
      - run: echo ready
  planner:
    runs-on: ubuntu-latest
    steps:
      - run: echo ready
  unit:
    name: ${{ matrix.leg.name }}
    needs: [planner, prepare]
    if: ${{ !cancelled() && (needs.prepare.result == 'success') && needs.planner.result == 'success' && !contains(needs.planner.outputs.skip, ',unit,') }}
    strategy:
      matrix: ${{ fromJSON(needs.planner.outputs.matrix-unit) }}
    runs-on: ${{ matrix.leg.runner }}
    timeout-minutes: ${{ matrix.leg.timeout }}
    permissions: {contents: read, id-token: write}
    env:
      STOOP_MATRIX_CONTEXT: ${{ toJSON(matrix) }}
    defaults:
      run:
        shell: ${{ matrix.leg.shell }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: jwaldrip/stoop@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          scope: unit
          matrix: ${{ toJSON(matrix) }}
      - name: Setup
        if: ${{ matrix.leg.setup }}
        shell: bash
        run: echo setup
      - name: Prepare tools
        if: ${{ matrix.leg.tools[0] != null }}
        shell: bash
        env:
          TOOLS: ${{ join(matrix.leg.tools, ' ') }}
        run: echo "$TOOLS"
      - name: Run
        run: ${{ matrix.leg.run }}
  result:
    needs: [planner, unit]
    if: ${{ always() }}
    runs-on: ubuntu-latest
    steps:
      - run: echo done
"#;
        let workflow = crate::gha::workflow::parse(".github/workflows/test.yml", text).unwrap();
        let values = json!({"include":[
            {"leg":{"name":"known","runner":"pool-x","timeout":20,"shell":"ci-sandbox stoop sh {0}","setup":true,"run":"cargo test"}},
            {"leg":{"name":"unknown","runner":"other","timeout":20,"shell":"ci-sandbox stoop sh {0}","setup":false,"run":"cargo check"}},
            {"leg":{"name":"expanded","runner":"pool-x","timeout":20,"shell":"bash","setup":true,"run":"stoop run -- cargo test $FLAGS"}},
            {"leg":{"name":"timeout","runner":"pool-x","timeout":"invalid","shell":"ci-sandbox stoop sh {0}","setup":false,"run":"cargo lint"}},
            {"leg":{"name":"inactive","runner":"pool-x","timeout":20,"shell":"ci-sandbox stoop sh {0}","setup":false,"run":"cargo clippy"}},
            {"leg":{"name":"bad shell","runner":"pool-x","timeout":20,"shell":"bad; stoop sh {0}","setup":false,"run":"cargo build"}}
        ]});
        let supplied = BTreeMap::from([("unit".to_owned(), values.clone())]);
        let runners = BTreeMap::from([("pool-x".to_owned(), "linux/x86_64".to_owned())]);
        let neutral = BTreeSet::from(["unit".to_owned()]);
        let entries =
            planning_inventory(&workflow, "planner", &supplied, None, &runners, &neutral).unwrap();
        let unit = entries.iter().find(|entry| entry.id == "unit").unwrap();
        assert!(unit.gated && unit.reason.is_none());
        assert_eq!(unit.transport, "dynamic");
        assert_eq!(unit.legs.len(), 6);
        assert_eq!(unit.legs[0].max_ages, [None]);
        assert_eq!(unit.legs[0].ignores, [Vec::<String>::new()]);
        assert!(
            unit.legs[0].unresolved.is_none(),
            "{:?}",
            unit.legs[0].unresolved
        );
        assert!(unit.legs[5].unresolved.is_some());
        assert_eq!(unit.legs[0].platform.as_deref(), Some("linux/x86_64"));
        assert_eq!(
            unit.legs[0].digest.as_deref(),
            Some(leg_digest(&values["include"][0]).as_str())
        );
        assert_eq!(
            unit.legs[1].unresolved.as_deref(),
            Some("runner platform undeclared")
        );
        assert_eq!(
            unit.legs[2].unresolved.as_deref(),
            Some("command arguments must be expanded on the runner")
        );
        assert_eq!(
            unit.legs[3].unresolved.as_deref(),
            Some("timeout depends on a runtime expression")
        );
        let conditional_primary = text.replace(
            "      - name: Run\n        run:",
            "      - name: Run\n        if: ${{ matrix.leg.setup }}\n        run:",
        );
        let conditional =
            crate::gha::workflow::parse(".github/workflows/test.yml", &conditional_primary)
                .unwrap();
        let conditional_entries =
            planning_inventory(&conditional, "planner", &supplied, None, &runners, &neutral)
                .unwrap();
        assert_eq!(
            conditional_entries
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .legs[0]
                .unresolved
                .as_deref(),
            Some("conditional Stoop command")
        );
        let unpinned = text.replace(
            "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683",
            "actions/checkout@v4",
        );
        let unpinned =
            crate::gha::workflow::parse(".github/workflows/test.yml", &unpinned).unwrap();
        assert!(
            planning_inventory(&unpinned, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_some()
        );
        let pool = "nscloud-ubuntu-24.04-amd64-4x8-with-features";
        let feature = "namespace-features:container.host-pid-namespace=true";
        let mapped = BTreeMap::from([(pool.to_owned(), "linux/x86_64".to_owned())]);
        let mut matrix = values["include"][0].clone();
        matrix["leg"]["runner"] = json!([pool, feature]);
        let mut changed = matrix.clone();
        changed["leg"]["runner"][1] =
            json!("namespace-features:container.host-pid-namespace=false");
        changed["leg"]["name"] = json!("changed");
        let pairs = BTreeMap::from([("unit".to_owned(), json!({"include":[matrix, changed]}))]);
        let jobs =
            planning_inventory(&workflow, "planner", &pairs, None, &mapped, &neutral).unwrap();
        let legs = &jobs.iter().find(|job| job.id == "unit").unwrap().legs;
        assert_eq!(legs.len(), 2);
        for leg in legs {
            assert!(leg.unresolved.is_none(), "{:?}", leg.unresolved);
            assert_eq!(leg.platform.as_deref(), Some("linux/x86_64"));
            assert_eq!(leg.declared_runner_class, Some("namespace-linux-amd64-4x8"));
        }
        assert_ne!(legs[0].key, legs[1].key);
        assert_ne!(legs[0].digest, legs[1].digest);
        // A leg identified by its own id keeps one key whether or not it queues at a priority.
        let by_id = crate::gha::workflow::parse(
            ".github/workflows/test.yml",
            &text.replace(
                "matrix: ${{ toJSON(matrix) }}",
                "matrix: ${{ toJSON(matrix.leg.id) }}",
            ),
        )
        .unwrap();
        let mut plain = values["include"][0].clone();
        plain["leg"]["id"] = json!("known");
        let keyed = |runner: Value, runners: &BTreeMap<String, String>| {
            let mut leg = plain.clone();
            leg["leg"]["runner"] = runner;
            let pairs = BTreeMap::from([("unit".to_owned(), json!({"include":[leg]}))]);
            let jobs =
                planning_inventory(&by_id, "planner", &pairs, None, runners, &neutral).unwrap();
            let leg = &jobs.iter().find(|job| job.id == "unit").unwrap().legs[0];
            assert!(leg.unresolved.is_none(), "{:?}", leg.unresolved);
            (
                leg.key.clone(),
                leg.platform.clone(),
                leg.declared_runner_class,
            )
        };
        assert_eq!(
            keyed(json!([format!("{pool};job.priority=3"), feature]), &mapped),
            keyed(json!([pool, feature]), &mapped)
        );
        assert_eq!(
            keyed(json!("pool-x;job.priority=3"), &runners),
            keyed(json!("pool-x"), &runners)
        );
        let option_values = json!({"include":[
            {"leg":{"name":"options","runner":"pool-x","timeout":20,"shell":"ci-sandbox stoop sh --ignore .cache-file --max-age 2h {0}","setup":false,"run":"cargo test"}}
        ]});
        let option_supplied = BTreeMap::from([("unit".to_owned(), option_values)]);
        let option_entries = planning_inventory(
            &workflow,
            "planner",
            &option_supplied,
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        let option_leg = &option_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap()
            .legs[0];
        assert!(option_leg.unresolved.is_none());
        assert_eq!(option_leg.max_ages, [Some(7200)]);
        assert_eq!(option_leg.ignores, [vec![".cache-file".to_owned()]]);
        let keyed_text = text.replace(
            "          matrix: ${{ toJSON(matrix) }}",
            "          matrix: ${{ toJSON(matrix.leg.id) }}",
        );
        let keyed_workflow =
            crate::gha::workflow::parse(".github/workflows/test.yml", &keyed_text).unwrap();
        let input = |shell: &str| {
            BTreeMap::from([(
                "unit".to_owned(),
                json!({"include":[
                    {"leg":{"id":"one","name":"keyed","runner":"pool-x","timeout":20,"shell":shell,"setup":false,"run":"cargo test"}}
                ]}),
            )])
        };
        let keyed_a = planning_inventory(
            &keyed_workflow,
            "planner",
            &input("stoop sh {0}"),
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        let keyed_b = planning_inventory(
            &keyed_workflow,
            "planner",
            &input("stoop sh --ignore .cache-file --max-age 2h {0}"),
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        assert_eq!(
            keyed_a
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .legs[0]
                .commands,
            keyed_b
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .legs[0]
                .commands,
        );
        for flag in ["--always", "--no-record", "--allow-id-token", "--unknown"] {
            let values = input(&format!("stoop sh {flag} {{0}}"));
            let entries = planning_inventory(
                &keyed_workflow,
                "planner",
                &values,
                None,
                &runners,
                &neutral,
            )
            .unwrap();
            assert!(entries
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .legs[0]
                .unresolved
                .is_some());
        }
        let probe_values = json!({"include":[
            {"leg":{"name":"probe","runner":"pool-x","timeout":20,"shell":"ci-sandbox stoop sh --probe verify {0}","setup":false,"run":"cargo test"}}
        ]});
        let probe_supplied = BTreeMap::from([("unit".to_owned(), probe_values)]);
        let probe_entries = planning_inventory(
            &workflow,
            "planner",
            &probe_supplied,
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        assert!(probe_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap()
            .legs[0]
            .unresolved
            .is_some());
        let ordinary_values = json!({"include":[
            {"leg":{"name":"ordinary","runner":"pool-x","timeout":20,"shell":"bash","setup":false,"run":"stoop run -- cargo test"}}
        ]});
        let ordinary_supplied = BTreeMap::from([("unit".to_owned(), ordinary_values)]);
        let ordinary_entries = planning_inventory(
            &workflow,
            "planner",
            &ordinary_supplied,
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        assert!(ordinary_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap()
            .legs[0]
            .unresolved
            .is_none());
        assert!(planning_inventory(
            &workflow,
            "planner",
            &BTreeMap::new(),
            None,
            &runners,
            &neutral
        )
        .is_err());
        for bare in ["always()", "!cancelled()"] {
            let changed = text.replace("if: ${{ always() }}", &format!("if: '{bare}'"));
            let changed =
                crate::gha::workflow::parse(".github/workflows/test.yml", &changed).unwrap();
            let entries =
                planning_inventory(&changed, "planner", &supplied, None, &runners, &neutral)
                    .unwrap();
            assert!(entries
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_none());
        }
        let implicit = text.replace("if: ${{ always() }}", "if: success()");
        let implicit =
            crate::gha::workflow::parse(".github/workflows/test.yml", &implicit).unwrap();
        let entries =
            planning_inventory(&implicit, "planner", &supplied, None, &runners, &neutral).unwrap();
        assert!(entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap()
            .reason
            .is_some());
        let no_neutral = planning_inventory(
            &workflow,
            "planner",
            &supplied,
            None,
            &runners,
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(no_neutral
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap()
            .reason
            .is_some());
        let bad_context = text.replace(
            "      STOOP_MATRIX_CONTEXT: ${{ toJSON(matrix) }}",
            "      OTHER: ok",
        );
        let bad = crate::gha::workflow::parse(".github/workflows/test.yml", &bad_context).unwrap();
        assert!(
            planning_inventory(&bad, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_none()
        );
        let no_binding = bad_context.replace(
            "matrix: ${{ toJSON(matrix) }}",
            "matrix: ${{ toJSON(matrix.leg.id) }}",
        );
        let no_binding =
            crate::gha::workflow::parse(".github/workflows/test.yml", &no_binding).unwrap();
        assert!(
            planning_inventory(&no_binding, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_some()
        );
        for (setup, refused) in [
            ("docker inspect -f '{{.State.Pid}}' emulator", false),
            ("echo '${{ github.ref }}' '{{.State.Pid}}'", true),
        ] {
            let variant = text.replace("run: echo setup", &format!("run: {setup}"));
            let w = crate::gha::workflow::parse(".github/workflows/test.yml", &variant).unwrap();
            let entries =
                planning_inventory(&w, "planner", &supplied, None, &runners, &neutral).unwrap();
            let unit = entries.iter().find(|entry| entry.id == "unit").unwrap();
            assert_eq!(
                unit.legs[0].unresolved.as_deref(),
                refused.then_some("setup depends on run context")
            );
            assert!(unit.legs[4].unresolved.is_none());
        }
        let extra = text.replace("if: ${{ matrix.leg.setup }}", "if: ${{ always() }} }}");
        let w = crate::gha::workflow::parse(".github/workflows/test.yml", &extra).unwrap();
        let entries =
            planning_inventory(&w, "planner", &supplied, None, &runners, &neutral).unwrap();
        let unit = entries.iter().find(|entry| entry.id == "unit").unwrap();
        assert_eq!(
            unit.legs[0].unresolved.as_deref(),
            Some("setup depends on run context")
        );
        let scoped_setup = text.replace("        shell: bash\n        run: echo setup",
            "        shell: bash\n        env:\n          BASE: ${{ github.ref }}\n        run: echo setup");
        let scoped =
            crate::gha::workflow::parse(".github/workflows/test.yml", &scoped_setup).unwrap();
        let scoped_entries =
            planning_inventory(&scoped, "planner", &supplied, None, &runners, &neutral).unwrap();
        let scoped_unit = scoped_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap();
        assert_eq!(
            scoped_unit.legs[0].unresolved.as_deref(),
            Some("setup depends on run context")
        );
        assert!(scoped_unit.legs[4].unresolved.is_none());
        let optional = text.replace(
            "      - uses: jwaldrip/stoop@",
            "      - id: lookup\n        if: ${{ vars.APP_ID != '' }}\n        continue-on-error: true\n        uses: actions/create-github-app-token@11bd71901bbe5b1630ceea73d27597364c9af683\n        with:\n          app-id: ${{ vars.APP_ID }}\n          private-key: ${{ secrets.APP_KEY }}\n          owner: ${{ github.repository_owner }}\n          repositories: example\n          permission-actions: read\n      - uses: jwaldrip/stoop@")
            .replace("          scope: unit", "          scope: unit\n          github-token: ${{ steps.lookup.outputs.token || github.token }}");
        let optional_workflow =
            crate::gha::workflow::parse(".github/workflows/test.yml", &optional).unwrap();
        let optional_entries = planning_inventory(
            &optional_workflow,
            "planner",
            &supplied,
            None,
            &runners,
            &neutral,
        )
        .unwrap();
        let optional_unit = optional_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap();
        assert!(optional_unit.reason.is_none() && optional_unit.legs[0].unresolved.is_none());
        let malformed = optional.replace(
            "if: ${{ vars.APP_ID != '' }}",
            "if: ${{ vars.APP_ID != '' }} }}",
        );
        let w = crate::gha::workflow::parse(".github/workflows/test.yml", &malformed).unwrap();
        let entries =
            planning_inventory(&w, "planner", &supplied, None, &runners, &neutral).unwrap();
        let unit = entries.iter().find(|entry| entry.id == "unit").unwrap();
        assert_eq!(
            unit.reason.as_deref(),
            Some("conditional or non-blocking step")
        );
        let bad_optional = optional.replace(
            "          permission-actions: read",
            "          permission-actions: write",
        );
        let bad_optional =
            crate::gha::workflow::parse(".github/workflows/test.yml", &bad_optional).unwrap();
        assert!(planning_inventory(
            &bad_optional,
            "planner",
            &supplied,
            None,
            &runners,
            &neutral
        )
        .unwrap()
        .iter()
        .find(|entry| entry.id == "unit")
        .unwrap()
        .reason
        .is_some());
        let escaped_token = optional.replace("        run: echo setup",
            "        env:\n          LEAK: ${{ steps.lookup.outputs.token }}\n        run: echo setup");
        let escaped_token =
            crate::gha::workflow::parse(".github/workflows/test.yml", &escaped_token).unwrap();
        assert!(planning_inventory(
            &escaped_token,
            "planner",
            &supplied,
            None,
            &runners,
            &neutral
        )
        .unwrap()
        .iter()
        .find(|entry| entry.id == "unit")
        .unwrap()
        .reason
        .is_some());
        let nonblocking_check = text.replace(
            "      - name: Run\n",
            "      - name: Run\n        continue-on-error: true\n",
        );
        let nonblocking_check =
            crate::gha::workflow::parse(".github/workflows/test.yml", &nonblocking_check).unwrap();
        assert!(planning_inventory(
            &nonblocking_check,
            "planner",
            &supplied,
            None,
            &runners,
            &neutral
        )
        .unwrap()
        .iter()
        .find(|entry| entry.id == "unit")
        .unwrap()
        .reason
        .is_some());
        let bad_mode = text.replace(
            "          scope: unit",
            "          scope: unit\n          mode: ${{ vars.STOOP_MODE }}",
        );
        let bound_mode = bad_mode.replace(
            "  planner:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ready",
            "  planner:\n    runs-on: ubuntu-latest\n    steps:\n      - id: plan\n        env:\n          STOOP_PLANNER_MODE: ${{ vars.STOOP_MODE }}\n        run: echo ready",
        );
        let bound = crate::gha::workflow::parse(".github/workflows/test.yml", &bound_mode).unwrap();
        let bound_entries =
            planning_inventory(&bound, "planner", &supplied, None, &runners, &neutral).unwrap();
        let bound_unit = bound_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap();
        assert!(
            bound_unit.gated
                && bound_unit.reason.is_none()
                && bound_unit.legs[0].unresolved.is_none()
        );
        let shadow = bound_mode.replace(
            "if: ${{ !cancelled() && (needs.prepare.result == 'success') && needs.planner.result == 'success' && !contains(needs.planner.outputs.skip, ',unit,') }}",
            "if: ${{ needs.prepare.result == 'success' }}",
        ).replace(
            "${{ fromJSON(needs.planner.outputs.matrix-unit) }}",
            "${{ fromJSON(needs.prepare.outputs.matrix) }}",
        );
        let shadow = crate::gha::workflow::parse(".github/workflows/test.yml", &shadow).unwrap();
        let shadow_entries =
            planning_inventory(&shadow, "planner", &supplied, None, &runners, &neutral).unwrap();
        let shadow_unit = shadow_entries
            .iter()
            .find(|entry| entry.id == "unit")
            .unwrap();
        assert!(
            !shadow_unit.gated
                && shadow_unit.reason.is_none()
                && shadow_unit.legs[0].unresolved.is_none()
        );
        let bad_mode =
            crate::gha::workflow::parse(".github/workflows/test.yml", &bad_mode).unwrap();
        assert!(
            planning_inventory(&bad_mode, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_some()
        );
        let action_override = text.replace(
            "      - uses: jwaldrip/stoop@11bd71901bbe5b1630ceea73d27597364c9af683",
            "      - uses: jwaldrip/stoop@11bd71901bbe5b1630ceea73d27597364c9af683\n        env: { STOOP_FULL: '1' }",
        );
        let action_override =
            crate::gha::workflow::parse(".github/workflows/test.yml", &action_override).unwrap();
        assert!(planning_inventory(
            &action_override,
            "planner",
            &supplied,
            None,
            &runners,
            &neutral
        )
        .unwrap()
        .iter()
        .find(|entry| entry.id == "unit")
        .unwrap()
        .reason
        .is_some());
        let off_mode = text.replace(
            "          scope: unit",
            "          scope: unit\n          mode: off",
        );
        let off_mode =
            crate::gha::workflow::parse(".github/workflows/test.yml", &off_mode).unwrap();
        assert!(
            planning_inventory(&off_mode, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .is_some()
        );
        let unsafe_setup = text.replace(
            "if: ${{ matrix.leg.setup }}",
            "if: ${{ github.ref == 'refs/heads/main' }}",
        );
        let bad = crate::gha::workflow::parse(".github/workflows/test.yml", &unsafe_setup).unwrap();
        assert_eq!(
            planning_inventory(&bad, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .legs[0]
                .unresolved
                .as_deref(),
            Some("setup depends on run context")
        );
        let bad_dependent = text.replace("needs: [planner, unit]", "needs: [unit]");
        let bad =
            crate::gha::workflow::parse(".github/workflows/test.yml", &bad_dependent).unwrap();
        assert_eq!(
            planning_inventory(&bad, "planner", &supplied, None, &runners, &neutral)
                .unwrap()
                .iter()
                .find(|entry| entry.id == "unit")
                .unwrap()
                .reason
                .as_deref(),
            Some("dependent does not account for the planner")
        );
    }

    #[test]
    fn gates_reject_condition_bypasses_and_wrong_transport() {
        let gate = "${{ !cancelled() && (needs.plan.result != 'success' || !contains(needs.plan.outputs.skip, ',unit,')) }}";
        let mut job = json!({"needs":["plan","prepare"],"if":gate});
        assert!(gated(&job, "plan", "unit"));
        job["if"] = json!("${{ !cancelled() && true || false && (needs.plan.result != 'success' || !contains(needs.plan.outputs.skip, ',unit,')) }}");
        assert!(!gated(&job, "plan", "unit"));
        job["if"] = json!(gate);
        job["strategy"] = json!({"matrix":"${{ fromJSON(needs.plan.outputs.matrix-unit) }}"});
        assert!(!gated(&job, "plan", "unit"));
    }

    #[test]
    fn feature_metadata_cannot_declare_a_runner_or_hide_an_unknown_label() {
        let pool = "nscloud-ubuntu-24.04-amd64-4x8-with-features";
        let feature = "namespace-features:container.host-pid-namespace=true";
        let mut mappings = BTreeMap::new();
        let pair = [feature.to_owned(), pool.to_owned()];
        assert!(runner_platform(&pair, &mappings).is_none());
        for label in [pool, "pool-x", "nscloud-ubuntu-24.04-amd64-4x8"] {
            add_runner(&mut mappings, &format!("{label}=linux/x86_64")).unwrap();
        }
        assert_eq!(
            runner_platform(&pair, &mappings).as_deref(),
            Some("linux/x86_64")
        );
        for labels in [
            vec![feature],
            vec!["ubuntu-latest", feature],
            vec!["pool-x", feature],
            vec!["nscloud-ubuntu-24.04-amd64-4x8", feature],
            vec![pool, "namespace-features:"],
            vec![pool, "namespace-features:x="],
            vec![pool, "namespace-features:=true"],
            vec![pool, "namespace-features:x=y=z"],
            vec![pool, "namespace-features:x=bad value"],
            vec![pool, feature, "other"],
        ] {
            let labels = labels.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(runner_platform(&labels, &mappings).is_none(), "{labels:?}");
        }
    }

    #[test]
    fn canonical_digests_and_runner_validation_are_stable() {
        assert_eq!(
            leg_digest(&json!({"z": 1, "a":{"z":2,"a":3}})),
            leg_digest(&json!({"a":{"a":3,"z":2},"z":1}))
        );
        assert_ne!(leg_digest(&json!({"x":1})), leg_digest(&json!({"x":2})));
        // A merge group that queues its legs first runs the same legs.
        assert_eq!(
            leg_digest(&json!({"leg":{"runner":["pool;job.priority=3", "feature"]}})),
            leg_digest(&json!({"leg":{"runner":["pool", "feature"]}}))
        );
        let mut runners = BTreeMap::new();
        assert!(add_runner(&mut runners, "pool.x=linux/aarch64").is_ok());
        assert!(add_runner(&mut runners, "pool.x=linux/aarch64").is_err());
        assert!(add_runner(&mut runners, "pool other=linux/aarch64").is_err());
        let labels = runner_labels(r#"["pool.x","ubuntu-24.04-arm"]"#).unwrap();
        assert_eq!(
            runner_platform(&labels, &runners).as_deref(),
            Some("linux/aarch64")
        );
        let labels = runner_labels(r#"["pool.x","ubuntu-latest"]"#).unwrap();
        assert!(runner_platform(&labels, &runners).is_none());
        assert!(setup_condition_false(
            &json!("${{ matrix.enabled }}"),
            &json!({"enabled": false})
        ));
        assert!(setup_condition_false(
            &json!("${{ matrix.environment.optional }}"),
            &json!({"other": true})
        ));
        assert!(!setup_condition_false(
            &json!("${{ matrix.enabled }}"),
            &json!({"enabled": "false"})
        ));
        assert!(setup_condition_false(
            &json!("${{ matrix.kind != 'none' }}"),
            &json!({"kind":"NONE"})
        ));
        assert!(!setup_condition_false(
            &json!("${{ matrix.enabled && github.ref == 'main' }}"),
            &json!({"enabled": false})
        ));
        assert_eq!(
            matrix_array(
                &json!("${{ matrix.platform.labels }}"),
                &json!({"platform":{"labels":["pool.x"]}})
            ),
            Some(&json!(["pool.x"]))
        );
    }

    #[test]
    fn ordinary_cli_keys_are_only_derived_for_literal_words() {
        let (_, argv) =
            literal_run("stoop run --probe 'git ls-files' -- env FOO='two words' cargo test")
                .unwrap();
        assert_eq!(argv, ["env", "FOO=two words", "cargo", "test"]);
        for script in [
            "stoop run -- cat *.rs",
            "stoop run -- cat \"$GITHUB_WORKSPACE/input\"",
            "stoop run -- cat x; echo untracked",
        ] {
            assert!(literal_run(script).is_none());
        }
    }
}

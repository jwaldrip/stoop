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
    pub matrix: Option<Value>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Leg {
    pub key: String,
    pub commands: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unresolved: Option<String>,
    pub name: String,
    pub dimension: Option<String>,
    #[serde(skip)]
    pub value: Value,
    #[serde(skip)]
    pub runner: String,
    #[serde(skip)]
    pub steps: Vec<String>,
    #[serde(skip)]
    pub identities: Vec<Option<String>>,
    #[serde(skip)]
    pub directories: Vec<String>,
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

fn gate(job: &Value, plan: &str, id: &str) -> bool {
    let expected = format!("${{{{ !cancelled() && (needs.{plan}.result != 'success' || !contains(needs.{plan}.outputs.skip, ',{id},')) }}}}");
    job["needs"] == json!([plan]) && job["if"] == expected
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

fn display_name(id: &str, job: &Value, leg: &Value) -> Result<String, String> {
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
fn checkout_cwd(path: &str) -> Result<String, String> {
    use std::path::{Component, Path, PathBuf};
    let cwd = cwd_key(path)?;
    let mut prefix = PathBuf::new();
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

fn leg_model(
    w: &Workflow,
    id: &str,
    job: &Value,
    value: Value,
    declared: &[String],
    dynamic: bool,
    scope: Option<&str>,
) -> Result<Leg, String> {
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
        Some(match input.and_then(Value::as_str) {
            Some("${{ toJSON(matrix.leg.id) }}")
                if value.pointer("/leg/id").is_some_and(Value::is_string)
                    && value.as_object().is_some_and(|v| v.len() == 1) =>
            {
                matrix::dimension(&value)?
            }
            Some("${{ toJSON(matrix) }}") => value.to_string(),
            None if input.is_none() && !dynamic => value.to_string(),
            None if input.is_none() => matrix::dimension(&value)?,
            _ => return Err("matrix input does not identify the full leg".into()),
        })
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
    let runner =
        if job["runs-on"] == "${{ matrix.leg.runner }}" && value["leg"]["runner"].is_array() {
            value["leg"]["runner"].to_string()
        } else {
            scalar(&job["runs-on"], &value)?
        };
    let mut commands = Vec::new();
    let mut unresolved = None;
    let mut primary = Vec::new();
    let mut identities = Vec::new();
    let mut directories = Vec::new();
    let mut seen = BTreeSet::new();
    for step in steps {
        let Some(body) = step.get("run") else {
            continue;
        };
        let shell = default(w, job, step, "shell")
            .map(|s| scalar(s, &value))
            .transpose()?
            .unwrap_or_default();
        let body = body.as_str().ok_or("invalid run step")?;
        let ordinary = installed.is_some() && !shell.split_ascii_whitespace().any(|s| s == "stoop");
        if ordinary && body != "${{ matrix.leg.run }}" && !body.starts_with("stoop run ") {
            continue;
        }
        let body = matrix::render(body, &value)?;
        let invocation = if ordinary {
            if !body.starts_with("stoop run ") {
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
        let cwd = checkout_cwd(&wd)?;
        if !ordinary && !shell.is_empty() {
            let words: Vec<_> = shell.split_ascii_whitespace().collect();
            if words.last() != Some(&"{0}")
                || !words.windows(2).any(|pair| pair == ["stoop", "sh"])
                || words.iter().filter(|&&w| w == "{0}").count() != 1
            {
                return Err("shell arguments cannot be resolved before launch".into());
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
        let identity = stepkey::identity_matrix(dimension.as_deref(), &selected)?;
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
        identities.push(identity);
        directories.push(cwd);
    }
    if commands.is_empty() && unresolved.is_none() {
        return Err("no Stoop command".into());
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
        name,
        dimension,
        value,
        runner,
        steps: primary,
        identities,
        directories,
    })
}

fn read_only(permissions: &Value) -> bool {
    permissions.is_null()
        || permissions == "read-all"
        || permissions
            .as_object()
            .is_some_and(|map| map.values().all(|v| v == "read" || v == "none"))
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

fn eligible(
    w: &Workflow,
    id: &str,
    job: &Value,
    plan: &str,
    gated: bool,
    legs: &[Leg],
) -> Result<(), String> {
    if legs.iter().any(|l| l.unresolved.is_some()) {
        return Err("one or more commands require runtime expansion".into());
    }
    if !gated && (job.get("if").is_some() || job.get("needs").is_some()) {
        return Err("existing condition or dependencies".into());
    }
    if w.root.pointer("/defaults/run/working-directory").is_some() {
        return Err("workflow changes the planner checkout directory".into());
    }
    if job["strategy"]["matrix"].is_string() && !gated {
        return Err("dynamic matrix inventory only".into());
    }
    if w.root["jobs"]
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
    if legs.iter().any(|leg| {
        !matches!(
            leg.runner.as_str(),
            "ubuntu-latest"
                | "ubuntu-22.04"
                | "ubuntu-24.04"
                | "ubuntu-26.04"
                | "ubuntu-22.04-arm"
                | "ubuntu-24.04-arm"
        )
    }) {
        return Err("runner cannot be validated before allocation".into());
    }
    let steps = job["steps"].as_array().ok_or("no steps")?;
    if std::iter::once(job).chain(steps).any(|s| {
        s.get("timeout-minutes")
            .is_some_and(|v| v.as_u64().is_none())
    }) {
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
    let (mut checkout, mut stoop, mut runs) = (false, false, 0);
    for step in steps {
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
            if step.get("env").is_some()
                || pin.len() != 40
                || !pin.bytes().all(|b| b.is_ascii_hexdigit())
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
                    if inputs.is_none_or(|m| {
                        !m.contains_key("scope")
                            || m.keys().any(|k| {
                                !matches!(
                                    k.as_str(),
                                    "scope"
                                        | "matrix"
                                        | "identity-env"
                                        | "relay"
                                        | "lookup-timeout"
                                        | "mode"
                                        | "relay-retention-days"
                                )
                            })
                    }) {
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

pub(crate) fn inventory_with(
    w: &Workflow,
    plan: &str,
    identity_env: &[String],
    supplied: &BTreeMap<String, Value>,
    scope: Option<&str>,
    optional_matrices: &BTreeSet<String>,
) -> Result<Vec<Entry>, String> {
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
        let gated = gate(job, plan, id);
        if !gated
            && (needs(job, plan)
                || job["if"]
                    .as_str()
                    .is_some_and(|s| s.contains(&format!("needs.{plan}.outputs.")))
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
            legs: Vec::new(),
            reason: None,
            matrix: None,
        };
        let dynamic = supplied.contains_key(id);
        if dynamic
            && (gated
                || !job
                    .pointer("/strategy/matrix")
                    .is_some_and(Value::is_string))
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
                let leg = leg_model(w, id, job, value, identity_env, dynamic, scope)?;
                entry.legs.push(leg);
            }
            if let Some(matrix) = &entry.matrix {
                if !gated && !dynamic && !optional_matrices.contains(id) {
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
            eligible(w, id, job, plan, gated, &entry.legs)
        })();
        if let Err(reason) = result {
            if reason.contains("duplicate")
                || reason.contains("ambiguous primary")
                || (gated && !dynamic)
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

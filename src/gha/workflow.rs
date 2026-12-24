use std::path::{Component, Path};

use serde_json::{json, Map, Value};
use yaml_rust2::parser::MarkedEventReceiver;
use yaml_rust2::parser::{Event, EventReceiver, Parser};
use yaml_rust2::scanner::Marker;
use yaml_rust2::{Yaml, YamlLoader};

#[derive(Default)]
struct ScalarCheck(Option<String>);
impl EventReceiver for ScalarCheck {
    fn on_event(&mut self, event: Event) {
        match event {
            Event::Alias(_) => self.0 = Some("YAML aliases are not supported".into()),
            Event::Scalar(value, yaml_rust2::scanner::TScalarStyle::Plain, _, _)
                if ["Null", "NULL"].contains(&value.as_str())
                    || value
                        .strip_prefix('-')
                        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b == b'0')) =>
            {
                self.0 = Some(format!("unsupported ambiguous YAML scalar {value}"));
            }
            _ => {}
        }
    }
}

use super::{context::GhCtx, matrix};
use crate::plan::spec::{Blocker, JobSpec, StepSpec};
use crate::report::price;

#[derive(Clone, Debug)]
pub struct Workflow {
    pub path: String,
    pub name: String,
    pub root: Value,
}

fn convert(y: &Yaml) -> Result<Value, String> {
    match y {
        Yaml::Null => Ok(Value::Null),
        Yaml::Boolean(b) => Ok(json!(b)),
        Yaml::Integer(i) => Ok(json!(i)),
        Yaml::Real(s) => {
            let n: f64 = s.parse().map_err(|_| "invalid YAML number")?;
            serde_json::Number::from_f64(n)
                .map(Value::Number)
                .ok_or_else(|| "non-finite YAML number".into())
        }
        Yaml::String(s) => Ok(json!(s)),
        Yaml::Array(a) => a.iter().map(convert).collect(),
        Yaml::Hash(h) => {
            let mut m = Map::new();
            for (k, v) in h {
                let Yaml::String(k) = k else {
                    return Err("non-string YAML key".into());
                };
                if m.insert(k.clone(), convert(v)?).is_some() {
                    return Err("duplicate YAML key".into());
                }
            }
            Ok(Value::Object(m))
        }
        _ => Err("unsupported YAML value or alias".into()),
    }
}

pub(crate) fn parse_document(text: &str) -> Result<Value, String> {
    let mut check = ScalarCheck::default();
    Parser::new_from_str(text)
        .load(&mut check, true)
        .map_err(|e| e.to_string())?;
    if let Some(error) = check.0 {
        return Err(error);
    }
    let docs = YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    if docs.len() != 1 {
        return Err("YAML must contain one document".into());
    }
    convert(&docs[0])
}
/// Parse with the same rules as the planner and retain source lines for each node.
pub(crate) fn parse_marked(
    text: &str,
) -> Result<(Value, std::collections::HashMap<Vec<String>, usize>), String> {
    let value = parse_document(text)?;
    #[derive(Default)]
    struct Marks {
        lines: std::collections::HashMap<Vec<String>, usize>,
        stack: Vec<Frame>,
    }
    enum Frame {
        Map {
            path: Vec<String>,
            key: Option<String>,
        },
        Seq {
            path: Vec<String>,
            next: usize,
        },
    }
    impl Marks {
        fn child(&mut self) -> Vec<String> {
            match self.stack.last_mut() {
                Some(Frame::Map { path, key, .. }) => {
                    let mut child = path.clone();
                    child.push(key.take().unwrap_or_default());
                    child
                }
                Some(Frame::Seq { path, next }) => {
                    let mut child = path.clone();
                    child.push(next.to_string());
                    *next += 1;
                    child
                }
                None => Vec::new(),
            }
        }
    }
    impl MarkedEventReceiver for Marks {
        fn on_event(&mut self, event: Event, mark: Marker) {
            match event {
                Event::Scalar(value, ..)
                    if matches!(self.stack.last(), Some(Frame::Map { key: None, .. })) =>
                {
                    if let Some(Frame::Map { path, key }) = self.stack.last_mut() {
                        let mut child = path.clone();
                        child.push(value.clone());
                        self.lines.insert(child, mark.line());
                        *key = Some(value);
                    }
                }
                Event::Scalar(..) | Event::Alias(..) => {
                    let path = self.child();
                    self.lines.entry(path).or_insert(mark.line());
                }
                Event::MappingStart(..) => {
                    let path = self.child();
                    self.lines.entry(path.clone()).or_insert(mark.line());
                    self.stack.push(Frame::Map { path, key: None });
                }
                Event::SequenceStart(..) => {
                    let path = self.child();
                    self.lines.entry(path.clone()).or_insert(mark.line());
                    self.stack.push(Frame::Seq { path, next: 0 });
                }
                Event::MappingEnd | Event::SequenceEnd => {
                    self.stack.pop();
                }
                _ => {}
            }
        }
    }
    let mut marks = Marks::default();
    Parser::new_from_str(text)
        .load(&mut marks, true)
        .map_err(|e| e.to_string())?;
    Ok((value, marks.lines))
}

pub fn parse(path: &str, text: &str) -> Result<Workflow, String> {
    let root = parse_document(text)?;
    let obj = root.as_object().ok_or("workflow must be an object")?;
    let name = match obj.get("name") {
        None => path.to_string(),
        Some(Value::String(s)) if !s.contains("${{") => s.clone(),
        _ => return Err("workflow name is not static".into()),
    };
    if !obj.get("jobs").is_some_and(Value::is_object) {
        return Err("workflow jobs must be an object".into());
    }
    Ok(Workflow {
        path: path.into(),
        name,
        root,
    })
}

fn object<'a>(v: Option<&'a Value>, label: &str) -> Result<&'a Map<String, Value>, String> {
    match v {
        Some(Value::Object(m)) => Ok(m),
        None => Ok(empty()),
        _ => Err(format!("{label} must be an object")),
    }
}
fn empty() -> &'static Map<String, Value> {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    &EMPTY
}
fn static_value(v: &Value) -> Result<Value, String> {
    match v {
        Value::String(s) if s.contains("${{") => Err("expression in keyed field".into()),
        Value::Array(a) => Ok(Value::Array(
            a.iter().map(static_value).collect::<Result<_, _>>()?,
        )),
        Value::Object(o) => Ok(Value::Object(
            o.iter()
                .map(|(k, v)| {
                    if k.contains("${{") {
                        return Err("expression in keyed field".into());
                    }
                    Ok((k.clone(), static_value(v)?))
                })
                .collect::<Result<_, String>>()?,
        )),
        _ => Ok(v.clone()),
    }
}
fn env(v: Option<&Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (k, v) in object(v, "env")? {
        if k.contains("${{") {
            return Err("expression in environment key".into());
        }
        if k == "STOOP_ENV_COUNT_ALL" {
            let valid = match v {
                Value::Null => true,
                Value::String(value) => matches!(value.as_str(), "" | "0" | "1"),
                Value::Number(value) => matches!(value.as_i64(), Some(0 | 1)),
                _ => false,
            };
            if !valid {
                return Err("STOOP_ENV_COUNT_ALL must be a static 0 or 1".into());
            }
            out.insert(k.clone(), v.clone());
        } else if k == "STOOP_ENABLE_CI_ENV" || k == "STOOP_ENV" {
            // Both whole-family and single-name opt-ins change the proof a step needs.
            match v {
                Value::String(value) if !value.contains("${{") => {}
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
                _ => return Err(format!("{k} must be a static scalar")),
            }
            out.insert(k.clone(), v.clone());
        } else if !k.starts_with("STOOP_") {
            out.insert(k.clone(), static_value(v)?);
        }
    }
    Ok(out)
}

fn stoop_settings(
    layers: &[Option<&Value>],
    enforce_no_record: bool,
) -> Result<Option<u64>, String> {
    let mut effective = Map::new();
    for layer in layers {
        for (k, v) in object(*layer, "env")? {
            if [
                "STOOP_FULL",
                "STOOP_OFF",
                "STOOP_SHADOW",
                "STOOP_NO_RECORD",
                "STOOP_MAX_AGE",
            ]
            .contains(&k.as_str())
            {
                effective.insert(k.clone(), v.clone());
            }
        }
    }
    for name in ["STOOP_FULL", "STOOP_OFF", "STOOP_SHADOW", "STOOP_NO_RECORD"] {
        if name == "STOOP_NO_RECORD" && !enforce_no_record {
            continue;
        }
        if let Some(v) = effective.get(name) {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                _ => return Err(format!("{name} is not a scalar")),
            };
            if s.contains("${{") {
                return Err(format!("{name} is an expression"));
            }
            let lower = s.trim().to_ascii_lowercase();
            if !["", "0", "false", "no", "off"].contains(&lower.as_str()) {
                return Err(format!("{name} is enabled"));
            }
        }
    }
    match effective.get("STOOP_MAX_AGE") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = match v {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => return Err("STOOP_MAX_AGE is not a duration".into()),
            };
            if s.contains("${{") {
                return Err("STOOP_MAX_AGE is an expression".into());
            }
            if s.trim().is_empty() {
                return Ok(None);
            }
            crate::run::parse_age(&s)
                .map(Some)
                .map_err(|e| format!("STOOP_MAX_AGE: {e}"))
        }
    }
}

/// The option variables a step inherits, merged as the runner merges `env:` layers: a later layer
/// replaces an earlier one. They steer the same runs as the flags `shell` reads, so the planner
/// refuses what it cannot model, as it does for the flag, and returns the ignore patterns.
/// `STOOP_MAX_AGE` is read by `stoop_settings`.
fn option_env(layers: &[Option<&Value>]) -> Result<Vec<String>, String> {
    let mut effective = Map::new();
    for layer in layers {
        for (k, v) in object(*layer, "env")? {
            if k != "STOOP_MAX_AGE" && crate::envopts::option_variable(k) {
                effective.insert(k.clone(), v.clone());
            }
        }
    }
    let mut ignore = Vec::new();
    for (name, value) in &effective {
        let text = match value {
            Value::String(s) => s.clone(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            Value::Null => String::new(),
            _ => return Err(format!("{name} is not a scalar")),
        };
        if text.contains("${{") {
            return Err(format!("{name} is an expression"));
        }
        match name.as_str() {
            "STOOP_PROBE" | "STOOP_ROOT" | "STOOP_ENV_MENTION_IGNORE"
                if !text.trim().is_empty() =>
            {
                return Err(format!("{name} is not plannable"));
            }
            "STOOP_ALLOW_ID_TOKEN" if crate::run::switch_text(&text) => {
                return Err(format!("{name} is not plannable"));
            }
            "STOOP_IGNORE" => {
                for line in text
                    .split('\n')
                    .map(|line| line.strip_suffix('\r').unwrap_or(line))
                {
                    if line.is_empty() {
                        continue;
                    }
                    if line.contains(['\'', '"', '$', '`', '\\']) {
                        return Err("invalid STOOP_IGNORE value".into());
                    }
                    ignore.push(line.to_string());
                }
            }
            _ => {}
        }
    }
    Ok(ignore)
}

/// Validate context references without evaluating workflow expressions.
/// A workflow-level STOOP setting must evaluate alike in each job.
fn validate_stoop_expression(text: &str, reject_environment_context: bool) -> Result<(), String> {
    const SAFE_GITHUB: &[&str] = &[
        "event_name",
        "ref",
        "ref_name",
        "ref_type",
        "base_ref",
        "head_ref",
        "sha",
        "repository",
        "event",
        "run_id",
        "run_attempt",
        "workflow",
        "workflow_ref",
    ];
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(start) = text[offset..].find("${{") {
        let mut i = offset + start + 3;
        let mut closed = false;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                i += 1;
                let mut terminated = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if bytes.get(i + 1) == Some(&b'\'') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        terminated = true;
                        break;
                    }
                    i += 1;
                }
                if !terminated {
                    return Err("unterminated string in STOOP expression".into());
                }
                continue;
            }
            if bytes[i..].starts_with(b"}}") {
                offset = i + 2;
                closed = true;
                break;
            }
            if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
                let begin = i;
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1;
                }
                let ident = &text[begin..i];
                if reject_environment_context
                    && (ident.eq_ignore_ascii_case("vars") || ident.eq_ignore_ascii_case("secrets"))
                {
                    return Err(
                        "plan job environment can change vars or secrets used by STOOP settings"
                            .into(),
                    );
                }
                if ident.eq_ignore_ascii_case("github") {
                    let mut j = i;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) != Some(&b'.') {
                        return Err("STOOP expression uses an unknown github context".into());
                    }
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    let property = j;
                    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_')
                    {
                        j += 1;
                    }
                    if !SAFE_GITHUB
                        .iter()
                        .any(|safe| text[property..j].eq_ignore_ascii_case(safe))
                    {
                        return Err("STOOP expression uses an unknown github property".into());
                    }
                    i = j;
                }
                continue;
            }
            i += 1;
        }
        if !closed {
            return Err("unterminated STOOP expression".into());
        }
    }
    Ok(())
}

pub fn validate_plan_environment(w: &Workflow, plan_job: &str) -> Result<(), String> {
    if w.root["jobs"]
        .get(plan_job)
        .and_then(Value::as_object)
        .is_none_or(|job| !job.contains_key("environment"))
    {
        return Ok(());
    }
    fn scan(value: &Value) -> Result<(), String> {
        match value {
            Value::Object(map) => {
                for (name, value) in map {
                    if name.starts_with("STOOP_") {
                        if let Some(text) = value.as_str().filter(|s| s.contains("${{")) {
                            validate_stoop_expression(text, true)
                                .map_err(|e| format!("{name}: {e}"))?;
                        }
                    }
                    scan(value)?;
                }
            }
            Value::Array(items) => {
                for item in items {
                    scan(item)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    scan(&w.root)
}

fn static_workflow_settings(w: &Workflow) -> Result<Value, String> {
    let mut settings = Map::new();
    for (name, value) in object(w.root.get("env"), "workflow env")? {
        if name.starts_with("STOOP_") {
            if let Some(text) = value.as_str().filter(|s| s.contains("${{")) {
                validate_stoop_expression(text, false).map_err(|e| format!("{name}: {e}"))?;
            }
        }
        if [
            "STOOP_FULL",
            "STOOP_OFF",
            "STOOP_SHADOW",
            "STOOP_NO_RECORD",
            "STOOP_MAX_AGE",
        ]
        .contains(&name.as_str())
            && !value.as_str().is_some_and(|s| s.contains("${{"))
        {
            settings.insert(name.clone(), value.clone());
        }
    }
    Ok(Value::Object(settings))
}

fn plan_job_override(w: &Workflow, plan_job: &str) -> Result<Option<String>, String> {
    let Some(job) = w.root["jobs"].get(plan_job) else {
        return Ok(None);
    };
    let job = job.as_object().ok_or("plan job must be an object")?;
    let mut envs = vec![
        job.get("env"),
        job.get("container").and_then(|c| c.get("env")),
    ];
    if let Some(steps) = job.get("steps") {
        for step in steps.as_array().ok_or("plan job steps must be an array")? {
            envs.push(
                step.as_object()
                    .ok_or("plan step must be an object")?
                    .get("env"),
            );
        }
    }
    for layer in envs {
        let map = object(layer, "plan job env")?;
        for name in [
            "STOOP_FULL",
            "STOOP_OFF",
            "STOOP_SHADOW",
            "STOOP_NO_RECORD",
            "STOOP_MAX_AGE",
            "STOOP_STRICT_ACTIONS",
        ] {
            if map.contains_key(name) {
                return Ok(Some(format!("plan job overrides {name}")));
            }
        }
    }
    Ok(None)
}
fn run_defaults(v: Option<&Value>) -> Result<Map<String, Value>, String> {
    let outer = object(v, "defaults")?;
    if outer.keys().any(|k| k != "run") {
        return Err("unknown defaults field".into());
    }
    let run = object(outer.get("run"), "defaults.run")?;
    if run.keys().any(|k| k != "shell" && k != "working-directory") {
        return Err("unknown defaults.run field".into());
    }
    let mut out = Map::new();
    for (k, v) in run {
        out.insert(k.clone(), static_value(v)?);
    }
    Ok(out)
}
fn string<'a>(v: Option<&'a Value>, label: &str) -> Result<Option<&'a str>, String> {
    v.map(|v| {
        v.as_str()
            .ok_or_else(|| format!("{label} must be a string"))
    })
    .transpose()
}
pub(crate) fn cwd_key(s: &str) -> Result<String, String> {
    let mut parts = Vec::new();
    for c in Path::new(s).components() {
        match c {
            Component::CurDir => {}
            Component::Normal(p) => parts.push(p.to_str().ok_or("invalid working-directory")?),
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err("working-directory escapes workspace".into());
                }
            }
            _ => return Err("absolute working-directory".into()),
        }
    }
    Ok(parts.join("/").replace('%', "%25"))
}
fn shell(s: &str) -> Result<(Option<u64>, Vec<String>), String> {
    let words: Vec<_> = s.split_whitespace().collect();
    if words.len() < 3 || words[0] != "stoop" || words[1] != "sh" || words.last() != Some(&"{0}") {
        return Err("run step is not using stoop sh {0}".into());
    }
    let mut age = None;
    let mut ignore = Vec::new();
    let mut i = 2;
    while i + 1 < words.len() {
        let opt = words[i];
        match opt {
            "--probe" | "--root" | "--allow-id-token" | "--no-record" | "--env-mention-ignore" => {
                return Err(format!("{opt} is not plannable"))
            }
            "--sync-write" | "--quiet" | "--allow-network" | "--enable-ci-env" => i += 1,
            "--ignore" | "--ignore-env" | "--env" | "--max-age" | "--sync" | "--store"
            | "--key" => {
                if i + 2 >= words.len() || words[i + 1].contains(['\'', '"', '$', '`', '\\']) {
                    return Err(format!("invalid {opt} value"));
                }
                if opt == "--max-age" {
                    age = Some(crate::run::parse_age(words[i + 1])?);
                }
                if opt == "--ignore" {
                    ignore.push(words[i + 1].to_string());
                }
                i += 2;
            }
            _ => return Err(format!("unknown shell option {opt}")),
        }
    }
    Ok((age, ignore))
}
fn action_class(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    if n == "actions/checkout" {
        return Some("checkout");
    }
    if [
        "actions/cache",
        "actions/cache/restore",
        "actions/cache/save",
        "swatinem/rust-cache",
    ]
    .contains(&n.as_str())
    {
        return Some("cache");
    }
    if [
        "actions/setup-node",
        "actions/setup-python",
        "actions/setup-go",
        "actions/setup-java",
        "actions/setup-dotnet",
        "ruby/setup-ruby",
        "dtolnay/rust-toolchain",
        "actions-rust-lang/setup-rust-toolchain",
        "oven-sh/setup-bun",
        "pnpm/action-setup",
        "denoland/setup-deno",
        "erlef/setup-beam",
        "jdx/mise-action",
    ]
    .contains(&n.as_str())
    {
        return Some("setup");
    }
    None
}

fn ignore_path_reason(root: &str, target: Option<&str>) -> Option<&'static str> {
    let paths = std::iter::once(root).chain(target);
    if paths.clone().any(|path| !path.is_ascii()) {
        return Some("non-ASCII path");
    }
    if paths.clone().any(|path| path.contains('$')) {
        return Some("expression or variable");
    }
    if paths
        .clone()
        .any(|path| path.contains(['*', '?', '[', ']', '{', '}']))
    {
        return Some("glob");
    }
    if paths
        .clone()
        .any(|path| path.starts_with('/') || path.contains(['\\', ':', '~']))
    {
        return Some("home, absolute or drive path");
    }
    let mut components = paths
        .flat_map(|path| path.split('/'))
        .filter(|part| !part.is_empty() && *part != ".");
    let Some(first) = components.next() else {
        return Some("workspace root");
    };
    if first == ".." || components.any(|part| part == "..") {
        return Some("parent path");
    }
    if first
        .trim_end_matches(['.', ' '])
        .eq_ignore_ascii_case(".stoopignore")
    {
        return Some(".stoopignore itself");
    }
    None
}

fn ignore_disjoint(name: &str, with: &Map<String, Value>) -> Result<(), String> {
    fn refusal(name: &str, input: &str, reason: &str) -> String {
        format!("{name} {input} may restore .stoopignore ({reason})")
    }

    fn input<'a>(
        name: &str,
        with: &'a Map<String, Value>,
        field: &str,
    ) -> Result<Option<&'a str>, String> {
        match with.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => Ok(Some(value)),
            _ => Err(refusal(name, field, "not a string")),
        }
    }

    fn check(name: &str, field: &str, root: &str, target: Option<&str>) -> Result<(), String> {
        match ignore_path_reason(root, target) {
            Some(reason) => Err(refusal(name, field, reason)),
            None => Ok(()),
        }
    }

    fn workspaces(name: &str, field: &str, value: &str) -> Result<(), String> {
        for line in value.split('\n') {
            let mut parts = line.split("->");
            let root = parts.next().unwrap().trim();
            let target = parts.next().map(str::trim).unwrap_or("target");
            if parts.next().is_some() {
                return Err(refusal(name, field, "ambiguous workspace mapping"));
            }
            let root = if root.is_empty() { "." } else { root };
            check(name, field, root, Some(target))?;
        }
        Ok(())
    }

    fn directories(name: &str, with: &Map<String, Value>) -> Result<(), String> {
        if let Some(value) = input(name, with, "cache-directories")? {
            for path in value.split_whitespace() {
                check(name, "cache-directories", path, None)?;
            }
        }
        Ok(())
    }

    if [
        "actions/cache",
        "actions/cache/restore",
        "actions/cache/save",
    ]
    .iter()
    .any(|action| name.eq_ignore_ascii_case(action))
    {
        if let Some(value) = input(name, with, "path")? {
            for path in value.lines().map(str::trim).filter(|path| !path.is_empty()) {
                if let Some(rest) = path.strip_prefix('!') {
                    if rest.trim().starts_with('!') {
                        return Err(refusal(name, "path", "ambiguous negation"));
                    }
                    continue;
                }
                check(name, "path", path, None)?;
            }
        }
    } else if name.eq_ignore_ascii_case("swatinem/rust-cache") {
        workspaces(
            name,
            "workspaces",
            input(name, with, "workspaces")?.unwrap_or("."),
        )?;
        directories(name, with)?;
    } else if name.eq_ignore_ascii_case("actions-rust-lang/setup-rust-toolchain") {
        for field in ["cache-workspaces", "rust-src-dir"] {
            workspaces(name, field, input(name, with, field)?.unwrap_or("."))?;
        }
        directories(name, with)?;
    } else if name.eq_ignore_ascii_case("actions/setup-java") {
        if let Some(path) = input(name, with, "settings-path")? {
            check(name, "settings-path", path, None)?;
        }
    }
    Ok(())
}

fn check_setup(name: &str, fields: &Map<String, Value>) -> Result<(), String> {
    let n = name.to_ascii_lowercase();
    if n == "jdx/mise-action" || n == "pnpm/action-setup" {
        return Err(format!("{name} reads repository configuration"));
    }
    for field in [
        "node-version-file",
        "python-version-file",
        "go-version-file",
        "java-version-file",
        "jdk-file",
        "jdkfile",
        "global-json-file",
        "bun-version-file",
        "deno-version-file",
        "version-file",
        "package_json_file",
    ] {
        if fields.contains_key(field) {
            return Err(format!("{name} reads repository file via {field}"));
        }
    }
    let required = match n.as_str() {
        "actions/setup-python" => Some("python-version"),
        "ruby/setup-ruby" => Some("ruby-version"),
        "actions/setup-dotnet" => Some("dotnet-version"),
        "oven-sh/setup-bun" => Some("bun-version"),
        "actions-rust-lang/setup-rust-toolchain" => Some("toolchain"),
        _ => None,
    };
    if let Some(field) = required {
        match fields.get(field) {
            Some(Value::String(s))
                if !s.is_empty() && !s.eq_ignore_ascii_case("default") && !s.contains("${{") => {}
            _ => return Err(format!("{name} requires explicit {field}")),
        }
    }
    for field in ["bundler-cache", "run_install"] {
        if let Some(v) = fields.get(field) {
            if v != &Value::Bool(false) && v != "false" && v != "" {
                return Err(format!("{name} {field} can run repository code"));
            }
        }
    }
    Ok(())
}
fn action_with(class: &str, name: &str, fields: &Map<String, Value>) -> Result<Value, String> {
    let mut result = Map::new();
    for (k, v) in fields {
        if class == "checkout"
            && (["ref", "repository", "path", "sparse-checkout"].contains(&k.as_str())
                || (["submodules", "lfs"].contains(&k.as_str())
                    && v != &Value::Bool(false)
                    && v != "false")
                || (k == "clean"
                    && !matches!(v, Value::Null)
                    && !v
                        .as_str()
                        .is_some_and(|s| s.is_empty() || s.eq_ignore_ascii_case("true"))
                    && v != &Value::Bool(true)))
        {
            return Err(format!("checkout {k} is not supported"));
        }
        let excluded = match class {
            "checkout" => {
                [
                    "token",
                    "persist-credentials",
                    "fetch-depth",
                    "fetch-tags",
                    "filter",
                    "show-progress",
                    "set-safe-directory",
                    "github-server-url",
                ]
                .contains(&k.as_str())
                    || k.starts_with("ssh-")
            }
            "setup" => ["token", "cache", "cache-dependency-path"].contains(&k.as_str()),
            "cache" if name.eq_ignore_ascii_case("swatinem/rust-cache") => {
                !["workspaces", "cache-directories"].contains(&k.as_str())
            }
            "cache" => k != "path",
            _ => false,
        };
        if !excluded {
            result.insert(k.clone(), static_value(v)?);
        }
    }
    Ok(Value::Object(result))
}
pub fn parse_allow_uses(raw: &str) -> Result<Vec<String>, String> {
    if raw.contains("${{") {
        return Err("STOOP_ALLOW_USES is an expression".into());
    }
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .enumerate()
        .map(|(position, entry)| {
            let (name, reference) = entry
                .rsplit_once('@')
                .map_or((entry, "v1"), |(n, r)| (n, r));
            let parts: Vec<_> = name.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
            if parts.len() != 2
                || crate::gha::resolve::classify(&format!("{}@{reference}", parts.join("/")))
                    .is_err()
            {
                return Err(format!("invalid STOOP_ALLOW_USES entry {}", position + 1));
            }
            Ok(entry.to_string())
        })
        .collect()
}

fn workflow_allow_uses(w: &Workflow, id: &str) -> Result<Vec<String>, String> {
    let workflow = object(w.root.get("env"), "workflow env")?;
    if workflow
        .get("STOOP_ALLOW_USES")
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("${{"))
    {
        return Err("STOOP_ALLOW_USES is an expression".into());
    }
    let job = object(w.root["jobs"].get(id).and_then(|j| j.get("env")), "job env")?;
    match job
        .get("STOOP_ALLOW_USES")
        .or_else(|| workflow.get("STOOP_ALLOW_USES"))
    {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::String(raw)) => parse_allow_uses(raw),
        _ => Err("STOOP_ALLOW_USES must be a string".into()),
    }
}

pub fn job_specs(w: &Workflow, cx: &GhCtx, plan_job: &str) -> Vec<JobSpec> {
    job_specs_with_allow(w, cx, plan_job, &[])
}

pub fn job_specs_with_allow(
    w: &Workflow,
    cx: &GhCtx,
    plan_job: &str,
    allowed: &[String],
) -> Vec<JobSpec> {
    let reason = match plan_job_override(w, plan_job) {
        Ok(reason) => reason,
        Err(error) => Some(error),
    };
    w.root["jobs"]
        .as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .filter(|id| id.as_str() != plan_job)
        .map(|id| {
            let list = workflow_allow_uses(w, id);
            let mut combined = list.clone().unwrap_or_default();
            combined.extend_from_slice(allowed);
            let mut spec = job_spec_with_allow(w, cx, id, None, &combined);
            if let Err(detail) = list {
                spec.key = None;
                spec.blocked = Some(Blocker { step: None, detail });
            }
            if let Some(detail) = &reason {
                spec.key = None;
                spec.blocked = Some(Blocker {
                    step: None,
                    detail: detail.clone(),
                });
            }
            spec
        })
        .collect()
}

pub fn job_spec(w: &Workflow, cx: &GhCtx, job: &str, leg: Option<&str>) -> JobSpec {
    job_spec_with_allow(w, cx, job, leg, &[])
}

pub fn job_spec_with_allow(
    w: &Workflow,
    cx: &GhCtx,
    job: &str,
    leg: Option<&str>,
    allowed: &[String],
) -> JobSpec {
    let mut spec = JobSpec {
        workflow: w.name.clone(),
        path: w.path.clone(),
        job: job.into(),
        leg: None,
        key: None,
        runs_on: Value::Null,
        needs: vec![],
        if_text: None,
        steps: vec![],
        blocked: None,
        actions: vec![],
        images: vec![],
    };
    let result = build(w, cx, job, leg, &mut spec, allowed);
    if let Err((step, detail)) = result {
        spec.blocked = Some(Blocker { step, detail });
    }
    spec
}
fn build(
    w: &Workflow,
    cx: &GhCtx,
    job: &str,
    leg: Option<&str>,
    spec: &mut JobSpec,
    allowed: &[String],
) -> Result<(), (Option<usize>, String)> {
    let mut work = || -> Result<(), String> {
        let j = w.root["jobs"]
            .get(job)
            .and_then(Value::as_object)
            .ok_or("job missing or not an object")?;
        let needs = match j.get("needs") {
            None => vec![],
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_string)
                        .ok_or("needs must contain strings".to_string())
                })
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err("invalid needs".into()),
        };
        spec.needs = needs;
        spec.if_text = j.get("if").map(|v| match v {
            Value::String(s) => s.clone(),
            _ => v.to_string(),
        });
        if let Some(k) = j.keys().find(|k| {
            ![
                "runs-on",
                "env",
                "defaults",
                "steps",
                "container",
                "services",
                "cache-mode",
                "name",
                "permissions",
                "needs",
                "if",
                "concurrency",
                "timeout-minutes",
                "continue-on-error",
                "strategy",
                "uses",
                "outputs",
                "environment",
            ]
            .contains(&k.as_str())
        }) {
            return Err(format!("unsupported job field {k}"));
        }
        if let Some(strategy) = j.get("strategy") {
            if let Some(k) = object(Some(strategy), "strategy")?
                .keys()
                .find(|k| !["matrix", "fail-fast", "max-parallel"].contains(&k.as_str()))
            {
                return Err(format!("unsupported strategy field {k}"));
            }
        }
        let workflow_settings = static_workflow_settings(w)?;
        if let Some(options) = j.get("container").and_then(|c| c.get("options")) {
            match options {
                Value::Null => {}
                Value::String(s) if s.trim().is_empty() => {}
                _ => {
                    return Err(
                        "container options may set environment variables and are not plannable"
                            .into(),
                    )
                }
            }
        }
        // Check role applies after container and job overrides, not to the workflow alone.
        stoop_settings(&[Some(&workflow_settings)], false)?;
        let container_env = j.get("container").and_then(|c| c.get("env"));
        env(container_env)?;
        stoop_settings(
            &[Some(&workflow_settings), container_env, j.get("env")],
            true,
        )?;
        spec.images = images_of(j)?;
        if j.contains_key("uses") {
            return Err("reusable uses is not supported".into());
        }
        if j.get("outputs")
            .is_some_and(|v| !v.is_null() && v.as_object().is_none_or(|m| !m.is_empty()))
        {
            return Err("job outputs are not supported".into());
        }
        if j.contains_key("environment") {
            return Err("job environment is not supported".into());
        }
        matrix::legs(j.get("strategy").unwrap_or(&Value::Null), cx).map_err(|e| e.0)?;
        let leg = match leg {
            Some(raw) => {
                crate::stepkey::canonical_matrix(raw).map_err(|e| format!("matrix: {e}"))?
            }
            None => None,
        };
        if leg.is_some() {
            return Err("matrix leg is not supported".into());
        }
        spec.leg = leg.clone();
        let runs = j.get("runs-on").ok_or("missing runs-on")?;
        spec.runs_on = static_value(runs)?;
        // Queue priority never changes the machine, so it stays out of the key.
        match &mut spec.runs_on {
            Value::String(label) => *label = price::unprioritized(label).to_owned(),
            Value::Array(labels) => {
                for label in labels {
                    if let Value::String(label) = label {
                        *label = price::unprioritized(label).to_owned();
                    }
                }
            }
            _ => {}
        }
        let mut all_env = env(w.root.get("env"))?;
        all_env.extend(env(j.get("env"))?);
        let mut defaults = run_defaults(w.root.get("defaults"))?;
        defaults.extend(run_defaults(j.get("defaults"))?);
        let mut keyed_steps = Vec::new();
        let steps = j
            .get("steps")
            .and_then(Value::as_array)
            .ok_or("steps must be an array")?;
        let mut seen_checkout = false;
        let mut seen_traced = false;
        for (n, step) in steps.iter().enumerate() {
            let idx = n + 1;
            let result = step_key(
                step,
                idx,
                &defaults,
                leg.as_deref(),
                (
                    &[Some(&workflow_settings), container_env, j.get("env")],
                    allowed,
                ),
                seen_traced,
            );
            match result {
                Ok(Some((key, desc))) => {
                    if matches!(&desc, StepSpec::Neutral { what, .. } if action_name(what).is_some_and(|name| name.eq_ignore_ascii_case("actions/checkout")))
                    {
                        if seen_traced {
                            return Err("checkout after traced step".into());
                        }
                        seen_checkout = true;
                    }
                    if matches!(&desc, StepSpec::Traced { .. }) {
                        if !seen_checkout {
                            return Err("traced step requires preceding checkout".into());
                        }
                        seen_traced = true;
                    }
                    if let Some(uses) = step.get("uses").and_then(Value::as_str) {
                        spec.actions.push(uses.to_string());
                    }
                    keyed_steps.push(key);
                    spec.steps.push(desc);
                }
                Ok(None) => {}
                Err(e) => {
                    spec.blocked = Some(Blocker {
                        step: Some(idx),
                        detail: e,
                    });
                    return Ok(());
                }
            }
        }
        if !spec
            .steps
            .iter()
            .any(|s| matches!(s, StepSpec::Traced { .. }))
        {
            return Err("no traced steps".into());
        }
        // A v1 planner assumes CI metadata was considered, and does not inspect a step's
        // environment policy fingerprint. Keep v2 job records out of its namespace.
        let key = json!({"schema": 2, "provider":"github", "workflow":w.name, "job":job, "matrix":leg, "runs_on":spec.runs_on, "container": static_value(j.get("container").unwrap_or(&Value::Null))?, "services": static_value(j.get("services").unwrap_or(&Value::Null))?, "env": all_env, "defaults":defaults, "workflow_cache_mode":static_value(w.root.get("cache-mode").unwrap_or(&Value::Null))?, "cache_mode":static_value(j.get("cache-mode").unwrap_or(&Value::Null))?, "steps":keyed_steps});
        let bytes = serde_json::to_vec(&key).map_err(|e| e.to_string())?;
        spec.key = Some(format!("job-{}", &blake3::hash(&bytes).to_hex()[..32]));
        Ok(())
    };
    work().map_err(|e| (None, e))
}
fn images_of(job: &Map<String, Value>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    if let Some(container) = job.get("container").filter(|v| !v.is_null()) {
        out.push(image_of(container)?);
    }
    for service in object(job.get("services"), "services")?.values() {
        out.push(image_of(service)?);
    }
    Ok(out)
}
fn image_of(v: &Value) -> Result<String, String> {
    let image = match v {
        Value::String(s) => Some(s.as_str()),
        Value::Object(o) => o.get("image").and_then(Value::as_str),
        _ => None,
    };
    image
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| "container or service image is not a static string".into())
}
fn action_name(uses: &str) -> Option<String> {
    let (path, _) = uses.rsplit_once('@')?;
    Some(
        path.split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join("/"),
    )
}
fn step_key(
    step: &Value,
    index: usize,
    defaults: &Map<String, Value>,
    leg: Option<&str>,
    (env_layers, allowed): (&[Option<&Value>], &[String]),
    seen_traced: bool,
) -> Result<Option<(Value, StepSpec)>, String> {
    let s = step.as_object().ok_or("step must be an object")?;
    if let Some(k) = s.keys().find(|k| {
        ![
            "name",
            "id",
            "if",
            "run",
            "uses",
            "shell",
            "working-directory",
            "env",
            "with",
        ]
        .contains(&k.as_str())
    }) {
        return Err(format!("unsupported step field {k}"));
    }
    let cond = match s.get("if") {
        None | Some(Value::Bool(true)) => true,
        Some(Value::Bool(false)) => false,
        _ => return Err("step if is not a YAML boolean".into()),
    };
    if !cond {
        return Ok(None);
    }
    let e = env(s.get("env"))?;
    let raw_env = object(s.get("env"), "step env")?;
    let marker = raw_env.get("STOOP_PLAN") == Some(&Value::String("neutral".into()));
    let mut layers = env_layers.to_vec();
    layers.push(s.get("env"));
    let env_age = stoop_settings(&layers, true)?;
    let run = string(s.get("run"), "run")?;
    let uses = string(s.get("uses"), "uses")?;
    if run.is_some() == uses.is_some() {
        return Err("step must have exactly one of run or uses".into());
    }
    let shell_value = s.get("shell").or_else(|| defaults.get("shell"));
    let wd_value = s
        .get("working-directory")
        .or_else(|| defaults.get("working-directory"));
    let shell_text = string(shell_value, "shell")?.unwrap_or("");
    let wd = string(wd_value, "working-directory")?.unwrap_or("");
    static_value(&json!(shell_text))?;
    static_value(&json!(wd))?;
    if let Some(run) = run {
        static_value(&json!(run))?;
        if shell_text.split_whitespace().take(2).eq(["stoop", "sh"]) {
            let (age, mut ignore) = shell(shell_text)?;
            ignore.extend(option_env(&layers)?);
            let age = age.or(env_age);
            let key = crate::stepkey::sh_key(run.as_bytes(), &cwd_key(wd)?, &[], leg);
            return Ok(Some((
                json!({"traced":{"key":key,"if":true,"env":e,"shell":shell_text,"working-directory":wd}}),
                StepSpec::Traced {
                    index,
                    key,
                    max_age: age,
                    ignore,
                },
            )));
        }
        if !marker {
            return Err("run step is not traced and has no STOOP_PLAN neutral marker".into());
        }
        if seen_traced {
            return Err("neutral marker after traced step".into());
        }
        if run.to_ascii_uppercase().contains("GITHUB_ENV") {
            return Err("neutral run references GITHUB_ENV and may change planner controls".into());
        }
        return Ok(Some((
            json!({"neutral":{"run":run,"env":e,"if":true,"shell":shell_text,"working-directory":wd}}),
            StepSpec::Neutral {
                index,
                what: "run".into(),
            },
        )));
    }
    let uses = uses.unwrap();
    static_value(&json!(uses))?;
    let local = uses.starts_with("./");
    let docker = uses.starts_with("docker://");
    if uses.starts_with(".\\") {
        return Err(format!("unsupported action {uses}"));
    }
    let (name, reference) = if local || docker {
        (uses.to_string(), "")
    } else {
        let (_, reference) = uses.rsplit_once('@').ok_or("action has no ref")?;
        let name = action_name(uses).ok_or("action has no ref")?;
        if name.is_empty() || reference.is_empty() {
            return Err("action has no ref".into());
        }
        (name, reference)
    };
    if crate::gha::actions::is_stoop_action(&name) {
        return Err(crate::gha::actions::STOOP_ACTION_REFUSAL.into());
    }
    let class = action_class(&name);
    let user_allowed = allowed.iter().any(|entry| {
        let (path, r) = entry
            .rsplit_once('@')
            .map_or((entry.as_str(), None), |(p, r)| (p, Some(r)));
        let normalized = path
            .split(['/', '\\'])
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        normalized.eq_ignore_ascii_case(&name) && r.is_none_or(|r| r == reference)
    });
    if class.is_none() && !marker && !user_allowed {
        return Err(format!("action {uses} is not allowlisted"));
    }
    if marker && seen_traced {
        return Err("neutral marker after traced step".into());
    }
    let mut normalized = Map::new();
    for (input, value) in object(s.get("with"), "with")? {
        if !input.is_ascii() {
            return Err(format!("non-ASCII action input {input}"));
        }
        let key = input.to_ascii_lowercase();
        if normalized.insert(key, value.clone()).is_some() {
            return Err(format!("duplicate action input {input}"));
        }
    }
    let with = &normalized;
    if matches!(class, Some("cache" | "setup")) {
        ignore_disjoint(&name, with)?;
    }
    if class == Some("checkout") {
        action_with("checkout", &name, with)?;
    }
    if class == Some("setup") || (class.is_none() && user_allowed) {
        check_setup(&name, with)?;
    }
    let fields = if marker {
        static_value(&Value::Object(with.clone()))?
    } else {
        action_with(class.unwrap_or("user"), &name, with)?
    };
    let is_cache = class == Some("cache") && !marker;
    let mut value = json!({"uses":uses,"with":fields,"env":e});
    if !is_cache {
        value["if"] = json!(true);
    }
    Ok(Some((
        json!({"neutral":value}),
        StepSpec::Neutral {
            index,
            what: uses.into(),
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn fixture(extra: &str, steps: &str) -> String {
        format!("name: fixture\non: push\ndefaults:\n  run:\n    shell: stoop sh {{0}}\njobs:\n  test:\n    runs-on: ubuntu-latest\n{extra}    steps:\n      - uses: actions/checkout@v4\n{steps}")
    }
    fn spec(text: &str) -> JobSpec {
        let w = parse(".github/workflows/ci.yml", text).unwrap();
        job_spec(
            &w,
            &GhCtx::from_parts(BTreeMap::new(), Value::Null),
            "test",
            None,
        )
    }
    fn key(text: &str) -> String {
        let s = spec(text);
        assert!(s.blocked.is_none(), "{:?}", s.blocked);
        s.key.unwrap()
    }

    #[test]
    fn shadow_in_plan_job_is_an_override() {
        let text = "name: fixture\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    env: {STOOP_SHADOW: '0'}\n    steps: []\n";
        let workflow = parse("ci.yml", text).unwrap();
        assert_eq!(
            plan_job_override(&workflow, "stoop-plan").unwrap(),
            Some("plan job overrides STOOP_SHADOW".into())
        );
    }

    #[test]
    fn check_role_in_plan_job_is_an_override() {
        for layer in [
            "    env: {STOOP_NO_RECORD: '0'}\n    steps: []\n",
            "    steps:\n      - run: echo x\n        env: {STOOP_NO_RECORD: '0'}\n",
        ] {
            let text =
                format!("name: fixture\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n{layer}");
            let workflow = parse("ci.yml", &text).unwrap();
            assert_eq!(
                plan_job_override(&workflow, "stoop-plan").unwrap(),
                Some("plan job overrides STOOP_NO_RECORD".into()),
                "workflow planner accepted a check-role override"
            );
        }
    }

    #[test]
    fn shadow_in_workflow_job_or_step_blocks_planning() {
        let base = fixture("", RUN);
        let cases = [
            base.replacen(
                "name: fixture\n",
                "name: fixture\nenv: {STOOP_SHADOW: '1'}\n",
                1,
            ),
            fixture("    env: {STOOP_SHADOW: '1'}\n", RUN),
            fixture(
                "",
                "      - run: cargo test\n        env: {STOOP_SHADOW: '1'}\n",
            ),
        ];
        for text in cases {
            let blocked = spec(&text).blocked.expect("shadow job must not be planned");
            assert!(
                blocked.detail.contains("STOOP_SHADOW is enabled"),
                "{blocked:?}"
            );
        }
        let disabled = base.replacen(
            "name: fixture\n",
            "name: fixture\nenv: {STOOP_SHADOW: '0'}\n",
            1,
        );
        assert!(spec(&disabled).blocked.is_none());
    }

    #[test]
    fn check_role_in_workflow_job_step_or_shell_blocks_planning() {
        let base = fixture("", RUN);
        let cases = [
            base.replacen(
                "name: fixture\n",
                "name: fixture\nenv: {STOOP_NO_RECORD: '1'}\n",
                1,
            ),
            fixture("    env: {STOOP_NO_RECORD: '1'}\n", RUN),
            fixture(
                "",
                "      - run: cargo test\n        env: {STOOP_NO_RECORD: '1'}\n",
            ),
            fixture(
                "",
                "      - shell: stoop sh --no-record {0}\n        run: cargo test\n",
            ),
        ];
        for text in cases {
            let blocked = spec(&text).blocked.expect("check role must not be planned");
            assert!(
                blocked.detail.contains("STOOP_NO_RECORD")
                    || blocked.detail.contains("--no-record"),
                "{blocked:?}"
            );
        }
        let disabled = base
            .replacen(
                "name: fixture\n",
                "name: fixture\nenv: {STOOP_NO_RECORD: '1'}\n",
                1,
            )
            .replacen(
                "    runs-on: ubuntu-latest\n",
                "    runs-on: ubuntu-latest\n    env: {STOOP_NO_RECORD: '0'}\n",
                1,
            );
        assert!(
            spec(&disabled).blocked.is_none(),
            "disabled check role was refused"
        );
    }
    const RUN: &str = "      - run: cargo test\n";

    #[test]
    fn traced_key_matches_runtime_and_working_directory() {
        let s = spec(&fixture("", RUN));
        match &s.steps[1] {
            StepSpec::Traced { key, .. } => {
                assert_eq!(*key, crate::stepkey::sh_key(b"cargo test", "", &[], None))
            }
            _ => panic!("not traced"),
        }
        let s = spec(&fixture(
            "",
            "      - run: cargo test\n        working-directory: ./app\n",
        ));
        match &s.steps[1] {
            StepSpec::Traced { key, .. } => assert_eq!(
                *key,
                crate::stepkey::sh_key(b"cargo test", "app", &[], None)
            ),
            _ => panic!("not traced"),
        }
    }

    #[test]
    fn keys_cover_effects_and_exclude_non_keyed_fields() {
        let base = fixture("", RUN);
        let base_key = key(&base);
        assert_eq!(base_key, key(&fixture("    name: renamed\n    if: false\n    needs: other\n    env:\n      STOOP_SECRET: '${{ secrets.X }}'\n", "      - name: renamed\n        run: cargo test\n")));
        assert_ne!(
            base_key,
            key(&base.replace("ubuntu-latest", "macos-latest"))
        );
        assert_ne!(base_key, key(&base.replace("cargo test", "cargo build")));
        let action = fixture("", "      - uses: actions/setup-node@v4\n        with:\n          node-version: '20'\n      - run: cargo test\n");
        assert_ne!(key(&action), key(&action.replace("'20'", "'22'")));
        let cache = fixture("", "      - uses: actions/cache@v4\n        with:\n          key: old\n          path: target\n      - run: cargo test\n");
        assert_eq!(key(&cache), key(&cache.replace("key: old", "key: new")));
        assert_ne!(
            key(&cache),
            key(&cache.replace("path: target", "path: build"))
        );
    }

    #[test]
    fn environment_restore_switch_is_keyed_at_every_scope() {
        let base = fixture("", RUN);
        let base_key = key(&base);
        let workflow = base.replace("on: push\n", "on: push\nenv: {STOOP_ENV_COUNT_ALL: '1'}\n");
        let job = fixture("    env: {STOOP_ENV_COUNT_ALL: '1'}\n", RUN);
        let step = fixture(
            "",
            "      - run: cargo test\n        env: {STOOP_ENV_COUNT_ALL: '1'}\n",
        );
        for changed in [&workflow, &job, &step] {
            assert_ne!(base_key, key(changed), "{changed}");
            assert_ne!(
                key(changed),
                key(&changed.replace("'1'", "'0'")),
                "{changed}"
            );
        }
        let legacy = fixture("    env: {STOOP_ENV_SCAN_ALL: '1'}\n", RUN);
        assert_eq!(base_key, key(&legacy));
    }

    #[test]
    fn ci_environment_switch_is_keyed_at_every_scope_and_in_shell() {
        let base = fixture("", RUN);
        let base_key = key(&base);
        // The published 0.14.4 planner's key for this exact fixture.
        assert_ne!(base_key, "job-240fea5004d42f27b230ea4f32d1f4a4");
        let forced = fixture("    env: {STOOP_ENV: GITHUB_SHA}\n", RUN);
        assert_ne!(base_key, key(&forced));
        let workflow = base.replace("on: push\n", "on: push\nenv: {STOOP_ENABLE_CI_ENV: '1'}\n");
        let job = fixture("    env: {STOOP_ENABLE_CI_ENV: '1'}\n", RUN);
        let step = fixture(
            "",
            "      - run: cargo test\n        env: {STOOP_ENABLE_CI_ENV: '1'}\n",
        );
        let shell = fixture(
            "",
            "      - shell: stoop sh --enable-ci-env {0}\n        run: cargo test\n",
        );
        for changed in [&workflow, &job, &step, &shell] {
            assert!(spec(changed).blocked.is_none(), "{changed}");
            assert_ne!(base_key, key(changed), "{changed}");
        }
        for changed in [&workflow, &job, &step] {
            assert_ne!(
                key(changed),
                key(&changed.replace("'1'", "'0'")),
                "{changed}"
            );
            assert_ne!(
                key(changed),
                key(&changed.replace("'1'", "'true'")),
                "{changed}"
            );
        }
        let overridden = workflow.replace(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    env: {STOOP_ENABLE_CI_ENV: '0'}\n",
        );
        assert_ne!(key(&overridden), key(&workflow));
    }

    #[test]
    fn dynamic_ci_environment_switch_blocks_planning_at_every_scope() {
        let value = "'${{ vars.MODE }}'";
        let workflow = fixture("", RUN).replace(
            "on: push\n",
            &format!("on: push\nenv: {{STOOP_ENABLE_CI_ENV: {value}}}\n"),
        );
        let job = fixture(&format!("    env: {{STOOP_ENABLE_CI_ENV: {value}}}\n"), RUN);
        let step = fixture(
            "",
            &format!("      - run: cargo test\n        env: {{STOOP_ENABLE_CI_ENV: {value}}}\n"),
        );
        let shell = fixture(
            "",
            "      - shell: stoop sh ${{ vars.MODE }} {0}\n        run: cargo test\n",
        );
        for text in [&workflow, &job, &step, &shell] {
            assert!(spec(text).blocked.is_some(), "{text}");
        }
    }

    #[test]
    fn expression_environment_keys_block_planning() {
        let env = "'${{ github.ref }}': '1'";
        let workflow =
            fixture("", RUN).replace("on: push\n", &format!("on: push\nenv: {{{env}}}\n"));
        let job = fixture(&format!("    env: {{{env}}}\n"), RUN);
        let step = fixture(
            "",
            &format!("      - run: cargo test\n        env: {{{env}}}\n"),
        );
        for text in [&workflow, &job, &step] {
            let blocked = spec(text)
                .blocked
                .expect("dynamic environment key must block planning");
            assert!(
                blocked.detail.contains("expression in environment key"),
                "{}",
                blocked.detail
            );
        }
    }

    #[test]
    fn dynamic_or_unknown_environment_restore_switch_blocks_planning() {
        for value in ["'${{ vars.MODE }}'", "'maybe'", "'true'", "2", "true"] {
            let workflow = fixture("", RUN).replace(
                "on: push\n",
                &format!("on: push\nenv: {{STOOP_ENV_COUNT_ALL: {value}}}\n"),
            );
            let job = fixture(&format!("    env: {{STOOP_ENV_COUNT_ALL: {value}}}\n"), RUN);
            let step = fixture(
                "",
                &format!(
                    "      - run: cargo test\n        env: {{STOOP_ENV_COUNT_ALL: {value}}}\n"
                ),
            );
            for text in [&workflow, &job, &step] {
                let blocked = spec(text)
                    .blocked
                    .expect("unknown switch must block planning");
                assert!(
                    blocked.detail.contains("STOOP_ENV_COUNT_ALL"),
                    "{}",
                    blocked.detail
                );
            }
        }
    }

    #[test]
    fn unsafe_or_unknown_jobs_are_blocked() {
        let cases = [
            (fixture("", "      - uses: actions/upload-artifact@v4\n      - run: cargo test\n"), "upload-artifact"),
            (fixture("", "      - shell: bash\n        run: echo hi\n      - run: cargo test\n"), "not traced"),
            (fixture("", "      - run: '${{ github.ref }}'\n"), "expression"),
            (fixture("    strategy:\n      matrix:\n        os: [linux]\n", RUN), "matrix"),
            (fixture("    outputs: {result: value}\n", RUN), "outputs"),
            (fixture("    environment: production\n", RUN), "environment"),
            (fixture("    uses: owner/repo/.github/workflows/a.yml@v1\n", RUN), "reusable"),
            (fixture("", "      - uses: actions/checkout@v4\n        with: {ref: other}\n      - run: cargo test\n"), "checkout ref"),
            (fixture("", "      - shell: stoop sh --probe x {0}\n        run: cargo test\n"), "--probe"),
        ];
        for (text, expected) in cases {
            let s = spec(&text);
            let detail = s.blocked.expect(expected).detail;
            assert!(detail.contains(expected), "{detail:?} lacks {expected:?}");
            assert!(s.key.is_none());
        }
        let w = parse("ci.yml", &fixture("", RUN)).unwrap();
        let s = job_spec(
            &w,
            &GhCtx::from_parts(BTreeMap::new(), Value::Null),
            "test",
            Some("{"),
        );
        assert!(s.blocked.unwrap().detail.contains("matrix"));
    }

    #[test]
    fn unnamed_workflow_uses_path_and_aliases_are_blocked() {
        let t = fixture("", RUN).replace("name: fixture\n", "");
        let w = parse(".github/workflows/ci.yml", &t).unwrap();
        assert_eq!(w.name, ".github/workflows/ci.yml");
        assert!(parse("ci.yml", "jobs: &j {}\ncopy: *j\n").is_err());
    }
    #[test]
    fn neutral_marker_cannot_hide_a_traced_step_or_checkout_ref() {
        let s = spec(&fixture("", "      - shell: stoop  sh {0}\n        run: cargo test\n        env: {STOOP_PLAN: neutral}\n"));
        assert!(matches!(s.steps.get(1), Some(StepSpec::Traced { .. })));
        let s = spec(&fixture("", "      - uses: actions/checkout@v4\n        with: {ref: other}\n        env: {STOOP_PLAN: neutral}\n      - run: cargo test\n"));
        assert!(s.blocked.unwrap().detail.contains("checkout ref"));
        let s = spec(&fixture("", "      - shell: bash\n        run: echo STOOP_FULL=1 >> \"$GITHUB_ENV\"\n        env: {STOOP_PLAN: neutral}\n      - run: cargo test\n"));
        assert!(s.blocked.unwrap().detail.contains("GITHUB_ENV"));
    }
    #[test]
    fn review_blockers_and_checkout_safety() {
        let cases = [
            ("    snapshot: image\n", RUN, "snapshot"),
            ("    unknown: value\n", RUN, "unknown"),
            ("    env: {STOOP_FULL: '1'}\n", RUN, "STOOP_FULL"),
            ("    env: {STOOP_OFF: '${{ secrets.x }}'}\n", RUN, "STOOP_OFF"),
            ("", "      - run: x\n        env: {STOOP_OFF: '1'}\n", "STOOP_OFF"),
            ("", "      - uses: actions/setup-node@v4\n        with: {node-version-file: .nvmrc}\n      - run: x\n", "node-version-file"),
            ("", "      - uses: actions/setup-python@v5\n      - run: x\n", "python-version"),
            ("", "      - uses: ruby/setup-ruby@v1\n      - run: x\n", "ruby-version"),
            ("", "      - uses: actions/setup-dotnet@v4\n      - run: x\n", "dotnet-version"),
            ("", "      - uses: jdx/mise-action@v2\n      - run: x\n", "repository configuration"),
            ("", "      - uses: pnpm/action-setup@v4\n      - run: x\n", "repository configuration"),
            ("", "      - uses: ruby/setup-ruby@v1\n        with: {ruby-version: '3.3', bundler-cache: true}\n      - run: x\n", "bundler-cache"),
            ("", "      - uses: actions/checkout/@v4\n        with: {ref: other}\n        env: {STOOP_PLAN: neutral}\n      - run: x\n", "checkout ref"),
            ("", "      - uses: actions//checkout@v4\n        with: {path: other}\n        env: {STOOP_PLAN: neutral}\n      - run: x\n", "checkout path"),
            ("", "      - uses: actions/checkout@v4\n        with: {clean: 'False'}\n      - run: x\n", "checkout clean"),
            ("", "      - run: x\n      - shell: bash\n        run: npm test\n        env: {STOOP_PLAN: neutral}\n", "neutral marker after"),
            ("", "      - run: x\n      - uses: actions/checkout@v4\n", "checkout after"),
        ];
        for (extra, steps, expected) in cases {
            let detail = spec(&fixture(extra, steps)).blocked.expect(expected).detail;
            assert!(
                detail.contains(expected),
                "{detail} does not contain {expected}"
            );
        }
        let no_checkout = fixture("", RUN).replace("      - uses: actions/checkout@v4\n", "");
        assert!(spec(&no_checkout)
            .blocked
            .unwrap()
            .detail
            .contains("checkout"));
        for scalar in ["Null", "NULL", "-0"] {
            assert!(parse(
                "ci.yml",
                &fixture(&format!("    env: {{FOO: {scalar}}}\n"), RUN)
            )
            .is_err());
        }
    }

    #[test]
    fn max_age_precedence_and_marker_setup() {
        let text = fixture("    env: {STOOP_MAX_AGE: 1h}\n", "      - shell: bash\n        run: setup\n        env: {STOOP_PLAN: neutral}\n      - run: test\n        env: {STOOP_MAX_AGE: 60}\n");
        let s = spec(&text);
        assert!(s.blocked.is_none(), "{:?}", s.blocked);
        assert!(matches!(
            s.steps.last(),
            Some(StepSpec::Traced {
                max_age: Some(60),
                ..
            })
        ));
        let changed = text.replace(
            "      - run: test",
            "      - shell: stoop sh --max-age 2h {0}\n        run: test",
        );
        assert!(matches!(
            spec(&changed).steps.last(),
            Some(StepSpec::Traced {
                max_age: Some(7200),
                ..
            })
        ));
    }
    #[test]
    fn shell_collects_static_ignore_flags() {
        let text = fixture(
            "",
            "      - shell: stoop sh --ignore fixtures --allow-network --ignore target {0}\n        run: test\n",
        );
        match spec(&text).steps.pop().unwrap() {
            StepSpec::Traced { ignore, .. } => assert_eq!(ignore, ["fixtures", "target"]),
            _ => panic!("expected traced step"),
        }
        let text = fixture(
            "",
            "      - shell: stoop sh --ignore-env PATH {0}\n        run: test\n",
        );
        match spec(&text).steps.pop().unwrap() {
            StepSpec::Traced { ignore, .. } => assert!(ignore.is_empty()),
            _ => panic!("expected traced step"),
        }
        for option in [
            "--ignore",
            "--ignore '$HOME'",
            "--ignore $HOME",
            "--ignore `pwd`",
            "--ignore path\\ with\\ spaces",
        ] {
            let text = fixture(
                "",
                &format!("      - shell: stoop sh {option} {{0}}\n        run: test\n"),
            );
            let blocked = spec(&text).blocked.expect("unsafe ignore must be refused");
            assert!(
                blocked.detail.contains("invalid --ignore value"),
                "{option}: {:?}",
                blocked.detail
            );
        }
    }

    fn traced_ignore(text: &str) -> Vec<String> {
        let planned = spec(text);
        assert!(planned.blocked.is_none(), "{:?}", planned.blocked);
        match planned.steps.into_iter().last().unwrap() {
            StepSpec::Traced { ignore, .. } => ignore,
            _ => panic!("expected traced step"),
        }
    }

    fn blocked_detail(text: &str) -> String {
        spec(text).blocked.expect("must not be plannable").detail
    }

    #[test]
    fn an_ignore_variable_reaches_the_planner_like_the_flag() {
        let job = "    env:\n      STOOP_IGNORE: |\n        fixtures\n        target\n";
        let text = fixture(
            job,
            "      - shell: stoop sh --ignore extra {0}\n        run: test\n",
        );
        assert_eq!(traced_ignore(&text), ["extra", "fixtures", "target"]);
        // Control: no variable, no extra rules.
        let text = fixture(
            "",
            "      - shell: stoop sh --ignore extra {0}\n        run: test\n",
        );
        assert_eq!(traced_ignore(&text), ["extra"]);
    }

    #[test]
    fn a_later_env_layer_replaces_an_option_variable() {
        let job = "    env:\n      STOOP_IGNORE: job-rule\n";
        let step = "      - run: test\n        env:\n          STOOP_IGNORE: step-rule\n";
        assert_eq!(traced_ignore(&fixture(job, step)), ["step-rule"]);
    }

    #[test]
    fn option_variables_the_planner_cannot_model_are_refused_like_their_flags() {
        let step = "      - run: test\n";
        for (name, value) in [
            ("STOOP_PROBE", "git rev-parse HEAD"),
            ("STOOP_ROOT", "sub"),
            ("STOOP_ALLOW_ID_TOKEN", "1"),
            ("STOOP_ENV_MENTION_IGNORE", ".github/workflows/**"),
        ] {
            let job = format!("    env:\n      {name}: {value}\n");
            let detail = blocked_detail(&fixture(&job, step));
            assert!(
                detail.contains(&format!("{name} is not plannable")),
                "{name}: {detail}"
            );
        }
        // Control: the same variables set off or empty plan normally.
        for (name, value) in [
            ("STOOP_PROBE", "''"),
            ("STOOP_ROOT", "''"),
            ("STOOP_ALLOW_ID_TOKEN", "'0'"),
            ("STOOP_ENV_MENTION_IGNORE", "''"),
        ] {
            let job = format!("    env:\n      {name}: {value}\n");
            assert!(traced_ignore(&fixture(&job, step)).is_empty(), "{name}");
        }
    }

    #[test]
    fn an_option_variable_must_be_static_and_a_safe_ignore_value() {
        let step = "      - run: test\n";
        let job = "    env:\n      STOOP_IGNORE: ${{ github.ref }}\n";
        assert!(blocked_detail(&fixture(job, step)).contains("STOOP_IGNORE is an expression"));
        for value in ["$HOME", "a`pwd`", "has\\\\backslash", "'quoted'"] {
            let job = format!(
                "    env:\n      STOOP_IGNORE: \"{}\"\n",
                value.replace('"', "\\\"")
            );
            let detail = blocked_detail(&fixture(&job, step));
            assert!(
                detail.contains("invalid STOOP_IGNORE value"),
                "{value}: {detail}"
            );
        }
    }

    #[test]
    fn variables_with_no_planning_effect_are_accepted() {
        let job = "    env:\n      STOOP_KEY: named\n      STOOP_ENV: FOO\n      STOOP_IGNORE_ENV: BAR\n      STOOP_QUIET: '1'\n      STOOP_LITERAL: '1'\n";
        assert!(traced_ignore(&fixture(job, "      - run: test\n")).is_empty());
    }

    #[test]
    fn cache_repeated_negation_cannot_hide_ignore_policy() {
        for action in [
            "actions/cache",
            "actions/cache/restore",
            "actions/cache/save",
        ] {
            for path in [
                "!!.stoopignore",
                "! !.stoopignore",
                "!!.",
                "!!!.stoopignore",
                "! \t ! .stoopignore",
                "!!safe",
            ] {
                let steps = format!(
                    "      - uses: {action}@v1\n        with: {}\n{RUN}",
                    json!({"path": format!("target\n{path}")})
                );
                let planned = spec(&fixture("", &steps));
                let blocked = planned
                    .blocked
                    .unwrap_or_else(|| panic!("{action} {path}: repeated negation was admitted"));
                assert!(
                    blocked.detail.contains("ambiguous negation"),
                    "{action} {path}: {}",
                    blocked.detail
                );
            }
            for path in ["!.stoopignore", "! .stoopignore", "!target"] {
                let steps = format!(
                    "      - uses: {action}@v1\n        with: {}\n{RUN}",
                    json!({"path": format!("target\n{path}")})
                );
                let planned = spec(&fixture("", &steps));
                assert!(
                    planned.blocked.is_none(),
                    "{action} {path}: single exclusion was refused: {:?}",
                    planned.blocked
                );
                assert!(planned.key.is_some());
            }
        }
    }

    #[test]
    fn stoop_action_is_never_plannable() {
        let cases = [
            (
                "allowed",
                "jwaldrip/stoop@v1",
                "",
                "    env: {STOOP_ALLOW_USES: jwaldrip/stoop}\n",
                "",
            ),
            ("default", "jwaldrip/stoop@v1", "", "", ""),
            (
                "binary",
                "jwaldrip/stoop@v1",
                "        with: {binary: ./stoop}\n",
                "",
                "",
            ),
            (
                "shadow",
                "jwaldrip/stoop@v1",
                "        with: {mode: shadow}\n",
                "",
                "",
            ),
            ("uppercase", "JWALDRIP/STOOP@v1", "", "", ""),
            ("subpath", "jwaldrip/stoop/action/setup@abc123", "", "", ""),
            (
                "allowed-subpath-neutral",
                "JWALDRIP/STOOP/action/setup@v3",
                "",
                "    env: {STOOP_ALLOW_USES: jwaldrip/stoop}\n",
                "        env: {STOOP_PLAN: neutral}\n",
            ),
            (
                "neutral",
                "jwaldrip/stoop@v2",
                "",
                "",
                "        env: {STOOP_PLAN: neutral}\n",
            ),
        ];
        for (label, action, with, env, marker) in cases {
            let steps = format!("      - uses: {action}\n{with}{marker}{RUN}");
            let workflow = parse("ci.yml", &fixture(env, &steps)).unwrap();
            let cx = GhCtx::from_parts(BTreeMap::new(), Value::Null);
            let planned = job_specs(&workflow, &cx, "plan").remove(0);
            let blocked = planned
                .blocked
                .unwrap_or_else(|| panic!("{label}: stoop action was admitted"));
            assert!(
                blocked
                    .detail
                    .contains("jobs that use the stoop action are not plannable"),
                "{label}: {}",
                blocked.detail
            );
        }
    }

    #[test]
    fn cache_and_setup_paths_must_be_disjoint_from_stoopignore() {
        let refused = [
            (
                "root",
                "actions/cache",
                json!({"path": "."}),
                "path",
                "workspace root",
            ),
            (
                "root slash",
                "actions/cache/restore",
                json!({"path": "./"}),
                "path",
                "workspace root",
            ),
            (
                "ignore file",
                "actions/cache/save",
                json!({"path": ".stoopignore"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "relative ignore",
                "actions/cache",
                json!({"path": "./.stoopignore"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "case folded ignore",
                "ACTIONS/CACHE",
                json!({"PATH": ".STOOPIGNORE"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "trailing dot",
                "actions/cache",
                json!({"path": ".stoopignore."}),
                "path",
                ".stoopignore itself",
            ),
            (
                "trailing spaces",
                "actions/cache",
                json!({"path": ".STOOPIGNORE. /child"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "ignore descendant",
                "actions/cache",
                json!({"path": ".stoopignore/child"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "parent root",
                "actions/cache",
                json!({"path": ".."}),
                "path",
                "parent path",
            ),
            (
                "multiple parents",
                "actions/cache",
                json!({"path": "a/../../x"}),
                "path",
                "parent path",
            ),
            (
                "parent ignore",
                "actions/cache",
                json!({"path": "a/../.stoopignore"}),
                "path",
                "parent path",
            ),
            (
                "star",
                "actions/cache",
                json!({"path": "*"}),
                "path",
                "glob",
            ),
            (
                "prefix glob",
                "actions/cache",
                json!({"path": ".stoop*"}),
                "path",
                "glob",
            ),
            (
                "bracket glob",
                "actions/cache",
                json!({"path": "[.]stoopignore"}),
                "path",
                "glob",
            ),
            (
                "brace glob",
                "actions/cache",
                json!({"path": "{a,b}"}),
                "path",
                "glob",
            ),
            (
                "question glob",
                "actions/cache",
                json!({"path": "?x"}),
                "path",
                "glob",
            ),
            (
                "recursive glob",
                "actions/cache",
                json!({"path": "**/x"}),
                "path",
                "glob",
            ),
            (
                "expression",
                "actions/cache",
                json!({"path": "${{ env.D }}"}),
                "path",
                "expression or variable",
            ),
            (
                "variable",
                "actions/cache",
                json!({"path": "$HOME/x"}),
                "path",
                "expression or variable",
            ),
            (
                "home",
                "actions/cache",
                json!({"path": "~"}),
                "path",
                "home, absolute or drive path",
            ),
            (
                "home child",
                "actions/cache",
                json!({"path": "~/work"}),
                "path",
                "home, absolute or drive path",
            ),
            (
                "absolute",
                "actions/cache",
                json!({"path": "/abs"}),
                "path",
                "home, absolute or drive path",
            ),
            (
                "backslash",
                "actions/cache",
                json!({"path": "a\\b"}),
                "path",
                "home, absolute or drive path",
            ),
            (
                "drive",
                "actions/cache",
                json!({"path": "C:/x"}),
                "path",
                "home, absolute or drive path",
            ),
            (
                "non-ascii",
                "actions/cache",
                json!({"path": "café"}),
                "path",
                "non-ASCII path",
            ),
            (
                "array",
                "actions/cache",
                json!({"path": ["target"]}),
                "path",
                "not a string",
            ),
            (
                "multiline",
                "actions/cache",
                json!({"path": "target\n.stoopignore"}),
                "path",
                ".stoopignore itself",
            ),
            (
                "workspace dot target",
                "swatinem/rust-cache",
                json!({"workspaces": ". -> ."}),
                "workspaces",
                "workspace root",
            ),
            (
                "workspace empty target",
                "swatinem/rust-cache",
                json!({"workspaces": ". ->"}),
                "workspaces",
                "workspace root",
            ),
            (
                "workspace empty root",
                "swatinem/rust-cache",
                json!({"workspaces": " -> ."}),
                "workspaces",
                "workspace root",
            ),
            (
                "workspace parent",
                "swatinem/rust-cache",
                json!({"workspaces": "a -> ../x"}),
                "workspaces",
                "parent path",
            ),
            (
                "workspace absolute target",
                "swatinem/rust-cache",
                json!({"workspaces": "a -> /abs"}),
                "workspaces",
                "home, absolute or drive path",
            ),
            (
                "workspace ambiguous",
                "swatinem/rust-cache",
                json!({"workspaces": "a -> b -> c"}),
                "workspaces",
                "ambiguous workspace mapping",
            ),
            (
                "workspace multiline",
                "swatinem/rust-cache",
                json!({"workspaces": "a -> target\n. -> ."}),
                "workspaces",
                "workspace root",
            ),
            (
                "cache directories",
                "swatinem/rust-cache",
                json!({"cache-directories": "target .stoopignore"}),
                "cache-directories",
                ".stoopignore itself",
            ),
            (
                "rust source",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable", "rust-src-dir": ".stoopignore"}),
                "rust-src-dir",
                ".stoopignore itself",
            ),
            (
                "rust workspaces",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable", "cache-workspaces": ". -> ."}),
                "cache-workspaces",
                "workspace root",
            ),
            (
                "both rust inputs",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable", "cache-workspaces": "a -> target", "rust-src-dir": ".stoopignore"}),
                "rust-src-dir",
                ".stoopignore itself",
            ),
            (
                "setup cache directories",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable", "cache-directories": "target .stoopignore"}),
                "cache-directories",
                ".stoopignore itself",
            ),
            (
                "java settings",
                "actions/setup-java",
                json!({"settings-path": "."}),
                "settings-path",
                "workspace root",
            ),
        ];
        for (label, action, with, field, reason) in refused {
            for marker in [false, true] {
                let marker_line = if marker {
                    "        env: {STOOP_PLAN: neutral}\n"
                } else {
                    ""
                };
                let steps =
                    format!("      - uses: {action}@v1\n        with: {with}\n{marker_line}{RUN}");
                let blocked = spec(&fixture("", &steps)).blocked.unwrap_or_else(|| {
                    panic!("{label}: accepted a path that may restore .stoopignore")
                });
                let expected = format!("{action} {field} may restore .stoopignore ({reason})");
                assert!(
                    blocked.detail.contains(&expected),
                    "{label}: expected {expected:?}, got {:?}",
                    blocked.detail
                );
            }
        }

        let allowed = [
            (
                "stoop directory",
                "actions/cache",
                json!({"path": ".stoop"}),
            ),
            (
                "different prefix",
                "actions/cache",
                json!({"path": ".stoopignored"}),
            ),
            ("target", "actions/cache", json!({"path": "target"})),
            (
                "relative target",
                "actions/cache",
                json!({"path": "./target"}),
            ),
            ("nested", "actions/cache", json!({"path": "a/b/c"})),
            (
                "nested ignore name",
                "actions/cache",
                json!({"path": "a/.stoopignore"}),
            ),
            (
                "negated path",
                "actions/cache",
                json!({"path": "target\n!target/debug\n!.stoopignore"}),
            ),
            ("absent path", "actions/cache", json!({})),
            ("null path", "actions/cache", json!({"path": null})),
            ("default workspace", "swatinem/rust-cache", json!({})),
            (
                "explicit workspace",
                "swatinem/rust-cache",
                json!({"workspaces": "a -> target"}),
            ),
            (
                "empty workspace target",
                "swatinem/rust-cache",
                json!({"workspaces": "a ->"}),
            ),
            (
                "empty workspace root",
                "swatinem/rust-cache",
                json!({"workspaces": " -> target"}),
            ),
            (
                "disjoint cache directories",
                "swatinem/rust-cache",
                json!({"cache-directories": "target build"}),
            ),
            (
                "default toolchain workspace",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable"}),
            ),
            (
                "both disjoint rust inputs",
                "actions-rust-lang/setup-rust-toolchain",
                json!({"toolchain": "stable", "cache-workspaces": "a -> target", "rust-src-dir": "b -> target"}),
            ),
            (
                "java settings",
                "actions/setup-java",
                json!({"settings-path": "settings"}),
            ),
            (
                "java dependency path",
                "actions/setup-java",
                json!({"cache-dependency-path": ".stoopignore"}),
            ),
            (
                "dotnet config read",
                "actions/setup-dotnet",
                json!({"dotnet-version": "8.0", "config-file": ".stoopignore"}),
            ),
        ];
        for (label, action, with) in allowed {
            for marker in [false, true] {
                let marker_line = if marker {
                    "        env: {STOOP_PLAN: neutral}\n"
                } else {
                    ""
                };
                let steps =
                    format!("      - uses: {action}@v1\n        with: {with}\n{marker_line}{RUN}");
                let result = spec(&fixture("", &steps));
                assert!(
                    result.blocked.is_none(),
                    "{label}: refused a disjoint path: {:?}",
                    result.blocked
                );
                assert!(result.key.is_some(), "{label}: no planned key");
            }
        }
    }

    #[test]
    fn keyed_and_excluded_fields_table() {
        let base = fixture("", "      - shell: bash\n        run: prepare\n        env: {STOOP_PLAN: neutral}\n      - uses: actions/setup-node@v4\n        with: {node-version: '20', token: ignored}\n      - run: cargo test\n        env: {FOO: bar}\n");
        let key0 = key(&base);
        for (from, to) in [
            ("ubuntu-latest", "macos-latest"),
            ("    steps:", "    env: {VAR: new}\n    steps:"),
            ("    steps:", "    container: image\n    steps:"),
            (
                "    steps:",
                "    services: {db: {image: postgres}}\n    steps:",
            ),
            ("    steps:", "    cache-mode: read\n    steps:"),
            ("on: push", "on: push\ncache-mode: write"),
            ("FOO: bar", "FOO: other"),
            ("run: prepare", "run: other"),
            ("setup-node@v4", "setup-node@v5"),
            ("node-version: '20'", "node-version: '22'"),
            ("run: cargo test", "run: cargo build"),
            ("shell: stoop sh {0}", "shell: stoop sh --quiet {0}"),
        ] {
            assert_ne!(key0, key(&base.replace(from, to)), "{from}");
        }
        for (from, to) in [
            ("token: ignored", "token: changed"),
            ("    steps:", "    name: renamed\n    steps:"),
            ("    steps:", "    needs: other\n    steps:"),
            ("    steps:", "    if: false\n    steps:"),
        ] {
            assert_eq!(key0, key(&base.replace(from, to)), "{from}");
        }
    }
    #[test]
    fn action_inputs_are_case_insensitive_and_safe() {
        for (field, value) in [
            ("Ref", "other"),
            ("REPOSITORY", "other"),
            ("Path", "other"),
            ("Clean", "false"),
            ("Submodules", "true"),
            ("LFS", "true"),
            ("Sparse-Checkout", "other"),
        ] {
            let text = fixture("", &format!("      - uses: actions/checkout@v4\n        with: {{{field}: '{value}'}}\n      - run: test\n"));
            let detail = spec(&text).blocked.expect(field).detail;
            assert!(
                detail.contains(&format!("checkout {}", field.to_ascii_lowercase())),
                "{detail}"
            );
        }
        for (action, field, value) in [
            ("actions/setup-node", "Node-Version-File", ".nvmrc"),
            ("actions/setup-java", "jdkFile", "a"),
            ("erlef/setup-beam", "Version-File", "a"),
            ("ruby/setup-ruby", "Bundler-Cache", "true"),
        ] {
            let extra = if action == "ruby/setup-ruby" {
                ", ruby-version: '3.3'"
            } else {
                ""
            };
            let text = fixture("", &format!("      - uses: {action}@v1\n        with: {{{field}: '{value}'{extra}}}\n      - run: test\n"));
            let detail = spec(&text).blocked.expect(field).detail;
            assert!(
                detail
                    .to_ascii_lowercase()
                    .contains(&field.to_ascii_lowercase()),
                "{detail}"
            );
        }
        for action in [
            "oven-sh/setup-bun",
            "actions-rust-lang/setup-rust-toolchain",
        ] {
            let text = fixture(
                "",
                &format!("      - uses: {action}@v1\n      - run: test\n"),
            );
            assert!(spec(&text).blocked.is_some(), "{action}");
        }
        let cache = fixture("", "      - uses: actions/cache@v4\n        with: {Path: one, KEY: ignored}\n      - run: test\n");
        assert_ne!(key(&cache), key(&cache.replace("Path: one", "Path: two")));
        let bad = cache.replace("Path:", "Pıth:");
        assert!(spec(&bad).blocked.unwrap().detail.contains("non-ASCII"));
        let dup = cache.replace("Path: one", "Path: one, path: two");
        assert!(spec(&dup).blocked.unwrap().detail.contains("duplicate"));
    }

    #[test]
    fn workflow_flags_are_inherited_by_planner_not_rejected() {
        let text = fixture("", RUN).replace(
            "on: push\n",
            "on: push\nenv: {STOOP_FULL: \"${{ github.event_name }}\"}\n",
        );
        assert!(spec(&text).blocked.is_none());
        let text = fixture("    env: {STOOP_FULL: '${{ github.event_name }}'}\n", RUN);
        assert!(spec(&text).blocked.unwrap().detail.contains("STOOP_FULL"));
        for scalar in ["-0", "-00", "-000"] {
            assert!(parse(
                "ci.yml",
                &fixture(&format!("    env: {{X: {scalar}}}\n"), RUN)
            )
            .is_err());
        }
    }

    #[test]
    fn remaining_key_and_blocker_regressions() {
        let no_step = fixture("", "      - run: test\n        if: false\n");
        assert!(spec(&no_step).blocked.unwrap().detail.contains("no traced"));
        let with_step = fixture("", "      - run: test\n");
        let with_false = fixture(
            "",
            "      - run: ignored\n        if: false\n      - run: test\n",
        );
        assert_eq!(key(&with_step), key(&with_false));
        assert_ne!(
            key(&with_step),
            key(&fixture(
                "",
                "      - run: test\n        shell: stoop sh --quiet {0}\n"
            ))
        );
        let cases = [
            ("", "      - uses: actions/setup-node@v1\n        with: {node-version: '${{ x }}'}\n      - run: x\n", "expression"),
            ("", "      - run: x\n        shell: '${{ x }}'\n", "expression"),
            ("", "      - run: x\n        working-directory: '${{ x }}'\n", "expression"),
            ("", "      - uses: actions/checkout@v4\n        with: {repository: other}\n      - run: x\n", "repository"),
            ("", "      - uses: actions/checkout@v4\n        with: {submodules: true}\n      - run: x\n", "submodules"),
            ("", "      - uses: actions/checkout@v4\n        with: {lfs: true}\n      - run: x\n", "lfs"),
            ("", "      - shell: stoop sh --root x {0}\n        run: x\n", "--root"),
            ("", "      - shell: stoop sh --allow-id-token {0}\n        run: x\n", "--allow-id-token is not plannable"),
            ("", "      - shell: stoop sh --env-mention-ignore docs {0}\n        run: x\n", "--env-mention-ignore is not plannable"),
            ("", "      - run: x\n        timeout-minutes: 5\n", "timeout-minutes"),
            ("", "      - run: x\n        if: success()\n", "step if"),
            ("", "      - uses: docker://image\n      - run: x\n", "docker"),
            ("", "      - uses: '.\\\\local'\n      - run: x\n", "unsupported action"),
            ("    strategy: {unknown: value}\n", RUN, "strategy field"),
            ("", "      - uses: ruby/setup-ruby@v1\n        with: {ruby-version: default}\n      - run: x\n", "ruby-version"),
            ("", "      - run: x\n      - uses: actions/upload-artifact@v4\n        env: {STOOP_PLAN: neutral}\n", "neutral marker after"),
            ("", "      - run: x\n      - uses: actions//checkout@v4\n", "checkout after"),
        ];
        for (extra, steps, expected) in cases {
            let detail = spec(&fixture(extra, steps)).blocked.expect(expected).detail;
            assert!(detail.contains(expected), "{detail}: {expected}");
        }
        let checkout = fixture("", "      - uses: actions/checkout@v4\n        with: {fetch-depth: 1}\n      - run: test\n");
        assert_eq!(
            key(&checkout),
            key(&checkout.replace("fetch-depth: 1", "fetch-depth: 2"))
        );
        let age = spec(&fixture("    env: {STOOP_MAX_AGE: 1h}\n", RUN));
        assert!(matches!(
            age.steps.last(),
            Some(StepSpec::Traced {
                max_age: Some(3600),
                ..
            })
        ));
    }
    #[test]
    fn inherited_static_settings_and_plan_overrides_fail_wide() {
        let base = fixture("", RUN);
        let age = base.replace("on: push\n", "on: push\nenv: {STOOP_MAX_AGE: 1h}\n");
        assert!(matches!(
            spec(&age).steps.last(),
            Some(StepSpec::Traced {
                max_age: Some(3600),
                ..
            })
        ));
        for name in ["STOOP_FULL", "STOOP_OFF"] {
            let text = base.replace("on: push\n", &format!("on: push\nenv: {{{name}: '1'}}\n"));
            assert!(spec(&text).blocked.unwrap().detail.contains(name));
        }
        for name in ["STOOP_FULL", "STOOP_OFF", "STOOP_MAX_AGE"] {
            for location in ["job", "step"] {
                let plan = if location == "job" {
                    format!("  plan:\n    env: {{{name}: ''}}\n    runs-on: ubuntu-latest\n    steps: []\n")
                } else {
                    format!("  plan:\n    runs-on: ubuntu-latest\n    steps:\n      - run: stoop plan\n        env: {{{name}: '0'}}\n")
                };
                let text = base.replace("jobs:\n", &format!("jobs:\n{plan}"));
                let w = parse("ci.yml", &text).unwrap();
                let specs = job_specs(&w, &GhCtx::from_parts(BTreeMap::new(), Value::Null), "plan");
                assert_eq!(specs.len(), 1);
                assert!(specs[0].blocked.as_ref().unwrap().detail.contains(name));
                assert!(specs[0].key.is_none());
            }
        }
    }

    #[test]
    fn spec_lists_running_action_references_and_job_images() {
        let steps = format!(
            "      - if: false\n        uses: actions/setup-node@v4\n        with: {{node-version: 20}}\n{RUN}"
        );
        let s = spec(&fixture(
            "    container: node:20\n    services:\n      cache:\n        image: redis:7\n",
            &steps,
        ));
        assert!(s.blocked.is_none(), "{:?}", s.blocked);
        assert_eq!(s.actions, vec!["actions/checkout@v4".to_string()]);
        assert_eq!(s.images, vec!["node:20".to_string(), "redis:7".to_string()]);
        let plain = spec(&fixture("", RUN));
        assert!(plain.images.is_empty());
    }
    #[test]
    fn user_allowlist_is_exact_and_preserves_action_inputs() {
        let make = |action: &str, extra: &str, allowed: &[String]| {
            let steps = format!("      - uses: {action}\n{extra}{RUN}");
            let w = parse("ci.yml", &fixture("", &steps)).unwrap();
            job_spec_with_allow(
                &w,
                &GhCtx::from_parts(BTreeMap::new(), Value::Null),
                "test",
                None,
                allowed,
            )
        };
        let allowed = vec!["EXAMPLE/tool".to_string()];
        assert!(make("example/tool@v1", "", &[]).blocked.is_some());
        let ok = make("example/tool@v1", "", &allowed);
        assert!(ok.blocked.is_none());
        assert!(make("example/tool-extra@v1", "", &allowed)
            .blocked
            .is_some());
        assert!(make(
            "example/tool@v1",
            "        with: {node-version-file: .nvmrc}\n",
            &allowed
        )
        .blocked
        .is_some());
        assert_ne!(ok.key, make("example/tool@v2", "", &allowed).key);
        assert_ne!(
            make("example/tool@v1", "        with: {mode: alpha}\n", &allowed).key,
            make("example/tool@v1", "        with: {mode: beta}\n", &allowed).key
        );
        assert!(make("example/tool@v2", "", &["example/tool@v1".into()])
            .blocked
            .is_some());
        assert!(make(
            "actions/setup-python@v4",
            "",
            &["actions/setup-python".into()]
        )
        .blocked
        .is_some());
    }
    #[test]
    fn allow_uses_errors_report_only_nonempty_entry_positions() {
        const SECRET: &str = "synthetic-secret-allow-uses";
        let cases = [
            (format!(", \n {SECRET}"), 1),
            (format!(", example/tool, , \n {SECRET}"), 2),
            (format!(", example/tool, , \n other/tool@v2, , {SECRET}"), 3),
            (format!("owner/repo@{SECRET}#invalid"), 1),
        ];
        for (raw, position) in cases {
            let error = parse_allow_uses(&raw).unwrap_err();
            assert!(!error.contains(SECRET), "secret leaked: {error}");
            assert_eq!(error, format!("invalid STOOP_ALLOW_USES entry {position}"));
        }

        assert_eq!(
            parse_allow_uses(", example/tool , \n , Example\\other@v2,\n").unwrap(),
            vec!["example/tool".to_string(), "Example\\other@v2".to_string()]
        );
        assert_eq!(
            parse_allow_uses("example/tool, ${{ secrets.SOME_SECRET }}").unwrap_err(),
            "STOOP_ALLOW_USES is an expression"
        );

        let text = fixture(
            &format!("    env: {{STOOP_ALLOW_USES: 'example/tool, , {SECRET}'}}\n"),
            RUN,
        );
        let workflow = parse("ci.yml", &text).unwrap();
        let planned = job_specs(
            &workflow,
            &GhCtx::from_parts(BTreeMap::new(), Value::Null),
            "plan",
        )
        .remove(0);
        assert!(planned.key.is_none());
        assert_eq!(
            planned.blocked.unwrap().detail,
            "invalid STOOP_ALLOW_USES entry 2"
        );
    }

    #[test]
    fn yaml_and_recorder_allowlists_make_the_same_key() {
        let text = fixture(
            "    env: {STOOP_ALLOW_USES: 'example/tool, unused/tool'}\n",
            &format!("      - uses: example/tool@v1\n{RUN}"),
        );
        let workflow = parse("ci.yml", &text).unwrap();
        let cx = GhCtx::from_parts(BTreeMap::new(), Value::Null);
        let planned = job_specs(&workflow, &cx, "plan").remove(0);
        let allowed = parse_allow_uses("example/tool").unwrap();
        let recorded = job_spec_with_allow(&workflow, &cx, "test", None, &allowed);
        assert!(planned.blocked.is_none());
        assert_eq!(planned.key, recorded.key);
        let dynamic = text.replace("example/tool, unused/tool", "${{ vars.ACTIONS }}");
        let dynamic = parse("ci.yml", &dynamic).unwrap();
        assert!(job_specs(&dynamic, &cx, "plan")[0]
            .blocked
            .as_ref()
            .unwrap()
            .detail
            .contains("STOOP_ALLOW_USES"));
    }

    #[test]
    fn working_directories_separate_traced_keys_and_match_recorder() {
        let text = fixture(
            "    defaults: {run: {working-directory: a}}\n",
            "      - run: 'npm test'\n      - run: 'npm test'\n        working-directory: b\n",
        );
        let s = spec(&text);
        assert!(s.blocked.is_none(), "{:?}", s.blocked);
        let keys: Vec<_> = s
            .steps
            .iter()
            .filter_map(|step| match step {
                StepSpec::Traced { key, .. } => Some(key.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(keys.len(), 2);
        assert_ne!(keys[0], keys[1]);
        let dir = std::env::temp_dir().join(format!("stoop-cwd-keys-{}", std::process::id()));
        let store = crate::proof::Store::new(dir.clone());
        let proof = crate::proof::Proof {
            created: crate::proof::now(),
            duration_ms: None,
            argv: vec![],
            cwd: Some(String::new()),
            scope: None,
            shell_identity: None,
            command_identity: None,
            actions_source: None,
            provenance: Some(crate::trace::Provenance::overlay()),
            env: BTreeMap::new(),
            inputs: vec![],
            collapsed_protected_read: false,
            outputs: vec![],
            removed: vec![],
            ignore: Some(vec![]),
            allow_network: Some(false),
            view: None,
            priors: Some(vec![]),
            unplannable: vec![],
            probes: BTreeMap::new(),
            env_excluded: vec![],
            restore: None,
            log: None,
            env_learned: None,
            env_relevance: None,
        };
        store.save(keys[0], proof).unwrap();
        assert_eq!(store.load(keys[0]).len(), 1);
        assert!(store.load(keys[1]).is_empty());
        assert_ne!(
            crate::stepkey::sh_key(b"cd a && npm test", "", &[], None),
            crate::stepkey::sh_key(b"cd b && npm test", "", &[], None)
        );
        std::fs::remove_dir_all(dir).unwrap();
        let root = Path::new("/repo");
        for (key, dir) in keys.iter().zip(["a", "b"]) {
            let actual_cwd = root.join(dir);
            let recorder_cwd = crate::pathutil::to_key(root, &actual_cwd);
            assert_eq!(
                *key,
                crate::stepkey::sh_key(b"npm test", &recorder_cwd, &[], None)
            );
        }
        let root_default = spec(&fixture("", "      - run: 'npm test'\n"));
        let key = root_default
            .steps
            .iter()
            .find_map(|s| match s {
                StepSpec::Traced { key, .. } => Some(key),
                _ => None,
            })
            .unwrap();
        assert_eq!(key, &crate::stepkey::sh_key(b"npm test", "", &[], None));
        let workflow_default = fixture("", "      - run: 'npm test'\n").replace(
            "    shell: stoop sh {0}\n",
            "    shell: stoop sh {0}\n    working-directory: a\n",
        );
        let wf_spec = spec(&workflow_default);
        let wf_key = wf_spec
            .steps
            .iter()
            .find_map(|s| match s {
                StepSpec::Traced { key, .. } => Some(key),
                _ => None,
            })
            .unwrap();
        assert_eq!(wf_key, &crate::stepkey::sh_key(b"npm test", "a", &[], None));
    }
    #[test]
    fn stoop_workflow_expression_allows_only_run_invariant_github_properties() {
        for property in [
            "event_name",
            "ref",
            "ref_name",
            "ref_type",
            "base_ref",
            "head_ref",
            "sha",
            "repository",
            "event",
            "run_id",
            "run_attempt",
            "workflow",
            "workflow_ref",
        ] {
            assert!(
                validate_stoop_expression(&format!("${{{{ github.{property} }}}}"), false).is_ok(),
                "{property}"
            );
        }
        for expression in [
            "${{ github.* }}",
            "${{ github['event_name'] }}",
            "${{ github }}",
            "${{ toJSON(github) }}",
            "${{ github.actor }}",
            "${{ github.ref_protected }}",
            "${{ github.job }}",
            "${{ github.action_path }}",
        ] {
            assert!(
                validate_stoop_expression(expression, false).is_err(),
                "{expression}"
            );
        }
        assert!(validate_stoop_expression("${{ github.event.action }}", false).is_ok());
        assert!(validate_stoop_expression("${{ format('{0}', 'github.job') }}", false).is_ok());
        assert!(validate_stoop_expression("${{ vars.NAME }}", true).is_err());
        assert!(validate_stoop_expression("${{ secrets.NAME }}", true).is_err());
    }
}

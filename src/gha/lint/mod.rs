//! Repository policy for the GitHub Actions integration.
mod shell;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::workflow;

const HELP: &str = "Usage: stoop gha lint [--config <path>] [--format text|json]";
const ACTION: &str = "jwaldrip/stoop";

/// The outer shell recorder must not cache a signed check. Reuse the
/// linter's quoting rules rather than matching words in comments or strings.
pub(crate) fn calls_check(script: &str) -> bool {
    if !script.contains("stoop") || !script.contains("check") {
        return false;
    }
    for line in script.lines() {
        let mut quote = None;
        let mut start = 0;
        for (i, ch) in line
            .char_indices()
            .chain(std::iter::once((line.len(), '\n')))
        {
            if let Some(q) = quote {
                if ch == q {
                    quote = None;
                }
                continue;
            }
            if matches!(ch, '\'' | '"') {
                quote = Some(ch);
                continue;
            }
            if !matches!(ch, ';' | '&' | '|' | '\n' | '#' | '>' | '<') {
                continue;
            }
            let command = line[start..i].trim();
            if command.contains("stoop") {
                let mut simple = command;
                while let Some((word, tail)) = simple.split_once(char::is_whitespace) {
                    if !word.contains('=')
                        && !matches!(word, "env" | "command" | "exec" | "if" | "then" | "do")
                    {
                        break;
                    }
                    simple = tail.trim_start();
                }
                if let Some(words) = shell::words(simple).or_else(|| {
                    shell::words(
                        &simple
                            .split_ascii_whitespace()
                            .take(2)
                            .collect::<Vec<_>>()
                            .join(" "),
                    )
                }) {
                    if let [exe, verb, ..] = words.as_slice() {
                        if Path::new(&exe.text).file_name() == Some(std::ffi::OsStr::new("stoop"))
                            && verb.text == "check"
                        {
                            return true;
                        }
                    }
                }
            }
            if ch == '#' {
                break;
            }
            start = i + ch.len_utf8();
        }
    }
    false
}

#[cfg(test)]
#[test]
fn signed_check_calls_are_commands_not_mentions() {
    assert!(calls_check(
        "set -e; '/bin/stoop' \"check\" run build # test"
    ));
    assert!(calls_check("CI=true stoop check run build"));
    assert!(!calls_check(
        "# stoop check run build\necho 'stoop check run test'"
    ));
    assert!(!calls_check("printf '%s' 'x; stoop check run test'"));
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u8,
    action: Action,
    #[serde(default)]
    coverage: Coverage,
    #[serde(default)]
    checks: Checks,
    #[serde(default)]
    shells: Shells,
    #[serde(default)]
    callers: Callers,
    #[serde(default)]
    scripts: Scripts,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    mode: String,
    pins: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    #[serde(default)]
    pending: Vec<String>,
    #[serde(default)]
    twins: Vec<Vec<String>>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checks {
    #[serde(default)]
    patterns: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Shells {
    #[serde(default)]
    prefixes: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Callers {
    #[serde(default)]
    scan: Vec<String>,
    #[serde(default)]
    allow: Vec<String>,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scripts {
    #[serde(default)]
    inputs: Vec<String>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
struct Finding {
    path: String,
    line: usize,
    rule: &'static str,
    message: String,
}

struct Workflow {
    path: String,
    text: String,
    root: Value,
    marks: HashMap<Vec<String>, usize>,
}
impl Workflow {
    fn line(&self, path: &[&str]) -> usize {
        let mut key: Vec<String> = path.iter().map(|v| (*v).to_owned()).collect();
        loop {
            if let Some(line) = self.marks.get(&key) {
                return *line;
            }
            if key.pop().is_none() {
                return 1;
            }
        }
    }
    fn jobs(&self) -> &serde_json::Map<String, Value> {
        self.root["jobs"].as_object().expect("validated workflow")
    }
}

pub(crate) fn command(args: &[OsString]) -> i32 {
    match execute(args) {
        Ok((format, findings)) => {
            if format == "json" {
                println!(
                    "{}",
                    json!({"schema":"stoop.gha.lint/1", "findings": findings})
                );
            } else {
                for f in &findings {
                    println!("{}:{}: {}: {}", f.path, f.line, f.rule, f.message);
                }
            }
            i32::from(!findings.is_empty())
        }
        Err(e) => {
            eprintln!("stoop: gha lint: {e}");
            2
        }
    }
}

fn execute(args: &[OsString]) -> Result<(String, Vec<Finding>), String> {
    let args = args
        .iter()
        .map(|s| s.to_str().ok_or("arguments must be UTF-8"))
        .collect::<Result<Vec<_>, _>>()?;
    if args.first() != Some(&"lint") {
        return Err(HELP.into());
    }
    let mut config = None;
    let mut format = None;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "--help" | "-h" if args.len() == 2 => {
                println!("{HELP}");
                return Ok(("text".into(), vec![]));
            }
            "--config" if config.is_none() && i + 1 < args.len() => {
                i += 1;
                config = Some(PathBuf::from(args[i]));
            }
            "--format" if format.is_none() && i + 1 < args.len() => {
                i += 1;
                format = Some(args[i]);
            }
            _ => return Err(HELP.into()),
        }
        i += 1;
    }
    let format = format.unwrap_or("text");
    if !matches!(format, "text" | "json") {
        return Err("format must be text or json".into());
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let root = cwd
        .ancestors()
        .find(|p| p.join(".git").exists())
        .unwrap_or(&cwd);
    let path = config.unwrap_or_else(|| root.join(".github/stoop.toml"));
    let content = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config: Config =
        toml::from_str(&content).map_err(|e| format!("{}: {e}", path.display()))?;
    let check_patterns = validate(&config)?;
    let findings = lint(root, &config, &check_patterns)?;
    Ok((format.into(), findings))
}

fn validate(config: &Config) -> Result<Vec<Regex>, String> {
    if config.version != 1 {
        return Err("config version must be 1".into());
    }
    if config.action.mode.is_empty()
        || config.action.pins.len() != 1
        || !sha(&config.action.pins[0])
    {
        return Err("action.mode must be nonempty and action.pins must contain exactly one full 40-digit SHA".into());
    }
    let mut seen = HashSet::new();
    for group in &config.coverage.twins {
        if group.len() < 2 {
            return Err("each coverage.twins group needs at least two jobs".into());
        }
        for member in group {
            if !job_id(member) || !seen.insert(member) {
                return Err(format!("invalid or repeated twin job: {member}"));
            }
        }
    }
    for pending in &config.coverage.pending {
        let Some((workflow, job)) = pending.rsplit_once('/') else {
            return Err(format!("invalid pending job: {pending}"));
        };
        if workflow.contains('/')
            || workflow.is_empty()
            || job.is_empty()
            || (job != "*" && !job_id(pending))
        {
            return Err(format!("invalid pending job: {pending}"));
        }
    }
    for path in config.callers.scan.iter().chain(&config.callers.allow) {
        let p = Path::new(path);
        if path.is_empty()
            || path.starts_with('!')
            || p.is_absolute()
            || p.components().any(|c| !matches!(c, Component::Normal(_)))
        {
            return Err(format!(
                "caller path must be a relative path or glob: {path}"
            ));
        }
    }
    for prefix in &config.shells.prefixes {
        if prefix.is_empty()
            || prefix.split_whitespace().any(|word| {
                !word
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
            })
        {
            return Err(format!("invalid shell prefix: {prefix}"));
        }
    }
    for input in &config.scripts.inputs {
        let Some((action, name)) = input.rsplit_once(':') else {
            return Err(format!("invalid script input: {input}"));
        };
        if !action.contains('/')
            || action.contains('@')
            || name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(format!("invalid script input: {input}"));
        }
    }
    let builtins = [
        r"\bnode\b[^;&|\n]*--test\b",
        r"\bpnpm\b[^;&|\n]*\b(?:test|lint|typecheck|build|check(?::[\w:-]+)?|test:[\w:-]+|proof:[\w:-]+)\b",
        r"\b(?:vitest|tsc|xcodebuild|gradlew|shellcheck|fastlane)\b",
        r"\b(?:cargo|go)\s+(?:test|check|clippy|vet|build)\b",
        r"\bterraform\s+(?:fmt|validate|plan)\b",
        r"\bbash\s+-n\b",
        r"\bpython3?\b[^;&|\n]*test",
        r"\bnode\s+\S*(?:test|check|verify|guard|lint|validate)[\w.-]*\.(?:m?js|cjs|ts)\b",
        r"\bdocker\s+(?:build|run)\b",
    ];
    builtins
        .iter()
        .copied()
        .chain(config.checks.patterns.iter().map(String::as_str))
        .map(|p| Regex::new(p).map_err(|e| format!("invalid checks pattern {p:?}: {e}")))
        .collect()
}
fn job_id(id: &str) -> bool {
    id.rsplit_once('/').is_some_and(|(file, job)| {
        !file.is_empty()
            && !file.contains('/')
            && (file.ends_with(".yml") || file.ends_with(".yaml"))
            && !job.is_empty()
            && job
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    })
}
fn sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
fn duration(value: &str) -> bool {
    let digits = value.strip_suffix(['s', 'm', 'h', 'd']).unwrap_or(value);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}
fn add(
    out: &mut Vec<Finding>,
    workflow: &Workflow,
    line: usize,
    rule: &'static str,
    message: impl Into<String>,
) {
    out.push(Finding {
        path: workflow.path.clone(),
        line: line.max(1),
        rule,
        message: message.into(),
    });
}
fn call_re() -> &'static Regex {
    static RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r#"(?:^|[\s;|&(/'"])(?:\./|[\w./-]*/)?stoop(?:[\s]|$)"#).unwrap()
    });
    &RE
}
fn looks_like_call(text: &str) -> bool {
    call_re().is_match(text)
}
fn input_allowed(config: &Config, step: &Value, name: &str) -> bool {
    let Some(action) = step
        .get("uses")
        .and_then(Value::as_str)
        .and_then(|v| v.rsplit_once('@').map(|v| v.0))
    else {
        return false;
    };
    config.scripts.inputs.iter().any(|v| {
        v.rsplit_once(':')
            .is_some_and(|(a, n)| a.eq_ignore_ascii_case(action) && n == name)
    })
}
fn scripts<'a>(config: &Config, step: &'a Value) -> Vec<(&'a str, &'a str)> {
    let mut out = Vec::new();
    if let Some(run) = step.get("run").and_then(Value::as_str) {
        out.push(("run", run));
    }
    if let Some(inputs) = step.get("with").and_then(Value::as_object) {
        for (name, value) in inputs {
            if input_allowed(config, step, name) {
                if let Some(value) = value.as_str() {
                    out.push((name, value));
                }
            }
        }
    }
    out
}
fn setup(step: &Value) -> bool {
    step.get("uses")
        .and_then(Value::as_str)
        .and_then(|s| s.split_once('@'))
        .is_some_and(|(name, _)| name.eq_ignore_ascii_case(ACTION))
}
fn covered(config: &Config, job: &Value) -> bool {
    job.get("steps")
        .and_then(Value::as_array)
        .is_some_and(|steps| {
            steps.iter().any(|step| {
                setup(step)
                    || scripts(config, step)
                        .iter()
                        .any(|(_, text)| looks_like_call(text))
            })
        })
}
fn has_stoop_env(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            (k == "env"
                && v.as_object()
                    .is_some_and(|m| m.keys().any(|k| k.starts_with("STOOP_"))))
                || has_stoop_env(v)
        }),
        Value::Array(a) => a.iter().any(has_stoop_env),
        _ => false,
    }
}
fn stray(value: &Value, config: &Config, step: Option<&Value>, path: &mut Vec<String>) -> bool {
    match value {
        Value::String(s) => {
            let allowed = path.last().is_some_and(|v| v == "run") && path.len() == 1
                || path.len() == 2
                    && path[0] == "with"
                    && step.is_some_and(|st| input_allowed(config, st, &path[1]));
            !allowed && looks_like_call(s)
        }
        Value::Array(a) => a.iter().enumerate().any(|(i, v)| {
            path.push(i.to_string());
            let r = stray(v, config, step, path);
            path.pop();
            r
        }),
        Value::Object(m) => m.iter().any(|(k, v)| {
            path.push(k.clone());
            let r = looks_like_call(k) || stray(v, config, step, path);
            path.pop();
            r
        }),
        _ => false,
    }
}
fn permitted(permissions: Option<&Value>, name: &str) -> bool {
    matches!(permissions, Some(Value::String(s)) if s == "write-all")
        || permissions
            .and_then(|v| v.get(name))
            .and_then(Value::as_str)
            == Some("write")
}
fn events(workflow: &Workflow) -> Vec<(String, Value)> {
    let on = workflow
        .root
        .get("on")
        .or_else(|| workflow.root.get("true"));
    match on {
        Some(Value::String(s)) => vec![(s.clone(), Value::Null)],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(|s| (s.to_string(), Value::Null))
            .collect(),
        Some(Value::Object(m)) => m.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
        _ => vec![],
    }
}
fn default_branch(root: &Path) -> Option<String> {
    if let Some(branch) = std::env::var_os("GITHUB_EVENT_PATH")
        .and_then(|p| fs::read(p).ok())
        .and_then(|s| serde_json::from_slice::<Value>(&s).ok())
        .and_then(|v| {
            v.pointer("/repository/default_branch")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| !s.is_empty())
    {
        return Some(branch);
    }
    let out = Command::new("git")
        .args([
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ])
        .current_dir(root)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout)
        .ok()?
        .trim()
        .strip_prefix("origin/")
        .map(str::to_owned)
}
fn trigger_recording_events(workflow: &Workflow, default: Option<&str>) -> u8 {
    events(workflow)
        .into_iter()
        .fold(0, |mask, (event, spec)| match event.as_str() {
            "schedule" => mask | 2,
            "workflow_dispatch" => mask | 4,
            "push" => {
                let Some(default) = default else {
                    return mask;
                };
                let branches = spec.get("branches").and_then(Value::as_array);
                let ignored = spec.get("branches-ignore").and_then(Value::as_array);
                let matches = branches.is_none_or(|list| {
                    list.iter()
                        .filter_map(Value::as_str)
                        .fold(false, |included, filter| {
                            if let Some(exclusion) = filter.strip_prefix('!') {
                                included && !pattern(exclusion, default)
                            } else {
                                included || pattern(filter, default)
                            }
                        })
                }) && ignored.is_none_or(|list| {
                    !list
                        .iter()
                        .filter_map(Value::as_str)
                        .any(|filter| pattern(filter, default))
                });
                let tags_only = (spec.get("tags").is_some() || spec.get("tags-ignore").is_some())
                    && branches.is_none()
                    && ignored.is_none();
                if matches && !tags_only {
                    mask | 1
                } else {
                    mask
                }
            }
            _ => mask,
        })
}
fn job_recording_events(job: &Value, events: u8) -> u8 {
    match job.get("if") {
        None | Some(Value::Bool(true)) => events,
        Some(Value::Bool(false)) => 0,
        Some(Value::String(expression)) => {
            let inner = expression
                .trim()
                .strip_prefix("${{")
                .and_then(|s| s.strip_suffix("}}"))
                .unwrap_or(expression)
                .trim();
            if matches!(inner, "true" | "success()" | "always()" | "!cancelled()") {
                return events;
            }
            static EVENT: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(r#"^\s*(?:\$\{\{\s*)?github\.event_name\s*(==|!=)\s*['"]([^'"]+)['"]\s*(?:\}\})?\s*$"#).unwrap()
            });
            if let Some(capture) = EVENT.captures(expression) {
                let bit = match &capture[2] {
                    "push" => 1,
                    "schedule" => 2,
                    "workflow_dispatch" => 4,
                    _ => 0,
                };
                if &capture[1] == "==" {
                    events & bit
                } else {
                    events & !bit
                }
            } else {
                0
            }
        }
        _ => 0,
    }
}
fn trusted_triggers(workflow: &Workflow, default: Option<&str>) -> bool {
    let ev = events(workflow);
    !ev.is_empty()
        && ev.into_iter().all(|(event, spec)| match event.as_str() {
            "schedule" => true,
            "push" => default.is_some_and(|branch| {
                spec.as_object().is_some_and(|m| {
                    m.keys()
                        .all(|k| matches!(k.as_str(), "branches" | "paths" | "paths-ignore"))
                        && m.get("branches")
                            .and_then(Value::as_array)
                            .is_some_and(|v| v.len() == 1 && v[0].as_str() == Some(branch))
                })
            }),
            _ => false,
        })
}
fn workflow_target(job: &Value) -> Option<&str> {
    job.get("uses")
        .and_then(Value::as_str)?
        .strip_prefix("./.github/workflows/")
}
fn workflow_recording_events(
    name: &str,
    workflows: &BTreeMap<String, Workflow>,
    default: Option<&str>,
    seen: &mut HashSet<String>,
) -> u8 {
    if !seen.insert(name.to_string()) {
        return 0;
    }
    let Some(w) = workflows.get(name) else {
        return 0;
    };
    let mut result = trigger_recording_events(w, default);
    for (caller, workflow) in workflows {
        for job in workflow
            .jobs()
            .values()
            .filter(|job| workflow_target(job) == Some(name))
        {
            let caller_events = workflow_recording_events(caller, workflows, default, seen);
            result |= job_recording_events(job, caller_events);
        }
    }
    seen.remove(name);
    result
}
fn workflow_has_covered(
    name: &str,
    workflows: &BTreeMap<String, Workflow>,
    config: &Config,
    seen: &mut HashSet<String>,
) -> bool {
    if !seen.insert(name.to_string()) {
        return false;
    }
    workflows.get(name).is_some_and(|w| {
        w.jobs().values().any(|job| {
            covered(config, job)
                || workflow_target(job)
                    .is_some_and(|target| workflow_has_covered(target, workflows, config, seen))
        })
    })
}
fn pattern(p: &str, s: &str) -> bool {
    // A double-star followed by slash can also match zero directories.
    if let Some((before, after)) = p.split_once("**/") {
        if pattern(&format!("{before}{after}"), s) {
            return true;
        }
    }
    crate::ignore::glob(p.as_bytes(), s.as_bytes())
}
fn pending(config: &Config, file: &str, job: &str) -> bool {
    config
        .coverage
        .pending
        .iter()
        .any(|id| id == &format!("{file}/{job}") || id == &format!("{file}/*"))
}
fn exemption(w: &Workflow, line: usize) -> bool {
    let lines: Vec<_> = w.text.lines().collect();
    let job_comment = line
        .checked_sub(2)
        .and_then(|n| lines.get(n))
        .is_some_and(|s| valid_comment(s, "exempt", false));
    let jobs_line = w.line(&["jobs"]);
    job_comment
        || lines
            .iter()
            .take(jobs_line.saturating_sub(1))
            .any(|s| valid_comment(s, "exempt", false))
}
fn annotation(line: &str) -> Option<&str> {
    line.trim()
        .strip_prefix('#')?
        .trim_start()
        .strip_prefix("stoop:")
        .map(str::trim)
}
fn valid_comment(line: &str, kind: &str, require_path: bool) -> bool {
    let Some(comment) = annotation(line) else {
        return false;
    };
    let Some((label, fact)) = comment.split_once(" -- ") else {
        return false;
    };
    let fact = fact.trim();
    if label.trim() != kind || fact.is_empty() {
        return false;
    }
    static PATH: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?:[\w.-]+/[^\s]+|[\w.-]+\.[A-Za-z0-9]+|[\w./-]+:\d+)").unwrap()
    });
    !require_path || PATH.is_match(fact)
}
fn comments_before(lines: &[&str], position: usize) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut i = position.saturating_sub(1);
    while i > 0 {
        let line = lines[i - 1];
        if annotation(line).is_none() {
            break;
        }
        found.push((i, line.to_string()));
        i -= 1;
    }
    found.reverse();
    found
}

#[derive(Clone)]
struct JobScope {
    id: String,
    scope: String,
    recording: bool,
    path: String,
    line: usize,
}
fn lint(root: &Path, config: &Config, patterns: &[Regex]) -> Result<Vec<Finding>, String> {
    let directory = root.join(".github/workflows");
    let mut workflows = BTreeMap::new();
    let mut bad_breaks = Vec::new();
    let mut entries = fs::read_dir(&directory)
        .map_err(|e| format!("{}: {e}", directory.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        if !matches!(
            path.extension().and_then(|v| v.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        if !entry.file_type().map_err(|e| e.to_string())?.is_file() {
            return Err(format!(
                "{}: workflow must be a regular file",
                path.display()
            ));
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "workflow filename must be UTF-8")?;
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let relative = format!(".github/workflows/{name}");
        let before = bad_breaks.len();
        check_yaml_breaks(&relative, &text, &mut bad_breaks);
        if bad_breaks.len() != before {
            continue;
        }
        let (value, marks) =
            workflow::parse_marked(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        if !value.get("jobs").is_some_and(Value::is_object) {
            return Err(format!("{}: workflow jobs must be a map", path.display()));
        }
        workflows.insert(
            name,
            Workflow {
                path: format!(".github/workflows/{}", entry.file_name().to_string_lossy()),
                text,
                root: value,
                marks,
            },
        );
    }
    if !bad_breaks.is_empty() {
        bad_breaks.sort();
        return Ok(bad_breaks);
    }
    let default = default_branch(root);
    let mut out = Vec::new();
    let mut scopes = Vec::new();
    for (filename, w) in &workflows {
        let any_covered = workflow_has_covered(filename, &workflows, config, &mut HashSet::new());
        if any_covered {
            for (event, _) in events(w) {
                if matches!(
                    event.as_str(),
                    "pull_request_target" | "workflow_run" | "issue_comment"
                ) {
                    add(
                        &mut out,
                        w,
                        w.line(&["on"]),
                        "G6",
                        format!("{event} cannot run a covered workflow"),
                    );
                }
            }
            if has_stoop_env(w.root.get("env").unwrap_or(&Value::Null))
                || w.root
                    .get("env")
                    .and_then(Value::as_object)
                    .is_some_and(|env| env.keys().any(|k| k.starts_with("STOOP_")))
            {
                add(
                    &mut out,
                    w,
                    w.line(&["env"]),
                    "G5",
                    "workflow environment sets STOOP_* directly",
                );
            }
            for field in ["on", "defaults", "env", "concurrency"] {
                if w.root
                    .get(field)
                    .is_some_and(|v| stray(v, config, None, &mut vec![]))
                {
                    add(
                        &mut out,
                        w,
                        w.line(&[field]),
                        "G5",
                        format!("{field} invokes stoop outside a script"),
                    );
                }
            }
        }
        for (id, job) in w.jobs() {
            let job_line = w.line(&["jobs", id]);
            let is_covered = covered(config, job);
            let target = workflow_target(job);
            let is_caller = target
                .is_some_and(|t| workflow_has_covered(t, &workflows, config, &mut HashSet::new()));
            if job.as_object().is_some_and(|fields| {
                fields
                    .iter()
                    .any(|(key, value)| key != "steps" && stray(value, config, None, &mut vec![]))
            }) {
                add(
                    &mut out,
                    w,
                    job_line,
                    "G5",
                    "stoop may be called only from run or configured script inputs",
                );
            }
            if let Some(steps) = job.get("steps").and_then(Value::as_array) {
                for (index, step) in steps.iter().enumerate() {
                    if stray(step, config, Some(step), &mut vec![]) {
                        add(
                            &mut out,
                            w,
                            w.line(&["jobs", id, "steps", &index.to_string()]),
                            "G5",
                            "stoop may be called only from run or configured script inputs",
                        );
                    }
                }
            }
            if !is_covered
                && target.is_none()
                && !exemption(w, job_line)
                && !pending(config, filename, id)
            {
                add(
                    &mut out,
                    w,
                    job_line,
                    "G4",
                    format!(
                        "job {id} is not covered, exempt, pending, or a reusable-workflow call"
                    ),
                );
            }
            if is_covered || is_caller {
                let permissions = job.get("permissions").or_else(|| w.root.get("permissions"));
                if !permitted(permissions, "id-token") {
                    add(
                        &mut out,
                        w,
                        job_line,
                        "G6",
                        format!("job {id} requires id-token: write"),
                    );
                }
                if permitted(permissions, "contents") && !trusted_triggers(w, default.as_deref()) {
                    add(
                        &mut out,
                        w,
                        job_line,
                        "G6",
                        format!(
                            "job {id} has contents: write without default-branch-only triggers"
                        ),
                    );
                }
            }
            if !is_covered {
                continue;
            }
            let steps = job
                .get("steps")
                .and_then(Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let setups: Vec<_> = steps
                .iter()
                .enumerate()
                .filter(|(_, step)| setup(step))
                .collect();
            let first_call = steps.iter().position(|step| {
                scripts(config, step)
                    .iter()
                    .any(|(_, s)| looks_like_call(s))
            });
            if setups.len() != 1
                || first_call.is_none()
                || setups
                    .first()
                    .zip(first_call)
                    .is_some_and(|((i, _), call)| *i >= call)
            {
                add(
                    &mut out,
                    w,
                    job_line,
                    "G1",
                    format!("job {id} needs exactly one setup before its first stoop command"),
                );
            }
            if let Some((index, setup)) = setups.first() {
                let uses = setup["uses"].as_str().unwrap_or("");
                let pin = uses.rsplit_once('@').map(|(_, pin)| pin).unwrap_or("");
                let input = setup.get("with").and_then(Value::as_object);
                let allowed = ["mode", "scope", "lookup-timeout", "dtrace"];
                let scope = input.and_then(|v| v.get("scope")).and_then(Value::as_str);
                let valid_scope = scope.is_some_and(|s| {
                    !s.is_empty()
                        && s.len() <= 128
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                });
                if !sha(pin)
                    || !pin.eq_ignore_ascii_case(&config.action.pins[0])
                    || setup.get("if").is_some()
                    || setup.get("continue-on-error").is_some()
                    || input.is_none_or(|v| {
                        v.keys().any(|k| !allowed.contains(&k.as_str()))
                            || v.get("mode").and_then(Value::as_str)
                                != Some(config.action.mode.as_str())
                    })
                    || !valid_scope
                {
                    add(&mut out, w, w.line(&["jobs", id, "steps", &index.to_string()]), "G1", "setup must use the configured SHA and mode, a literal scope, allowed inputs, and no conditional or continue-on-error");
                }
                if let Some(scope) = scope.filter(|_| valid_scope) {
                    scopes.push(JobScope {
                        id: format!("{filename}/{id}"),
                        scope: scope.to_string(),
                        recording: job_recording_events(
                            job,
                            workflow_recording_events(
                                filename,
                                &workflows,
                                default.as_deref(),
                                &mut HashSet::new(),
                            ),
                        ) != 0,
                        path: w.path.clone(),
                        line: job_line,
                    });
                }
            }
            if has_stoop_env(job) {
                add(
                    &mut out,
                    w,
                    job_line,
                    "G5",
                    format!("job {id} sets STOOP_* directly"),
                );
            }
            if job
                .get("continue-on-error")
                .is_some_and(|v| v != &Value::Bool(false))
                || !shell::safe_env(w.root.get("env"))
                || !shell::safe_env(job.get("env"))
                || !shell::safe_env(job.pointer("/container/env"))
                || !safe_defaults(w.root.get("defaults"))
                || !safe_defaults(job.get("defaults"))
                || !safe_container(job.get("container"))
            {
                add(&mut out, w, job_line, "G7", format!("job {id} has an unsafe environment, defaults, container, or continue-on-error"));
            }
            let windows = job
                .get("runs-on")
                .is_some_and(|v| v.to_string().to_ascii_lowercase().contains("windows"));
            let mut script_annotations = BTreeSet::new();
            for (index, step) in steps.iter().enumerate() {
                let idx = index.to_string();
                let step_line = w.line(&["jobs", id, "steps", &idx]);
                let uses = step
                    .get("uses")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if (uses.starts_with("actions/cache@")
                    || uses.starts_with("actions/cache/restore@")
                    || uses.starts_with("actions/cache/save@"))
                    && step.get("with").is_some_and(|v| {
                        v.get("path")
                            .is_some_and(|p| p.to_string().to_ascii_lowercase().contains("stoop"))
                            || v.get("key").is_some_and(|k| {
                                k.to_string().to_ascii_lowercase().contains("stoop-")
                            })
                            || v.get("restore-keys").is_some_and(|k| {
                                k.to_string().to_ascii_lowercase().contains("stoop-")
                            })
                    })
                {
                    add(
                        &mut out,
                        w,
                        step_line,
                        "G5",
                        "cache steps cannot use the stoop store or stoop- keys",
                    );
                }
                if stray(step, config, Some(step), &mut vec![]) {
                    add(
                        &mut out,
                        w,
                        step_line,
                        "G5",
                        "stoop may be called only from run or configured script inputs",
                    );
                }
                let shell = step
                    .get("shell")
                    .or_else(|| job.pointer("/defaults/run/shell"))
                    .or_else(|| w.root.pointer("/defaults/run/shell"));
                for (field, text) in scripts(config, step) {
                    let field_line = if field == "run" {
                        w.line(&["jobs", id, "steps", &idx, "run"])
                    } else {
                        w.line(&["jobs", id, "steps", &idx, "with", field])
                    };
                    if looks_like_call(text) {
                        let safe = text
                            .bytes()
                            .all(|b| b == b'\n' || b == b'\t' || (b' '..=b'~').contains(&b))
                            && !text.contains("${{")
                            && shell::safe_env(step.get("env"))
                            && step
                                .get("continue-on-error")
                                .is_none_or(|v| v == &Value::Bool(false))
                            && (field != "run"
                                || shell::safe_shell(shell, &config.shells.prefixes, windows));
                        if !safe {
                            add(&mut out, w, field_line, "G7", "a stoop script needs printable ASCII, no expressions, a safe environment, and bash with errexit");
                        }
                    }
                    inspect_script(
                        w,
                        job,
                        text,
                        field_line,
                        patterns,
                        &mut out,
                        &mut script_annotations,
                    );
                }
            }
            let next_job = w
                .jobs()
                .keys()
                .map(|next| w.line(&["jobs", next]))
                .filter(|line| *line > job_line)
                .min()
                .unwrap_or(w.text.lines().count() + 1);
            for (offset, line) in w
                .text
                .lines()
                .enumerate()
                .skip(job_line)
                .take(next_job.saturating_sub(job_line + 1))
            {
                let number = offset + 1;
                let next_is_job = w
                    .jobs()
                    .keys()
                    .any(|next| w.line(&["jobs", next]) == number + 1);
                if annotation(line).is_some()
                    && !script_annotations.contains(&number)
                    && !(next_is_job && valid_comment(line, "exempt", false))
                {
                    add(&mut out, w, number, "G3", "orphan stoop annotation");
                }
            }
        }
    }
    check_scopes(config, &scopes, &mut out);
    scan_actions(root, &mut out)?;
    scan_callers(root, config, &mut out)?;
    out.sort();
    out.dedup();
    Ok(out)
}

fn safe_defaults(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Object(m)) => m.iter().all(|(k, v)| {
            !k.contains("${{")
                && (k != "run" || v.is_null() || v.is_object())
                && shell::literal(Some(v))
        }),
        _ => false,
    }
}
fn safe_container(value: Option<&Value>) -> bool {
    shell::literal(value) && shell::safe_env(value.and_then(|v| v.get("env")))
}
fn check_yaml_breaks(path: &str, text: &str, out: &mut Vec<Finding>) {
    let mut line = 1;
    let mut bad_lines = BTreeSet::new();
    for (i, c) in text.char_indices() {
        if matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}')
            || (c == '\r' && text.as_bytes().get(i + 1) != Some(&b'\n'))
        {
            bad_lines.insert(line);
        }
        if c == '\n' {
            line += 1;
        }
    }
    for line in bad_lines {
        out.push(Finding {
            path: path.into(),
            line,
            rule: "G8",
            message: "YAML contains a line break interpreted differently by YAML 1.1".into(),
        });
    }
}
fn scan_actions(root: &Path, out: &mut Vec<Finding>) -> Result<(), String> {
    let directory = root.join(".github/actions");
    if !directory.exists() {
        return Ok(());
    }
    for (path, full) in walk(root, &directory)? {
        if !matches!(
            full.file_name().and_then(|s| s.to_str()),
            Some("action.yml" | "action.yaml")
        ) {
            continue;
        }
        let text = fs::read_to_string(&full).map_err(|e| format!("{path}: {e}"))?;
        check_yaml_breaks(&path, &text, out);
        if out
            .last()
            .is_some_and(|finding| finding.path == path && finding.rule == "G8")
        {
            continue;
        }
        let (document, _) = workflow::parse_marked(&text).map_err(|e| format!("{path}: {e}"))?;
        if stray(
            &document,
            &Config {
                version: 1,
                action: Action {
                    mode: String::new(),
                    pins: vec![],
                },
                coverage: Coverage::default(),
                checks: Checks::default(),
                shells: Shells::default(),
                callers: Callers::default(),
                scripts: Scripts::default(),
            },
            None,
            &mut vec![],
        ) {
            out.push(Finding {
                path,
                line: 1,
                rule: "G5",
                message: "actions cannot invoke stoop outside covered workflow scripts".into(),
            });
        }
    }
    Ok(())
}
fn walk(root: &Path, directory: &Path) -> Result<Vec<(String, PathBuf)>, String> {
    let mut pending = vec![directory.to_path_buf()];
    let mut files = Vec::new();
    while let Some(dir) = pending.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let ty = entry.file_type().map_err(|e| e.to_string())?;
            let full = entry.path();
            let rel = full
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("caller path must be UTF-8")?
                .replace('\\', "/");
            if entry.file_name() == ".git" {
                continue;
            }
            if ty.is_symlink() {
                return Err(format!("{rel}: cannot scan symlinks"));
            }
            if ty.is_dir() {
                pending.push(full);
            } else if ty.is_file() {
                files.push((rel, full));
            }
        }
    }
    files.sort();
    Ok(files)
}
fn scan_callers(root: &Path, config: &Config, out: &mut Vec<Finding>) -> Result<(), String> {
    if config.callers.scan.is_empty() {
        return Ok(());
    }
    let listing = Command::new("git")
        .args([
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ])
        .current_dir(root)
        .output();
    let files = match listing {
        Ok(output) if output.status.success() => {
            let listing =
                String::from_utf8(output.stdout).map_err(|_| "caller paths must be UTF-8")?;
            listing
                .split('\0')
                .filter(|p| !p.is_empty())
                .map(|p| (p.to_string(), root.join(p)))
                .collect()
        }
        _ => walk(root, root)?,
    };
    for (path, full) in files {
        let scanned = config.callers.scan.iter().any(|p| {
            pattern(p, &path) || path.starts_with(&format!("{}/", p.trim_end_matches('/')))
        });
        if !scanned || config.callers.allow.iter().any(|p| pattern(p, &path)) {
            continue;
        }
        if fs::symlink_metadata(&full)
            .map_err(|e| format!("{path}: {e}"))?
            .file_type()
            .is_symlink()
        {
            return Err(format!("{path}: cannot scan symlinks"));
        }
        let bytes = fs::read(&full).map_err(|e| format!("{path}: {e}"))?;
        let text = String::from_utf8_lossy(&bytes);
        for (i, line) in text.lines().enumerate() {
            if looks_like_call(line) {
                out.push(Finding {
                    path: path.clone(),
                    line: i + 1,
                    rule: "G10",
                    message: "only allowlisted files may invoke stoop".into(),
                });
            }
        }
    }
    Ok(())
}
fn check_scopes(config: &Config, scopes: &[JobScope], out: &mut Vec<Finding>) {
    let mut by_scope: BTreeMap<&str, Vec<&JobScope>> = BTreeMap::new();
    for scope in scopes {
        by_scope.entry(&scope.scope).or_default().push(scope);
    }
    for (scope, jobs) in &by_scope {
        if jobs.len() > 1
            && !config
                .coverage
                .twins
                .iter()
                .any(|group| jobs.iter().all(|job| group.contains(&job.id)))
        {
            let job = jobs[0];
            out.push(Finding {
                path: job.path.clone(),
                line: job.line,
                rule: "G9",
                message: format!("scope {scope} is shared by jobs that are not declared twins"),
            });
        }
        if !jobs.iter().any(|job| job.recording) {
            let job = jobs[0];
            out.push(Finding {
                path: job.path.clone(),
                line: job.line,
                rule: "G9",
                message: format!("scope {scope} has no job that can record"),
            });
        }
    }
    for group in &config.coverage.twins {
        let found: Vec<_> = scopes
            .iter()
            .filter(|scope| group.contains(&scope.id))
            .collect();
        if let Some(first) = found.first() {
            if found.iter().any(|job| job.scope != first.scope) {
                out.push(Finding {
                    path: first.path.clone(),
                    line: first.line,
                    rule: "G9",
                    message: "declared twins must use the same scope".into(),
                });
            }
        }
    }
}

fn inspect_script(
    w: &Workflow,
    job: &Value,
    script: &str,
    field_line: usize,
    patterns: &[Regex],
    out: &mut Vec<Finding>,
    script_annotations: &mut BTreeSet<usize>,
) {
    let lines: Vec<_> = w.text.lines().collect();
    let mut source_cursor = field_line;
    let mut source = Vec::new();
    let mut annotations = comments_before(&lines, field_line);
    let single_line = script.lines().count() == 1;
    for (n, line) in script.lines().enumerate() {
        let pos = if single_line
            && lines
                .get(field_line.saturating_sub(1))
                .is_some_and(|s| !s.trim_end().ends_with('|') && !s.trim_end().ends_with('>'))
        {
            field_line
        } else {
            let found = lines
                .iter()
                .enumerate()
                .skip(source_cursor)
                .find(|(_, raw)| raw.trim() == line.trim())
                .map(|(i, _)| i + 1)
                .unwrap_or(field_line + n + 1);
            source_cursor = found;
            found
        };
        if annotation(line).is_some() {
            annotations.push((pos, line.to_string()));
        }
        source.push((pos, line));
    }
    let mut used = BTreeSet::new();
    let has_call = looks_like_call(script);
    for (i, (line_number, raw)) in source.iter().enumerate() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            if looks_like_call(line) {
                add(
                    out,
                    w,
                    *line_number,
                    "G7",
                    "a comment cannot contain a stoop invocation",
                );
            }
            continue;
        }
        static ASSIGNMENT: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
            Regex::new(r"(?:^|[\s;])(?:STOOP_[A-Za-z0-9_]*=|export\s+STOOP_[A-Za-z0-9_]*(?:=|\b))")
                .unwrap()
        });
        if ASSIGNMENT.is_match(line) {
            add(
                out,
                w,
                *line_number,
                "G5",
                "scripts cannot assign or export STOOP_* variables",
            );
        }
        let mut adjacent = Vec::new();
        let mut before = i;
        while before > 0 && annotation(source[before - 1].1).is_some() {
            before -= 1;
        }
        for (pos, value) in &source[before..i] {
            adjacent.push((*pos, value.to_string()));
        }
        if i == 0 {
            adjacent.extend(comments_before(&lines, field_line));
        }
        if !looks_like_call(line) {
            if patterns.iter().any(|p| p.is_match(line)) {
                if let Some((pos, _)) = adjacent.iter().find(|(_, c)| {
                    valid_comment(c, "unwrapped", false) || valid_comment(c, "delegated", true)
                }) {
                    used.insert(*pos);
                } else {
                    add(
                        out,
                        w,
                        *line_number,
                        "G3",
                        "check needs stoop run or an adjacent unwrapped or delegated annotation",
                    );
                }
            }
            if has_call && shell::words(line).is_none() {
                add(
                    out,
                    w,
                    *line_number,
                    "G7",
                    "every line in a stoop script must be one simple command",
                );
            }
            continue;
        }
        if line.contains("{changed") {
            add(
                out,
                w,
                *line_number,
                "G2",
                "changed placeholders are not permitted",
            );
            continue;
        }
        let Some(words) = shell::words(line) else {
            add(
                out,
                w,
                *line_number,
                "G7",
                "a stoop script line must be one simple command",
            );
            continue;
        };
        if call_re().find_iter(line).count() != 1 {
            add(
                out,
                w,
                *line_number,
                "G7",
                "nested stoop invocations are not permitted",
            );
            continue;
        }
        if words.len() < 2
            || words[0].text != "stoop"
            || words[1].text != "run"
            || words[0].raw != "stoop"
            || words[1].raw != "run"
        {
            add(
                out,
                w,
                *line_number,
                "G2",
                "only the literal stoop run command is permitted",
            );
            continue;
        }
        let mut index = 2;
        let mut flags = Vec::new();
        let mut valid = true;
        while index < words.len() && words[index].text != "--" {
            let flag = words[index].text.as_str();
            if flag == "--allow-network" {
                flags.push((flag, None));
                index += 1;
            } else if flag == "--enable-ci-env" {
                index += 1;
            } else if flag == "--env"
                && words
                    .get(index + 1)
                    .is_some_and(|v| environment_name(&v.text))
            {
                index += 2;
            } else if [
                "--probe",
                "--ignore",
                "--ignore-env",
                "--max-age",
                "--restore",
            ]
            .contains(&flag)
            {
                if index + 1 >= words.len()
                    || words[index + 1].text.is_empty()
                    || words[index + 1].text == "--"
                {
                    valid = false;
                    break;
                }
                let arg = &words[index + 1];
                if flag == "--probe"
                    && !(arg.raw.starts_with('\'') && arg.raw.ends_with('\'') && arg.raw.len() > 2)
                {
                    valid = false;
                    break;
                }
                if flag == "--ignore-env" && !environment_name(&arg.text) {
                    valid = false;
                    break;
                }
                if flag == "--max-age" && !duration(&arg.text) {
                    valid = false;
                    break;
                }
                flags.push((flag, Some(arg.text.as_str())));
                index += 2;
            } else {
                valid = false;
                break;
            }
        }
        if !valid
            || index + 1 >= words.len()
            || words[index].text != "--"
            || words[index + 1..]
                .iter()
                .any(|v| v.text.contains("{changed"))
        {
            add(
                out,
                w,
                *line_number,
                "G2",
                "invalid stoop run flags, missing command, or changed placeholder",
            );
            continue;
        }
        for &(flag, argument) in &flags {
            let full_label = argument.map(|value| format!("{flag} {value}"));
            let annotation = adjacent.iter().find(|(position, comment)| {
                !used.contains(position)
                    && (valid_comment(comment, flag, true)
                        || full_label
                            .as_ref()
                            .is_some_and(|label| valid_comment(comment, label, true)))
            });
            if let Some((pos, _)) = annotation {
                used.insert(*pos);
            } else {
                add(
                    out,
                    w,
                    *line_number,
                    "G3",
                    format!("{flag} needs an adjacent annotation with path evidence"),
                );
            }
        }
        if flags.iter().any(|(flag, _)| *flag == "--restore") {
            let runner = job
                .get("runs-on")
                .map(Value::to_string)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if job.get("environment").is_some()
                || job.to_string().contains("secrets.")
                || w.root
                    .get("env")
                    .is_some_and(|env| env.to_string().contains("secrets."))
                || runner.contains("macos")
                || runner.contains("windows")
                || runner.contains("${{")
                || flags
                    .iter()
                    .any(|(flag, _)| *flag == "--probe" || *flag == "--allow-network")
            {
                add(out, w, *line_number, "G11", "--restore is forbidden in privileged, macOS, Windows, probe, or networked jobs");
            }
        }
    }
    for (pos, comment) in annotations {
        script_annotations.insert(pos);
        if !used.contains(&pos) && annotation(&comment).is_some() {
            add(out, w, pos, "G3", "orphan stoop annotation");
        }
    }
}

use crate::ci::model::Entry;
use crate::gha::workflow::{parse, parse_marked};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use yaml_rust2::parser::{Event, EventReceiver, Parser};

#[derive(Default)]
struct UniqueKeys {
    stack: Vec<Frame>,
    error: Option<String>,
}
enum Frame {
    Map {
        expecting_key: bool,
        keys: HashSet<String>,
    },
    Seq,
}
impl UniqueKeys {
    fn consume_value(&mut self) {
        if let Some(Frame::Map { expecting_key, .. }) = self.stack.last_mut() {
            if *expecting_key {
                self.error = Some("complex YAML keys are not supported".into());
            } else {
                *expecting_key = true;
            }
        }
    }
}
impl EventReceiver for UniqueKeys {
    fn on_event(&mut self, event: Event) {
        match event {
            Event::Scalar(value, ..) => match self.stack.last_mut() {
                Some(Frame::Map {
                    expecting_key,
                    keys,
                }) if *expecting_key => {
                    if !keys.insert(value) {
                        self.error = Some("duplicate YAML key".into());
                    }
                    *expecting_key = false;
                }
                _ => self.consume_value(),
            },
            Event::MappingStart(..) => {
                self.consume_value();
                self.stack.push(Frame::Map {
                    expecting_key: true,
                    keys: HashSet::new(),
                });
            }
            Event::SequenceStart(..) => {
                self.consume_value();
                self.stack.push(Frame::Seq);
            }
            Event::MappingEnd | Event::SequenceEnd => {
                self.stack.pop();
            }
            Event::Alias(..) => self.error = Some("YAML aliases are not supported".into()),
            _ => {}
        }
    }
}
pub(crate) fn validate_yaml(text: &str) -> Result<(), String> {
    let mut check = UniqueKeys::default();
    Parser::new_from_str(text)
        .load(&mut check, true)
        .map_err(|e| e.to_string())?;
    match check.error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

const CHECKOUT: &str = "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683";

fn pinned_action(s: &str) -> bool {
    s.strip_prefix("jwaldrip/stoop@").is_some_and(|sha| {
        sha == "v0"
            || sha.len() == 40
                && sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn needs_identity(root: &Value, entries: &[Entry], identity_env: &[String]) -> bool {
    entries.iter().any(|entry| {
        let job = &root["jobs"][&entry.id];
        let matrix = job.get("strategy").and_then(|v| v.get("matrix")).is_some();
        job.get("steps")
            .and_then(Value::as_array)
            .is_some_and(|steps| {
                steps.iter().any(|step| {
                    step.get("uses")
                        .and_then(Value::as_str)
                        .is_some_and(|uses| uses.starts_with("jwaldrip/stoop@"))
                        && ((matrix && step.get("with").and_then(|w| w.get("matrix")).is_none())
                            || (!identity_env.is_empty()
                                && step
                                    .get("with")
                                    .and_then(|w| w.get("identity-env"))
                                    .is_none()))
                })
            })
    })
}

fn short_leg_identity(matrix: &Value) -> bool {
    let Ok(legs) = crate::gha::matrix::expand(matrix) else {
        return false;
    };
    let mut ids = HashSet::new();
    !legs.is_empty()
        && legs.iter().all(|leg| {
            let Some(obj) = leg.as_object() else {
                return false;
            };
            if obj.len() != 1 {
                return false;
            }
            let Some(id) = obj
                .get("leg")
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
            else {
                return false;
            };
            !id.is_empty() && !id.contains("${{") && ids.insert(id.to_owned())
        })
}

fn ordered_json(yaml: &yaml_rust2::Yaml) -> Result<String, String> {
    use yaml_rust2::Yaml;
    Ok(match yaml {
        Yaml::Null => "null".into(),
        Yaml::Boolean(b) => b.to_string(),
        Yaml::Integer(n) => n.to_string(),
        Yaml::Real(s) => {
            serde_json::to_string(&s.parse::<f64>().map_err(|_| "invalid matrix number")?)
                .map_err(|e| e.to_string())?
        }
        Yaml::String(s) => serde_json::to_string(s).map_err(|e| e.to_string())?,
        Yaml::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(ordered_json)
                .collect::<Result<Vec<_>, _>>()?
                .join(",")
        ),
        Yaml::Hash(h) => {
            let mut fields = Vec::new();
            for (k, v) in h {
                let Yaml::String(k) = k else {
                    return Err("matrix contains non-string key".into());
                };
                fields.push(format!(
                    "{}:{}",
                    serde_json::to_string(k).map_err(|e| e.to_string())?,
                    ordered_json(v)?
                ));
            }
            format!("{{{}}}", fields.join(","))
        }
        _ => return Err("unsupported matrix value".into()),
    })
}

fn original_matrix(text: &str, id: &str) -> Result<String, String> {
    let docs = yaml_rust2::YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    let doc = docs.first().ok_or("missing YAML document")?;
    let value = &doc["jobs"][id]["strategy"]["matrix"];
    ordered_json(value)
}

fn action_line(
    original: &str,
    old: &str,
    pin: &str,
    version: Option<&str>,
    nl: &str,
) -> Result<String, String> {
    let content = original.trim_end_matches(['\r', '\n']);
    let (prefix, value) = content.split_once(':').ok_or("unsupported action line")?;
    let value = value.trim_start();
    let quote = value.chars().next().filter(|c| *c == '\'' || *c == '"');
    let value = if quote.is_some() { &value[1..] } else { value };
    let rest = value.strip_prefix(old).ok_or("unsupported action scalar")?;
    let rest = if let Some(q) = quote {
        rest.strip_prefix(q).ok_or("unsupported action quoting")?
    } else {
        rest
    };
    if !rest.trim().is_empty() && !rest.trim_start().starts_with('#') {
        return Err("unsupported action scalar".into());
    }
    let original_comment = rest.trim_start().strip_prefix('#').map(str::trim);
    let matches_version = version.is_none_or(|v| {
        original_comment.is_some_and(|c| c == v || c.starts_with(&format!("{v};")))
    });
    if matches_version && old == format!("jwaldrip/stoop@{pin}") {
        return Ok(original.to_owned());
    }
    let comment = original_comment.and_then(|s| {
        if s.strip_prefix('v')
            .and_then(|v| v.chars().next())
            .is_some_and(|c| c.is_ascii_digit())
        {
            s.split_once(';')
                .map(|(_, tail)| tail.trim())
                .filter(|tail| !tail.is_empty())
        } else {
            Some(s)
        }
    });
    let suffix = match (version, comment) {
        (Some(v), Some(c)) => format!(" # {v}; {c}"),
        (Some(v), None) => format!(" # {v}"),
        (None, Some(c)) => format!(" # {c}"),
        (None, None) => String::new(),
    };
    let q = quote.map(|c| c.to_string()).unwrap_or_default();
    Ok(format!("{prefix}: {q}jwaldrip/stoop@{pin}{q}{suffix}{nl}"))
}

fn safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && (s.as_bytes()[0].is_ascii_alphabetic() || s.as_bytes()[0] == b'_')
}

fn quote_yaml(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn line_of(
    marks: &std::collections::HashMap<Vec<String>, usize>,
    path: &[&str],
) -> Result<usize, String> {
    let key: Vec<String> = path.iter().map(|s| (*s).to_owned()).collect();
    marks
        .get(&key)
        .copied()
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| format!("missing source location for {}", path.join(".")))
}

fn indent(line: &str) -> Result<usize, String> {
    let n = line.bytes().take_while(|&b| b == b' ').count();
    if line.as_bytes().get(n) == Some(&b'\t') {
        return Err("tabs in YAML indentation".into());
    }
    Ok(n)
}

// Only replace block mappings whose boundaries are unambiguous. In particular, never
// consume comments with a matrix: those are user-authored content, not formatting.
fn block_end(lines: &[String], start: usize) -> Result<usize, String> {
    let base = indent(&lines[start])?;
    let mut end = start + 1;
    while end < lines.len() {
        let t = lines[end].trim();
        if !t.is_empty() && !t.starts_with('#') && indent(&lines[end])? <= base {
            break;
        }
        end += 1;
    }
    Ok(end)
}

fn exact_key(line: &str, key: &str) -> bool {
    line.trim_start()
        .strip_prefix(key)
        .is_some_and(|s| s.starts_with(':'))
}

fn plan_block(
    plan: &str,
    runner: &str,
    pin: &str,
    version: Option<&str>,
    matrix_ids: &[String],
    nl: &str,
    managed: bool,
) -> String {
    let token = if managed {
        format!("      id-token: write{nl}")
    } else {
        String::new()
    };
    let mut s = format!("  {plan}:{nl}    runs-on: {runner}{nl}    permissions:{nl}      contents: read{nl}{token}    outputs:{nl}      skip: ${{{{ steps.plan.outputs.skip }}}}{nl}");
    for id in matrix_ids {
        s.push_str(&format!(
            "      matrix-{id}: ${{{{ steps.plan.outputs.matrix-{id} }}}}{nl}"
        ));
    }
    let comment = version.map(|v| format!(" # {v}")).unwrap_or_default();
    let managed_input = if managed {
        format!("          shared-passes: managed{nl}        env:{nl}          STOOP_SECRET_KEY: ${{{{ secrets.STOOP_SECRET_KEY }}}}{nl}")
    } else {
        String::new()
    };
    // Signed passes are read with the job's own token: the checkout keeps none.
    let plan_env = if managed {
        format!("        env:{nl}          GH_TOKEN: ${{{{ github.token }}}}{nl}")
    } else {
        String::new()
    };
    s.push_str(&format!("    steps:{nl}      - uses: {CHECKOUT}{nl}        with:{nl}          persist-credentials: false{nl}          fetch-depth: 0{nl}      - uses: jwaldrip/stoop@{pin}{comment}{nl}        with:{nl}          scope: stoop-plan{nl}{managed_input}      - id: plan{nl}{plan_env}        shell: bash{nl}        run: stoop plan --ci --format github{nl}"));
    s
}

#[derive(Clone, Copy)]
pub(crate) struct Config<'a> {
    pub plan: &'a str,
    pub runner: &'a str,
    pub pin: &'a str,
    pub version: Option<&'a str>,
    pub identity_env: &'a [String],
    pub supplied: &'a BTreeMap<String, Value>,
    pub managed: bool,
}

/// Produce only line-local insertions and an explicitly bounded matrix replacement.
pub(crate) fn render(
    path: &str,
    text: &str,
    entries: &[Entry],
    config: &Config<'_>,
) -> Result<String, String> {
    let Config {
        plan,
        runner,
        pin,
        version,
        identity_env,
        supplied,
        managed,
    } = *config;
    if !safe_id(plan) || !safe_id(runner) || !pinned_action(&format!("jwaldrip/stoop@{pin}")) {
        return Err("invalid planner job, runner, or action pin".into());
    }
    if text.contains('\t') || text.contains('\r') && text.replace("\r\n", "").contains('\r') {
        return Err("unsupported YAML whitespace".into());
    }
    validate_yaml(text)?;
    let (root, marks) = parse_marked(text)?;
    let jobs = root
        .get("jobs")
        .and_then(Value::as_object)
        .ok_or("jobs must be a mapping")?;
    let nl = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut lines: Vec<String> = text.split_inclusive('\n').map(str::to_owned).collect();
    if !text.is_empty() && !text.ends_with('\n') {
        return Err("workflow must end with a newline for safe editing".into());
    }
    let matrix_ids: Vec<String> = entries
        .iter()
        .filter(|e| e.reason.is_none() && e.matrix.is_some())
        .map(|e| e.id.clone())
        .collect();
    let expected_plan = plan_block(plan, runner, pin, version, &matrix_ids, nl, managed);
    let mut changes: Vec<(usize, usize, String)> = Vec::new();
    if let Some(existing) = jobs.get(plan) {
        let at = line_of(&marks, &["jobs", plan])?;
        let uses = existing
            .get("steps")
            .and_then(Value::as_array)
            .and_then(|s| s.get(1))
            .and_then(|s| s.get("uses"))
            .and_then(Value::as_str)
            .filter(|s| pinned_action(s))
            .ok_or_else(|| format!("planner job {plan} has an invalid Stoop action"))?;
        let old_pin = uses
            .strip_prefix("jwaldrip/stoop@")
            .ok_or("invalid planner pin")?;
        let uses_at = line_of(&marks, &["jobs", plan, "steps", "1", "uses"])?;
        let trimmed = lines[uses_at].trim();
        let comment = trimmed
            .strip_prefix(&format!("- uses: {uses}"))
            .and_then(|s| s.strip_prefix(" # "));
        let old_managed = existing.pointer("/steps/1/with/shared-passes")
            == Some(&Value::String("managed".into()));
        let expected_old = plan_block(plan, runner, old_pin, comment, &matrix_ids, nl, old_managed);
        let count = expected_old.lines().count();
        let end = block_end(&lines, at)?;
        if lines.get(at..at + count).map(|v| v.concat()).as_deref() != Some(expected_old.as_str())
            || end < at + count
            || lines[at + count..end]
                .iter()
                .any(|s| !s.trim().is_empty() && !s.trim_start().starts_with('#'))
        {
            return Err(format!(
                "planner job {plan} exists but does not match generated configuration"
            ));
        }
        if managed && !old_managed {
            changes.push((at, at + count, expected_plan));
        } else {
            let replacement = action_line(&lines[uses_at], uses, pin, version, nl)?;
            if replacement != lines[uses_at] {
                changes.push((uses_at, uses_at + 1, replacement));
            }
        }
    } else if entries.iter().any(|e| e.reason.is_none()) {
        let at = line_of(&marks, &["jobs"])?;
        if lines.get(at).map(|s| s.trim()) != Some("jobs:") {
            return Err("jobs must use a block mapping".into());
        }
        changes.push((at + 1, at + 1, expected_plan));
    }
    for entry in entries {
        let job = jobs.get(&entry.id).ok_or("inventory names a missing job")?;
        let steps = job
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("{}: steps are not a sequence", entry.id));
        let Ok(steps) = steps else {
            if entry.reason.is_some() {
                continue;
            }
            return Err(format!("{}: missing steps", entry.id));
        };
        let action_index = steps.iter().position(|s| {
            s.get("uses")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("jwaldrip/stoop@"))
        });
        let matrix_present = job.get("strategy").and_then(|v| v.get("matrix")).is_some();
        if let Some(i) = action_index {
            let action = &steps[i];
            let uses = action.get("uses").and_then(Value::as_str).unwrap_or("");
            if !pinned_action(uses) {
                return Err(format!(
                    "{}: existing Stoop action is not pinned to a commit",
                    entry.id
                ));
            }
            let mut inputs = Vec::new();
            let with = action.get("with").and_then(Value::as_object);
            if managed && entry.reason.is_none() {
                match with.and_then(|w| w.get("shared-passes")) {
                    Some(v) if v == "managed" => {}
                    Some(_) => return Err(format!("{}: existing shared-passes differs", entry.id)),
                    None => inputs.push(format!("          shared-passes: managed{nl}")),
                }
                let expected =
                    serde_json::json!({"STOOP_SECRET_KEY": "${{ secrets.STOOP_SECRET_KEY }}"});
                match action.get("env") {
                    Some(env) if env == &expected => {}
                    Some(_) => {
                        return Err(format!(
                            "{}: existing action environment cannot be changed safely",
                            entry.id
                        ))
                    }
                    None => {
                        let idx = i.to_string();
                        let at = line_of(&marks, &["jobs", &entry.id, "steps", &idx, "uses"])?;
                        let end = block_end(&lines, at)?;
                        changes.push((end, end, format!("        env:{nl}          STOOP_SECRET_KEY: ${{{{ secrets.STOOP_SECRET_KEY }}}}{nl}")));
                    }
                }
            }
            if matrix_present && with.and_then(|w| w.get("matrix")).is_none() {
                let dynamic = job["strategy"]["matrix"].is_string() && !entry.gated;
                let expr = if dynamic && supplied.get(&entry.id).is_some_and(short_leg_identity) {
                    "${{ toJSON(matrix.leg.id) }}"
                } else {
                    "${{ toJSON(matrix) }}"
                };
                inputs.push(format!("          matrix: {expr}{nl}"));
            }
            if !identity_env.is_empty() {
                match with.and_then(|w| w.get("identity-env")) {
                    Some(Value::String(s)) if s == &identity_env.join("\n") => {}
                    Some(_) => return Err(format!("{}: existing identity-env differs", entry.id)),
                    None => inputs.push(format!(
                        "          identity-env: {}{nl}",
                        serde_json::to_string(&identity_env.join("\n"))
                            .map_err(|e| e.to_string())?
                    )),
                }
            }
            if !inputs.is_empty() || entry.reason.is_none() {
                let idx = i.to_string();
                let at = line_of(&marks, &["jobs", &entry.id, "steps", &idx, "uses"])?;
                let replacement = action_line(&lines[at], uses, pin, version, nl)?;
                if replacement != lines[at] {
                    changes.push((at, at + 1, replacement));
                }
            }
            if !inputs.is_empty() {
                let idx = i.to_string();
                if with.is_some() {
                    let at = line_of(&marks, &["jobs", &entry.id, "steps", &idx, "with"])?;
                    if lines[at].trim() != "with:" {
                        return Err(format!(
                            "{}: action inputs are not a block mapping",
                            entry.id
                        ));
                    }
                    changes.push((at + 1, at + 1, inputs.concat()));
                } else {
                    let at = line_of(&marks, &["jobs", &entry.id, "steps", &idx, "uses"])?;
                    changes.push((
                        at + 1,
                        at + 1,
                        format!("        with:{nl}{}", inputs.concat()),
                    ));
                }
            }
        }
        if entry.reason.is_some() {
            continue;
        }
        if !safe_id(&entry.id) {
            return Err(format!("{}: unsupported job id", entry.id));
        }
        let at = line_of(&marks, &["jobs", &entry.id])?;
        if !exact_key(&lines[at], &entry.id)
            || indent(&lines[at])? != 2
            || !lines[at].trim().ends_with(':')
        {
            return Err(format!("{}: job is not a block mapping", entry.id));
        }
        if managed {
            let own = job.get("permissions");
            let inherited = root.get("permissions");
            let permissions = own.or(inherited);
            let mut map = match permissions {
                None | Some(Value::Null) => serde_json::json!({"contents":"read"})
                    .as_object()
                    .unwrap()
                    .clone(),
                Some(Value::Object(map)) => map.clone(),
                _ => {
                    return Err(format!(
                        "{}: permissions cannot be safely converted to managed mode",
                        entry.id
                    ))
                }
            };
            if map.get("id-token") != Some(&Value::String("write".into())) {
                map.insert("id-token".into(), Value::String("write".into()));
                let serialized = serde_json::to_string(&map).map_err(|e| e.to_string())?;
                if own.is_some() {
                    let p = line_of(&marks, &["jobs", &entry.id, "permissions"])?;
                    let end = block_end(&lines, p)?;
                    if lines[p..end].iter().any(|line| line.contains('#')) {
                        return Err(format!(
                            "{}: permissions comments cannot be preserved safely",
                            entry.id
                        ));
                    }
                    changes.push((p, end, format!("    permissions: {serialized}{nl}")));
                } else {
                    changes.push((at + 1, at + 1, format!("    permissions: {serialized}{nl}")));
                }
            }
        }
        let gate = format!("    needs: [{plan}]{nl}    if: ${{{{ !cancelled() && (needs.{plan}.result != 'success' || !contains(needs.{plan}.outputs.skip, ',{},')) }}}}{nl}", entry.id);
        if entry.gated {
            if !managed
                && lines.get(at + 1..at + 3).map(|s| s.concat()).as_deref() != Some(gate.as_str())
            {
                return Err(format!("{}: existing planner gate drifted", entry.id));
            }
        } else {
            if job.get("needs").is_some() || job.get("if").is_some() {
                return Err(format!(
                    "{}: existing needs or condition cannot be replaced",
                    entry.id
                ));
            }
            changes.push((at + 1, at + 1, gate));
        }
        if entry.matrix.is_some() && !entry.gated {
            let idx = line_of(&marks, &["jobs", &entry.id, "strategy", "matrix"])?;
            if !exact_key(&lines[idx], "matrix") {
                return Err(format!("{}: matrix source is ambiguous", entry.id));
            }
            let original = original_matrix(text, &entry.id)?.replace('\'', "''");
            let expression = format!(
                "${{{{ fromJSON(needs.{plan}.result == 'success' && needs.{plan}.outputs.matrix-{} || '{original}') }}}}",
                entry.id
            );
            let replacement = format!(
                "{}matrix: {}{nl}",
                " ".repeat(indent(&lines[idx])?),
                quote_yaml(&expression)
            );
            let end = block_end(&lines, idx)?;
            if lines[idx..end].iter().any(|s| s.contains('#')) {
                return Err(format!(
                    "{}: matrix has comments which cannot be preserved safely",
                    entry.id
                ));
            }
            changes.push((idx, end, replacement));
        }
        let run = steps
            .iter()
            .position(|s| s.get("run").is_some())
            .ok_or_else(|| format!("{}: no command", entry.id))?;
        let checkout = steps.iter().position(|s| {
            s.get("uses")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("actions/checkout@"))
        });
        if !checkout.is_some_and(|i| i < run) {
            return Err(format!("{}: no checkout before command", entry.id));
        }
        let idx = run.to_string();
        let line = line_of(&marks, &["jobs", &entry.id, "steps", &idx])?;
        if !lines[line].trim_start().starts_with("- ") {
            return Err(format!("{}: unsupported step layout", entry.id));
        }
        if action_index.is_none() {
            let comment = version.map(|v| format!(" # {v}")).unwrap_or_default();
            let mut setup = format!(
                "      - uses: jwaldrip/stoop@{pin}{comment}{nl}        with:{nl}          scope: {}{nl}",
                entry.id
            );
            if matrix_present {
                setup.push_str(&format!("          matrix: ${{{{ toJSON(matrix) }}}}{nl}"));
            }
            if managed {
                setup.push_str(&format!("          shared-passes: managed{nl}"));
            }
            if !identity_env.is_empty() {
                setup.push_str(&format!(
                    "          identity-env: {}{nl}",
                    serde_json::to_string(&identity_env.join("\n")).map_err(|e| e.to_string())?
                ));
            }
            if managed {
                setup.push_str(&format!("        env:{nl}          STOOP_SECRET_KEY: ${{{{ secrets.STOOP_SECRET_KEY }}}}{nl}"));
            }
            changes.push((line, line, setup));
        } else if action_index.is_some_and(|i| i >= run) {
            return Err(format!(
                "{}: Stoop action must precede the command",
                entry.id
            ));
        }
        match steps[run].get("shell") {
            None => {
                let end = block_end(&lines, line)?;
                changes.push((end, end, format!("        shell: stoop sh {{0}}{nl}")));
            }
            Some(Value::String(shell)) if shell == "stoop sh {0}" => {}
            _ => {
                return Err(format!(
                    "{}: explicit shell cannot be replaced safely",
                    entry.id
                ))
            }
        }
    }
    changes.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut last = lines.len() + 1;
    for (start, end, replacement) in changes {
        if end > last || start > end || end > lines.len() {
            return Err("overlapping workflow edits".into());
        }
        lines.splice(start..end, [replacement]);
        last = start;
    }
    let result = lines.concat();
    parse(path, &result)?;
    Ok(result)
}

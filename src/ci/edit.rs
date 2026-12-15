use crate::ci::model::Entry;
use crate::gha::workflow::{parse, parse_marked};
use serde_json::Value;
use std::collections::HashSet;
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
        sha.len() == 40
            && sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn existing_pin(root: &Value) -> Option<String> {
    root.get("jobs")?
        .as_object()?
        .values()
        .filter_map(|j| j.get("steps")?.as_array())
        .flatten()
        .filter_map(|s| s.get("uses")?.as_str())
        .find(|s| pinned_action(s))
        .and_then(|s| s.split_once('@').map(|(_, pin)| pin.to_owned()))
}

fn safe_id(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && s.as_bytes()[0].is_ascii_alphabetic()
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

fn plan_block(plan: &str, runner: &str, pin: &str, matrix_ids: &[String], nl: &str) -> String {
    let mut s = format!("  {plan}:{nl}    runs-on: {runner}{nl}    permissions:{nl}      contents: read{nl}      actions: read{nl}    outputs:{nl}      skip: ${{{{ steps.plan.outputs.skip }}}}{nl}");
    for id in matrix_ids {
        s.push_str(&format!(
            "      matrix-{id}: ${{{{ steps.plan.outputs.matrix-{id} }}}}{nl}"
        ));
    }
    s.push_str(&format!("    steps:{nl}      - uses: {CHECKOUT}{nl}        with:{nl}          persist-credentials: false{nl}          fetch-depth: 0{nl}      - uses: jwaldrip/stoop@{pin}{nl}        with:{nl}          scope: stoop-plan{nl}      - id: plan{nl}        shell: bash{nl}        run: stoop plan --ci --format github{nl}        env:{nl}          GH_TOKEN: ${{{{ github.token }}}}{nl}"));
    s
}

/// Produce only line-local insertions and an explicitly bounded matrix replacement.
pub(crate) fn render(
    path: &str,
    text: &str,
    entries: &[Entry],
    plan: &str,
    runner: &str,
    pin: &str,
    identity_env: &[String],
) -> Result<String, String> {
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
    let expected_plan = plan_block(plan, runner, pin, &matrix_ids, nl);
    let mut changes: Vec<(usize, usize, String)> = Vec::new();
    if jobs.contains_key(plan) {
        let at = line_of(&marks, &["jobs", plan])?;
        let count = expected_plan.lines().count();
        if lines.get(at..at + count).map(|v| v.concat()).as_deref() != Some(expected_plan.as_str())
        {
            return Err(format!(
                "planner job {plan} exists but does not match generated configuration"
            ));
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
            if matrix_present && with.and_then(|w| w.get("matrix")).is_none() {
                let job_name = job.get("name").and_then(Value::as_str).unwrap_or("");
                let scope = with
                    .and_then(|w| w.get("scope"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let dynamic = job["strategy"]["matrix"].is_string();
                let expr = if dynamic
                    && ((job_name.contains("matrix.leg.name") && scope.contains("matrix.leg"))
                        || job_name.contains("matrix.leg.id")
                        || scope.contains("matrix.leg.id"))
                {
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
        let gate = format!("    needs: [{plan}]{nl}    if: ${{{{ !cancelled() && !contains(needs.{plan}.outputs.skip, ',{},') }}}}{nl}", entry.id);
        if entry.gated {
            if lines.get(at + 1..at + 3).map(|s| s.concat()).as_deref() != Some(gate.as_str()) {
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
        if let Some(matrix) = &entry.matrix {
            let idx = line_of(&marks, &["jobs", &entry.id, "strategy", "matrix"])?;
            if !exact_key(&lines[idx], "matrix") {
                return Err(format!("{}: matrix source is ambiguous", entry.id));
            }
            let original = serde_json::to_string(matrix)
                .map_err(|e| e.to_string())?
                .replace('\'', "''");
            let expression = format!(
                "${{{{ fromJSON(needs.{plan}.outputs.matrix-{} || '{original}') }}}}",
                entry.id
            );
            let replacement = format!(
                "{}matrix: {}{nl}",
                " ".repeat(indent(&lines[idx])?),
                quote_yaml(&expression)
            );
            if lines[idx] != replacement {
                if entry.gated {
                    return Err(format!("{}: matrix transport drifted", entry.id));
                }
                let end = block_end(&lines, idx)?;
                if lines[idx..end].iter().any(|s| s.contains('#')) {
                    return Err(format!(
                        "{}: matrix has comments which cannot be preserved safely",
                        entry.id
                    ));
                }
                changes.push((idx, end, replacement));
            }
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
            let mut setup = format!(
                "      - uses: jwaldrip/stoop@{pin}{nl}        with:{nl}          scope: {}{nl}",
                entry.id
            );
            if matrix_present {
                setup.push_str(&format!("          matrix: ${{{{ toJSON(matrix) }}}}{nl}"));
            }
            if !identity_env.is_empty() {
                setup.push_str(&format!(
                    "          identity-env: {}{nl}",
                    serde_json::to_string(&identity_env.join("\n")).map_err(|e| e.to_string())?
                ));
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

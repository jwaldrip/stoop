//! What setup hands later steps through the runner's environment files.
//!
//! The planner cannot run setup, so it accepts a writer only when what it writes
//! depends on the script and the runner's own paths, never on the event or a
//! command's output. A program a script runs is assumed not to write these files.
use serde_json::Value;
use std::collections::BTreeSet;

/// Variables the runner sets from its own layout, the same for every run of a label.
const RUNNER_PATHS: [&str; 6] = [
    "RUNNER_TEMP",
    "RUNNER_TOOL_CACHE",
    "RUNNER_OS",
    "RUNNER_ARCH",
    "HOME",
    "GITHUB_WORKSPACE",
];

pub(super) fn mentions(script: &str) -> bool {
    script.contains("GITHUB_ENV") || script.contains("GITHUB_PATH")
}

/// Whether an action exports only what its pinned code and inputs decide.
/// `None` marks one that exports nothing to the environment.
pub(super) fn action(uses: &str) -> Result<Option<()>, ()> {
    let name = uses
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.as_str() {
        "actions/checkout" | "actions/cache/restore" | "actions/create-github-app-token" => {
            Ok(None)
        }
        "pnpm/action-setup"
        | "oven-sh/setup-bun"
        | "hashicorp/setup-terraform"
        | "google-github-actions/setup-gcloud" => Ok(Some(())),
        name if name.starts_with("actions/setup-") => Ok(Some(())),
        _ => Err(()),
    }
}

/// Whether a condition or input can only take one value for a given leg.
pub(super) fn fixed(value: &Value) -> bool {
    match value {
        Value::String(text) => {
            let text: String = text
                .chars()
                .filter(|c| !c.is_whitespace())
                .flat_map(char::to_lowercase)
                .collect();
            ![
                "env.",
                "env[",
                "steps.",
                "steps[",
                "job.",
                "github.",
                "needs.",
                "failure(",
                "cancelled(",
            ]
            .iter()
            .any(|context| text.contains(context))
        }
        Value::Array(items) => items.iter().all(fixed),
        Value::Object(map) => map.values().all(fixed),
        _ => true,
    }
}

/// The names a run step writes to `GITHUB_ENV`, when every write to an
/// environment file is one the planner can establish.
pub(super) fn run_writes(script: &str, step_env: &Value) -> Result<BTreeSet<String>, ()> {
    let mut written = BTreeSet::new();
    if !mentions(script) {
        return Ok(written);
    }
    let words: Vec<&str> = script.split_ascii_whitespace().collect();
    // Anything that can set a variable or leave the script out of line order.
    if script.contains("<<")
        || script.contains("+=")
        || script.contains("printf -v")
        || words.iter().any(|word| {
            matches!(
                *word,
                "eval"
                    | "source"
                    | "."
                    | "read"
                    | "mapfile"
                    | "declare"
                    | "export"
                    | "local"
                    | "return"
                    | "trap"
                    | "alias"
                    | "function"
            )
        })
        || words.iter().enumerate().any(|(i, word)| {
            word.trim_end_matches(';') == "exit"
                && !words
                    .get(i + 1)
                    .is_some_and(|code| code.starts_with(|c| ('1'..='9').contains(&c)))
        })
    {
        return Err(());
    }
    let mut known: BTreeSet<&str> = RUNNER_PATHS
        .into_iter()
        .filter(|name| assignments(script, name) == 0)
        .collect();
    for (name, value) in step_env.as_object().into_iter().flatten() {
        if value.as_str().is_some_and(|v| !v.contains("${{")) && assignments(script, name) == 0 {
            known.insert(name);
        } else {
            known.remove(name.as_str());
        }
    }
    let (mut depth, mut continued) = (0_i32, false);
    for line in script.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let continuation = continued;
        continued = line.ends_with('\\')
            || line.ends_with("&&")
            || line.ends_with("||")
            || line.ends_with('|');
        if mentions(line) {
            if depth != 0 || continuation || continued {
                return Err(());
            }
            write_line(line, &known, &mut written)?;
            continue;
        }
        let first = line.split_ascii_whitespace().next().unwrap_or_default();
        if matches!(first, "if" | "case" | "for" | "while" | "until") {
            let closed = ["fi", "done", "esac"]
                .iter()
                .any(|end| line.split([' ', ';']).next_back() == Some(end));
            depth += i32::from(!closed);
        } else if matches!(first.trim_end_matches(';'), "fi" | "done" | "esac") {
            depth -= 1;
        }
        if line.ends_with('{') || line.ends_with('(') {
            depth += 1;
        }
        if line.starts_with('}') || line.starts_with(')') {
            depth -= 1;
        }
        if depth == 0 && !continuation && !continued {
            if let Some((name, value)) = line.split_once('=') {
                if identifier(name)
                    && assignments(script, name) == 1
                    && shell_words(value, &known).is_ok_and(|words| words.len() == 1)
                {
                    known.insert(name);
                }
            }
        }
    }
    Ok(written)
}

fn identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// How many times the script spells `name=` as its own word.
fn assignments(script: &str, name: &str) -> usize {
    script
        .match_indices(name)
        .filter(|(at, _)| {
            script[at + name.len()..].starts_with('=')
                && !script[..*at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
        })
        .count()
}

/// Split shell words whose expansions all name known variables.
fn shell_words(text: &str, known: &BTreeSet<&str>) -> Result<Vec<String>, ()> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quote == Some('\'') {
            if c == '\'' {
                quote = None;
            } else {
                word.get_or_insert_default().push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' if quote.is_none() => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            '"' => quote = None,
            '$' => {
                let braced = chars.next_if_eq(&'{').is_some();
                let mut name = String::new();
                while let Some(next) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                    name.push(next);
                }
                if !known.contains(name.as_str()) || (braced && chars.next() != Some('}')) {
                    return Err(());
                }
                let word = word.get_or_insert_default();
                word.push('$');
                word.push_str(&name);
            }
            '`' => return Err(()),
            c if quote.is_some() => word.get_or_insert_default().push(c),
            c if c.is_whitespace() => words.extend(word.take()),
            c if c.is_ascii_alphanumeric() || "_./=:,+-@%".contains(c) => {
                word.get_or_insert_default().push(c);
            }
            _ => return Err(()),
        }
    }
    if quote.is_some() {
        return Err(());
    }
    words.extend(word);
    Ok(words)
}

fn write_line(
    line: &str,
    known: &BTreeSet<&str>,
    written: &mut BTreeSet<String>,
) -> Result<(), ()> {
    let (command, rest) = line.split_once(' ').ok_or(())?;
    let (args, target) = rest.rsplit_once(">>").ok_or(())?;
    let target = target.trim();
    let target = target
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .unwrap_or(target);
    let target = target.strip_prefix('$').ok_or(())?;
    let target = target
        .strip_prefix('{')
        .and_then(|t| t.strip_suffix('}'))
        .unwrap_or(target);
    let args = shell_words(args, known)?;
    let first = args.first().ok_or(())?;
    if first.starts_with('-') || !matches!(command, "echo" | "printf") {
        return Err(());
    }
    match target {
        "GITHUB_PATH" => return Ok(()),
        "GITHUB_ENV" => {}
        _ => return Err(()),
    }
    let name = |text: &str| {
        let (name, _) = text.split_once('=').ok_or(())?;
        identifier(name).then(|| name.to_owned()).ok_or(())
    };
    if command == "echo" {
        if args.len() != 1 || first.contains('\\') {
            return Err(());
        }
        written.insert(name(first)?);
        return Ok(());
    }
    for segment in first.split("\\n").filter(|s| !s.is_empty()) {
        if segment == "%s" {
            for arg in &args[1..] {
                written.insert(name(arg)?);
            }
        } else {
            written.insert(name(segment)?);
        }
    }
    (!written.is_empty()).then_some(()).ok_or(())
}

#[cfg(test)]
mod tests {
    use super::run_writes;
    use serde_json::json;

    fn names(script: &str) -> Result<Vec<String>, ()> {
        run_writes(script, &json!({})).map(|names| names.into_iter().collect())
    }

    #[test]
    fn only_writes_from_the_script_and_runner_paths_are_established() {
        // Shapes real setup uses: a tool directory on PATH, a fixed variable.
        assert_eq!(
            names("set -euo pipefail\ndir=\"$RUNNER_TEMP/node\"\ncurl -o a u || {\n  echo failed\n  exit 1\n}\nprintf '%s\\n' \"$dir/bin\" >> \"$GITHUB_PATH\""),
            Ok(vec![])
        );
        assert_eq!(
            names("root=/opt/browsers\nif [[ -e /proc/x ]]; then\n  echo checked\nfi\nprintf 'BROWSERS=%s\\n' \"$root\" >> \"$GITHUB_ENV\""),
            Ok(vec!["BROWSERS".into()])
        );
        assert_eq!(
            names("echo MODE=fixed >> $GITHUB_ENV"),
            Ok(vec!["MODE".into()])
        );
        for script in [
            "echo \"MODE=$GITHUB_EVENT_NAME\" >> \"$GITHUB_ENV\"",
            "base=$(git rev-parse HEAD)\necho \"BASE=$base\" >> \"$GITHUB_ENV\"",
            "if [ \"$EVENT\" = push ]; then\n  echo MODE=push >> \"$GITHUB_ENV\"\nfi",
            "[ \"$EVENT\" = push ] && echo MODE=push >> \"$GITHUB_ENV\"",
            "[ \"$EVENT\" = push ] ||\necho MODE=pr >> \"$GITHUB_ENV\"",
            "[ \"$EVENT\" = push ] && exit 0\necho MODE=pr >> \"$GITHUB_ENV\"",
            "dir=/a\n[ \"$EVENT\" = push ] && dir=/b\necho \"$dir\" >> \"$GITHUB_PATH\"",
            "echo \"$LINE\" >> \"$GITHUB_ENV\"",
            "cat values >> \"$GITHUB_ENV\"",
            "printf 'A=1\\n' | tee -a \"$GITHUB_ENV\"",
        ] {
            assert_eq!(names(script), Err(()), "{script}");
        }
    }
}

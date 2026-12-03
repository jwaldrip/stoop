//! Environment names that can affect a whole command.

use crate::input::Input;
use crate::pathutil::from_key;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

/// A present environment name found irrelevant when the proof was recorded.
/// Actual hashes are hex or `s:` followed by hex, so this cannot be a hash.
pub(crate) const IRRELEVANT: &str = "-";
/// An irrelevant name that the old planner would have assumed.
pub(crate) const ASSUMED_IRRELEVANT: &str = "~";
/// A relevant environment name that was absent when the proof was recorded.
pub(crate) const ABSENT: &str = "!";
const MAX_TEXT_BYTES: u64 = 16 * 1024 * 1024;
const BINARY_SAMPLE_BYTES: usize = 8192;

pub(crate) fn planner_verifies(name: &str) -> bool {
    name == "GITHUB_JOB" || crate::gha::context::VERIFIED_VARS.contains(&name)
}

pub(crate) fn always_excluded(name: &str) -> bool {
    matches!(
        name,
        "_" | "PWD"
            | "OLDPWD"
            | "SHLVL"
            | "TERM"
            | "HOSTNAME"
            | "INVOCATION_ID"
            | "JOURNAL_STREAM"
            | "SSH_AUTH_SOCK"
            | "XDG_RUNTIME_DIR"
    )
}

/// Libraries and toolchains read these names implicitly rather than spelling them in a file.
pub(crate) fn implicit(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "PATH",
        "NODE_OPTIONS",
        "NODE_ENV",
        "NODE_PATH",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONHASHSEED",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "LANG",
        "LC_ALL",
        "TZ",
        "HOME",
        "TMPDIR",
        "GOFLAGS",
        "GOPATH",
        "GOROOT",
        "GOOS",
        "GOARCH",
        "CGO_ENABLED",
        "RUSTFLAGS",
        "RUSTUP_TOOLCHAIN",
        "RUSTUP_HOME",
        "JAVA_HOME",
        "JAVA_TOOL_OPTIONS",
        "CC",
        "CXX",
        "CFLAGS",
        "LDFLAGS",
        "PKG_CONFIG_PATH",
        "SOURCE_DATE_EPOCH",
    ];
    EXACT.contains(&name)
        || name.starts_with("LC_")
        || name.starts_with("CARGO_")
        || name.starts_with("GIT_CONFIG_")
}

pub(crate) fn direct_reason(name: &str, mention: &str, forced: &[String]) -> Option<&'static str> {
    if forced.iter().any(|item| item == name) {
        Some("forced by --env")
    } else if crate::volatile::mentioned(&crate::run::env_name(name).to_string_lossy(), mention) {
        Some("named in command")
    } else if implicit(name) {
        Some("allowlisted")
    } else {
        None
    }
}

fn word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn scannable(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(word_byte)
}

fn open_input(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Classify candidates together, reading each text input at most once. A changed,
/// oversized, unreadable or unknown input makes every otherwise-unmatched name count.
pub(crate) fn classify(
    root: &Path,
    inputs: &[Input],
    names: &[String],
    mention: &str,
    forced: &[String],
) -> BTreeMap<String, String> {
    let mut reasons = BTreeMap::new();
    let mut wanted = HashMap::with_capacity(names.len());
    for name in names {
        if let Some(reason) = direct_reason(name, mention, forced) {
            reasons.insert(name.clone(), reason.into());
        } else if scannable(name) {
            if name.len() >= 3 {
                wanted.insert(name.as_bytes(), name.as_str());
            }
        } else {
            reasons.insert(
                name.clone(),
                "name cannot be scanned as a whole word".into(),
            );
        }
    }
    if wanted.is_empty() {
        return reasons;
    }
    let mut bytes = Vec::new();
    let mut complete = true;
    for input in inputs {
        let hash = input
            .id
            .strip_prefix("f:")
            .or_else(|| input.id.strip_prefix("x:"));
        let Some(expected_hash) = hash else {
            if input.id == "u" {
                complete = false;
                break;
            }
            continue;
        };
        let path = from_key(root, &input.path);
        let Ok(mut file) = open_input(&path) else {
            complete = false;
            break;
        };
        let Ok(metadata) = file.metadata() else {
            complete = false;
            break;
        };
        if !metadata.is_file() {
            complete = false;
            break;
        }
        bytes.clear();
        if (&mut file)
            .take(BINARY_SAMPLE_BYTES as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            complete = false;
            break;
        }
        if bytes.contains(&0) {
            continue;
        }
        if metadata.len() > MAX_TEXT_BYTES
            || file
                .take(MAX_TEXT_BYTES + 1 - bytes.len() as u64)
                .read_to_end(&mut bytes)
                .is_err()
            || bytes.len() as u64 > MAX_TEXT_BYTES
        {
            complete = false;
            break;
        }
        if bytes.contains(&0) {
            continue;
        }
        if blake3::hash(&bytes).to_hex().as_str() != expected_hash {
            complete = false;
            break;
        }
        for word in bytes
            .split(|byte| !word_byte(*byte))
            .filter(|word| !word.is_empty())
        {
            if let Some(name) = wanted.get(word) {
                reasons
                    .entry((*name).to_owned())
                    .or_insert_with(|| format!("named in file {}", input.path));
            }
        }
    }
    if !complete {
        for name in names {
            if scannable(name) && name.len() < 3 && !reasons.contains_key(name) {
                continue;
            }
            reasons
                .entry(name.clone())
                .or_insert_with(|| "input scan incomplete; counted conservatively".into());
        }
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn fixture(contents: &[u8]) -> (std::path::PathBuf, Input) {
        let root = std::env::temp_dir().join(format!(
            "stoop-relevance-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("input"), contents).unwrap();
        let input = Input {
            path: "input".into(),
            id: format!("f:{}", blake3::hash(contents).to_hex()),
            oid: None,
            oid_basis: None,
        };
        (root, input)
    }

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn words_forces_and_implicit_names_count() {
        let (root, input) = fixture(b"CI_JOB_ID FOO_EXTRA");
        let reasons = classify(
            &root,
            &[input],
            &names(&["CI_JOB_ID", "FOO", "PATH", "FORCED"]),
            "run",
            &names(&["FORCED"]),
        );
        assert_eq!(reasons["CI_JOB_ID"], "named in file input");
        assert!(!reasons.contains_key("FOO"));
        assert_eq!(reasons["PATH"], "allowlisted");
        assert_eq!(reasons["FORCED"], "forced by --env");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn short_names_need_a_command_mention_or_force() {
        let (root, input) = fixture(b"AB FOO");
        let candidates = names(&["AB", "FOO"]);
        let reasons = classify(&root, std::slice::from_ref(&input), &candidates, "run", &[]);
        assert!(!reasons.contains_key("AB"));
        assert_eq!(reasons["FOO"], "named in file input");
        let command = classify(&root, &[input], &candidates, "run AB", &[]);
        assert_eq!(command["AB"], "named in command");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn changed_input_counts_unmatched_names() {
        let (root, input) = fixture(b"before");
        fs::write(root.join("input"), b"after").unwrap();
        let reasons = classify(&root, &[input], &names(&["UNKNOWN"]), "run", &[]);
        assert_eq!(
            reasons["UNKNOWN"],
            "input scan incomplete; counted conservatively"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn binary_inputs_do_not_create_mentions() {
        let (root, input) = fixture(b"\0FOO");
        let reasons = classify(&root, &[input], &names(&["FOO"]), "run", &[]);
        assert!(!reasons.contains_key("FOO"));
        fs::remove_dir_all(root).unwrap();
    }
}

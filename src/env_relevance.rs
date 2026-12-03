//! Environment names that can affect a recorded command.
//!
//! Input files are scanned once, as ASCII words, while recording. A variable first
//! seen later is checked against those files before it can be treated as irrelevant.

use crate::input::{identify, verify, Input};
use crate::pathutil::from_key;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

const MAX_TEXT_BYTES: u64 = 4 * 1024 * 1024;
const BINARY_SAMPLE_BYTES: usize = 8192;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct EnvRelevance {
    /// Candidate names which counted, with an explanation that contains no values.
    pub reasons: BTreeMap<String, String>,
    /// Candidate names scanned but found irrelevant at record time.
    pub ignored: Vec<String>,
    /// False if any text input could not be fully scanned and checked against its proof hash.
    pub complete: bool,
    /// Changes to explicit command text cannot reuse the previous classification.
    pub mention_hash: String,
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
    EXACT.contains(&name) || name.starts_with("LC_") || name.starts_with("CARGO_")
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

struct Scan {
    reasons: BTreeMap<String, String>,
    complete: bool,
}

/// Read each regular input once, with a single candidate lookup per word. Oversized,
/// unreadable, or changed text inputs leave the scan incomplete. Binary inputs are skipped.
fn scan(root: &Path, inputs: &[Input], candidates: &[String]) -> Scan {
    let mut result = Scan {
        reasons: BTreeMap::new(),
        complete: true,
    };
    let mut wanted = HashMap::with_capacity(candidates.len());
    for name in candidates {
        if scannable(name) {
            wanted.insert(name.as_bytes(), name.as_str());
        } else {
            result.reasons.insert(
                name.clone(),
                "name cannot be scanned as a whole word".into(),
            );
        }
    }
    let mut bytes = Vec::new();
    for input in inputs {
        let hash = input
            .id
            .strip_prefix("f:")
            .or_else(|| input.id.strip_prefix("x:"));
        let Some(expected_hash) = hash else {
            if input.id == "u" {
                result.complete = false;
                break;
            }
            continue;
        };
        let path = from_key(root, &input.path);
        let Ok(mut file) = open_input(&path) else {
            result.complete = false;
            break;
        };
        let Ok(metadata) = file.metadata() else {
            result.complete = false;
            break;
        };
        if !metadata.is_file() {
            result.complete = false;
            break;
        }
        bytes.clear();
        if (&mut file)
            .take(BINARY_SAMPLE_BYTES as u64)
            .read_to_end(&mut bytes)
            .is_err()
        {
            result.complete = false;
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
            result.complete = false;
            break;
        }
        if bytes.contains(&0) {
            continue;
        }
        if blake3::hash(&bytes).to_hex().as_str() != expected_hash {
            result.complete = false;
            break;
        }
        for word in bytes
            .split(|byte| !word_byte(*byte))
            .filter(|word| !word.is_empty())
        {
            if let Some(name) = wanted.get(word) {
                result
                    .reasons
                    .entry((*name).to_owned())
                    .or_insert_with(|| format!("named in file {}", input.path));
            }
        }
    }
    result
}

fn mention_hash(mention: &str) -> String {
    blake3::hash(mention.as_bytes()).to_hex().to_string()
}

fn direct_reason(name: &str, mention: &str, forced: &[String]) -> Option<&'static str> {
    if forced.iter().any(|item| item == name) {
        Some("forced by --env")
    } else if crate::volatile::mentioned(name, mention) {
        Some("named in command")
    } else if implicit(name) {
        Some("allowlisted")
    } else {
        None
    }
}

pub(crate) fn record(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
    mention: &str,
    forced: &[String],
) -> EnvRelevance {
    let mut scanned = scan(root, inputs, candidates);
    for name in candidates {
        if let Some(reason) = direct_reason(name, mention, forced) {
            scanned.reasons.insert(name.clone(), reason.into());
        } else if !scanned.complete {
            scanned
                .reasons
                .entry(name.clone())
                .or_insert_with(|| "input scan incomplete; counted conservatively".into());
        }
    }
    let ignored = candidates
        .iter()
        .filter(|name| !scanned.reasons.contains_key(*name))
        .cloned()
        .collect();
    EnvRelevance {
        reasons: scanned.reasons,
        ignored,
        complete: scanned.complete,
        mention_hash: mention_hash(mention),
    }
}

/// Classify the current environment against the recorded names. Newly appearing names
/// are checked together in one scan so that an unset variable becoming set is detected.
pub(crate) fn current(
    root: &Path,
    inputs: &[Input],
    saved: &EnvRelevance,
    candidates: &[String],
    mention: &str,
    forced: &[String],
) -> Option<BTreeMap<String, String>> {
    if saved.mention_hash != mention_hash(mention) {
        return None;
    }
    let ignored: BTreeSet<&str> = saved.ignored.iter().map(String::as_str).collect();
    let mut relevant = BTreeMap::new();
    let mut maybe_new = Vec::new();
    for name in candidates {
        if let Some(reason) = direct_reason(name, mention, forced) {
            relevant.insert(name.clone(), reason.into());
        } else if let Some(reason) = saved.reasons.get(name) {
            relevant.insert(name.clone(), reason.clone());
        } else if !ignored.contains(name.as_str()) {
            if !saved.complete || !scannable(name) {
                relevant.insert(
                    name.clone(),
                    "input scan incomplete; counted conservatively".into(),
                );
            } else {
                maybe_new.push(name.clone());
            }
        }
    }
    if !maybe_new.is_empty() {
        let scan = scan(root, inputs, &maybe_new);
        for name in maybe_new {
            if let Some(reason) = scan.reasons.get(&name) {
                relevant.insert(name, reason.clone());
            } else if !scan.complete {
                relevant.insert(name, "input scan incomplete; counted conservatively".into());
            }
        }
    }
    Some(relevant)
}

/// Changed-unit runs can write new unit proofs without recording a new whole proof.
/// If a changed input starts naming a previously irrelevant variable, count it in
/// the unit guard so the whole command runs and records the expanded dependency.
pub(crate) fn changed_names(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
) -> Option<BTreeMap<String, String>> {
    if candidates.is_empty() {
        return Some(BTreeMap::new());
    }
    let mismatches = verify(root, inputs, true);
    if mismatches.is_empty() {
        return Some(BTreeMap::new());
    }
    let changed: HashSet<&str> = mismatches
        .iter()
        .map(|mismatch| mismatch.path.as_str())
        .collect();
    let mut current = Vec::new();
    for input in inputs
        .iter()
        .filter(|input| changed.contains(input.path.as_str()))
    {
        let path = from_key(root, &input.path);
        let id = identify(&path, !input.path.starts_with('/'), false)?;
        if id == "a" {
            continue;
        }
        if !(id.starts_with("f:") || id.starts_with("x:")) {
            return None;
        }
        current.push(Input {
            path: input.path.clone(),
            id,
            oid: None,
            oid_basis: None,
        });
    }
    let scanned = scan(root, &current, candidates);
    scanned.complete.then_some(scanned.reasons)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SERIAL: AtomicU64 = AtomicU64::new(0);

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "stoop-env-relevance-{}-{}",
                std::process::id(),
                SERIAL.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn file(&self, path: &str, contents: &[u8]) -> Input {
            fs::write(self.0.join(path), contents).unwrap();
            Input {
                path: path.into(),
                id: format!("f:{}", blake3::hash(contents).to_hex()),
                oid: None,
                oid_basis: None,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn assert_unmentioned_variable_is_irrelevant(name: &str) {
        let fixture = Fixture::new();
        let input = fixture.file("input", b"ordinary input");
        let candidates = names(&[name]);
        let proof = record(
            &fixture.0,
            std::slice::from_ref(&input),
            &candidates,
            "run",
            &[],
        );
        let decision = current(&fixture.0, &[input], &proof, &candidates, "run", &[]).unwrap();
        assert!(
            !decision.contains_key(name),
            "{name} must not invalidate a skip when its value changes"
        );
    }

    #[test]
    fn unmentioned_environment_change_does_not_invalidate_skip() {
        assert_unmentioned_variable_is_irrelevant("UNMENTIONED_VARIABLE");
    }

    #[test]
    fn unmentioned_ci_environment_change_does_not_invalidate_skip() {
        assert_unmentioned_variable_is_irrelevant("CI_UNMENTIONED_VARIABLE");
    }

    #[test]
    fn read_file_words_match_only_whole_names() {
        let fixture = Fixture::new();
        let input = fixture.file("script", b"CI_MODE OTHER_SETTING FOO_EXTRA");
        let candidates = names(&["CI_MODE", "OTHER_SETTING", "FOO", "UNKNOWN"]);
        let proof = record(&fixture.0, &[input], &candidates, "run", &[]);
        assert!(proof.complete);
        assert_eq!(proof.reasons["CI_MODE"], "named in file script");
        assert_eq!(proof.reasons["OTHER_SETTING"], "named in file script");
        assert_eq!(proof.ignored, names(&["FOO", "UNKNOWN"]));
        let actual = current(&fixture.0, &[], &proof, &candidates, "run", &[]).unwrap();
        assert!(!actual.contains_key("FOO") && !actual.contains_key("UNKNOWN"));
    }

    #[test]
    fn newly_added_file_name_is_detected_and_irrelevant_names_are_ignored() {
        let fixture = Fixture::new();
        let input = fixture.file("settings", b"USE_NEW_VAR");
        let proof = record(&fixture.0, std::slice::from_ref(&input), &[], "run", &[]);
        let candidates = names(&["USE_NEW_VAR", "NOT_IN_ANY_FILE"]);
        let actual = current(&fixture.0, &[input], &proof, &candidates, "run", &[]).unwrap();
        assert_eq!(actual["USE_NEW_VAR"], "named in file settings");
        assert!(!actual.contains_key("NOT_IN_ANY_FILE"));
    }

    #[test]
    fn changed_unit_input_that_introduces_a_name_expands_the_guard() {
        let fixture = Fixture::new();
        let input = fixture.file("unit", b"first content");
        let candidates = names(&["UNIT_SETTING"]);
        fs::write(fixture.0.join("unit"), b"second content").unwrap();
        assert!(
            changed_names(&fixture.0, std::slice::from_ref(&input), &candidates)
                .unwrap()
                .is_empty()
        );
        fs::write(fixture.0.join("unit"), b"use UNIT_SETTING").unwrap();
        let added = changed_names(&fixture.0, &[input], &candidates).unwrap();
        assert_eq!(added["UNIT_SETTING"], "named in file unit");
    }

    #[test]
    fn implicit_command_and_forced_names_are_always_counted() {
        let candidates = names(&[
            "PATH",
            "NODE_ENV",
            "LC_TIME",
            "CARGO_TARGET_DIR",
            "VAR",
            "EXTRA",
        ]);
        let proof = record(
            Path::new("."),
            &[],
            &candidates,
            "echo $VAR",
            &names(&["EXTRA"]),
        );
        assert_eq!(proof.reasons["VAR"], "named in command");
        assert_eq!(proof.reasons["EXTRA"], "forced by --env");
        for name in &candidates[..4] {
            assert_eq!(proof.reasons[name], "allowlisted");
        }
    }

    #[test]
    fn unreadable_oversized_and_changed_files_count_all_candidates() {
        let fixture = Fixture::new();
        let candidates = names(&["UNUSED", "CI_UNUSED"]);
        let input = fixture.file("changed", b"old");
        fs::write(fixture.0.join("changed"), b"new").unwrap();
        let changed = record(&fixture.0, &[input], &candidates, "run", &[]);
        assert!(!changed.complete);
        assert!(candidates
            .iter()
            .all(|name| changed.reasons.contains_key(name)));

        let missing = Input {
            path: "missing".into(),
            id: format!("f:{}", blake3::hash(b"old").to_hex()),
            oid: None,
            oid_basis: None,
        };
        let missing = record(&fixture.0, &[missing], &candidates, "run", &[]);
        assert!(!missing.complete);
        assert!(candidates
            .iter()
            .all(|name| missing.reasons.contains_key(name)));

        let oversized = fixture.file("big", &vec![b'x'; BINARY_SAMPLE_BYTES]);
        File::options()
            .write(true)
            .open(fixture.0.join("big"))
            .unwrap()
            .set_len(MAX_TEXT_BYTES + 1)
            .unwrap();
        let oversized = record(&fixture.0, &[oversized], &candidates, "run", &[]);
        assert!(!oversized.complete);
        assert!(candidates
            .iter()
            .all(|name| oversized.reasons.contains_key(name)));
        let later = current(&fixture.0, &[], &oversized, &names(&["LATER"]), "run", &[]).unwrap();
        assert!(later.contains_key("LATER"));
    }

    #[test]
    fn binary_files_are_skipped_and_invalid_name_encoding_counts() {
        let fixture = Fixture::new();
        let binary = fixture.file("binary", b"\0CI_VAR\0");
        let proof = record(
            &fixture.0,
            &[binary],
            &names(&["CI_VAR", "\0ff", "HAS-DASH"]),
            "run",
            &[],
        );
        assert!(proof.complete);
        assert!(!proof.reasons.contains_key("CI_VAR"));
        assert!(proof.reasons.contains_key("\0ff"));
        assert!(proof.reasons.contains_key("HAS-DASH"));
    }

    #[test]
    fn changed_command_text_invalidates_the_relevance_decision() {
        let proof = record(Path::new("."), &[], &[], "before", &[]);
        assert!(current(Path::new("."), &[], &proof, &[], "after", &[]).is_none());
    }
}

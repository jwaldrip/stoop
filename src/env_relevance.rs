//! Environment names that can affect a recorded command.
//!
//! Input files are scanned once for candidate names while recording. A variable first
//! seen later is checked against those files before it can be treated as irrelevant.

use crate::input::Input;
use crate::pathutil::from_key;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

const SCAN_CHUNK_BYTES: usize = 64 * 1024;
#[cfg(test)]
const MAX_TEXT_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(test)]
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
    /// Unit hooks count every name until their own relevance handling is available.
    #[serde(default)]
    pub full_environment: bool,
    /// Every observed write target, used to guard future Actions file-command paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub write_targets: Option<Vec<String>>,
    /// Diagnostic counts from runtime hooks for the recorded launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_hooks: Option<BTreeMap<String, u32>>,
    /// Hook names that every candidate for this key must bind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_floor: Option<BTreeSet<String>>,
    /// Whether this proof binds the key's hook-enumeration dependency floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_enumeration_floor: Option<bool>,
    /// A legacy proof cannot acquire a new floor without being re-recorded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hook_floor_legacy: bool,
    /// Runtime hooks actually injected into the command that made this proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_runtime_hooks: Option<BTreeSet<String>>,
}

#[derive(Serialize, Eq, PartialEq)]
pub(crate) struct EnvRelevanceIdentity<'a> {
    reasons: &'a BTreeMap<String, String>,
    ignored: &'a [String],
    complete: bool,
    mention_hash: &'a str,
    full_environment: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    write_targets: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hook_floor: Option<&'a BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hook_enumeration_floor: Option<bool>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    hook_floor_legacy: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_runtime_hooks: Option<&'a BTreeSet<String>>,
}

impl EnvRelevance {
    pub(crate) fn identity(&self) -> EnvRelevanceIdentity<'_> {
        EnvRelevanceIdentity {
            reasons: &self.reasons,
            ignored: &self.ignored,
            complete: self.complete,
            mention_hash: &self.mention_hash,
            full_environment: self.full_environment,
            write_targets: self.write_targets.as_deref(),
            hook_floor: self.hook_floor.as_ref(),
            hook_enumeration_floor: self.hook_enumeration_floor,
            hook_floor_legacy: self.hook_floor_legacy,
            active_runtime_hooks: self.active_runtime_hooks.as_ref(),
        }
    }
}

/// Libraries and toolchains read these names implicitly rather than spelling them in a file.
pub(crate) fn implicit(name: &str) -> bool {
    if name.starts_with("CI_") {
        return false;
    }
    const EXACT: &[&str] = &[
        // Executable, home, temporary, and platform configuration paths.
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TMPDIR",
        "TMP",
        "TEMP",
        "TEMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "SYSTEMROOT",
        "COMSPEC",
        // Locale and tools that switch behavior in CI.
        "CI",
        "LANG",
        "LANGUAGE",
        "TZ",
        "TZDIR",
        // Shell startup variables and exported functions affect commands implicitly.
        "SHELLOPTS",
        "BASHOPTS",
        "BASH_ENV",
        "ENV",
        "PS4",
        // Go runtime, compiler, and module configuration.
        "GOFLAGS",
        "GOPATH",
        "GOROOT",
        "GOOS",
        "GOARCH",
        "GOENV",
        "GOWORK",
        "GOTOOLCHAIN",
        "GOEXPERIMENT",
        "GOMODCACHE",
        "GOCACHE",
        "GOPROXY",
        "GOSUMDB",
        "GOPRIVATE",
        "GONOPROXY",
        "GONOSUMDB",
        "GOINSECURE",
        "GOAMD64",
        "GOARM",
        "GOARM64",
        "GO386",
        "GOMIPS",
        "GOMIPS64",
        "GOPPC64",
        "GORISCV64",
        "GOWASM",
        // pnpm global executable lookup.
        "PNPM_HOME",
        // Rust compiler flags and wrapper selection.
        "RUSTFLAGS",
        "RUSTDOCFLAGS",
        "RUSTC",
        "RUSTDOC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        // Java and make configuration.
        "JAVA_HOME",
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
        "CLASSPATH",
        "MAKEFLAGS",
        "MFLAGS",
        "MAKELEVEL",
        // Native compilers, linkers, headers, and Apple SDK selection.
        "CC",
        "CXX",
        "AR",
        "AS",
        "LD",
        "RANLIB",
        "STRIP",
        "CFLAGS",
        "CXXFLAGS",
        "CPPFLAGS",
        "LDFLAGS",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "LIBRARY_PATH",
        "SDKROOT",
        "MACOSX_DEPLOYMENT_TARGET",
        "DEVELOPER_DIR",
        // Proxy, TLS trust, and reproducible-build settings.
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "SOURCE_DATE_EPOCH",
    ];
    const PREFIXES: &[&str] = &[
        "LC_",
        "CARGO_",
        "RUSTUP_",
        "NODE_",
        "PYTHON",
        "PIP_",
        "CGO_",
        "PKG_CONFIG_",
        "CMAKE_",
        "GIT_",
        "SSL_CERT_",
        "LD_",
        "DYLD_",
        "BASH_FUNC_",
    ];
    EXACT.contains(&name)
        || PREFIXES.iter().any(|prefix| name.starts_with(prefix))
        || name
            .as_bytes()
            .get(..11)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"npm_config_"))
}

fn scannable(name: &str) -> bool {
    if !name.contains('\0') {
        return !name.is_empty();
    }
    // The reserved prefix is ASCII, so its encoded raw name can be searched
    // in input bytes without treating all other non-UTF-8 names as text.
    #[cfg(unix)]
    if let Some(hex) = name.strip_prefix('\0') {
        return reserved_shim_name(name)
            && hex.len() % 2 == 0
            && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    false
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
    repository_complete: bool,
    runner_repo_only: bool,
    shell_dump: bool,
}

impl Scan {
    fn incomplete(&mut self, inside_repository: Option<bool>) {
        self.complete = false;
        if inside_repository != Some(false) {
            self.repository_complete = false;
        }
    }

    fn complete_for(&self, name: &str) -> bool {
        if self.runner_repo_only && runner_volatile(name) {
            self.repository_complete
        } else {
            self.complete
        }
    }
}

/// Classify the physical location, following intermediate links. Missing files
/// can still be classified from their parent; an unknown location fails closed.
fn inside_repository(root: Option<&Path>, path: &Path) -> Option<bool> {
    let root = root?;
    let physical = std::fs::canonicalize(path).or_else(|_| {
        let parent = path.parent().ok_or(std::io::ErrorKind::NotFound)?;
        std::fs::canonicalize(parent)
    });
    physical.ok().map(|path| path.starts_with(root))
}

/// Scan regular input bytes, including executable data, while verifying their proof hashes.
fn scan(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
    runner_repo_only: bool,
    detect_dump: bool,
) -> Scan {
    let mut result = Scan {
        reasons: BTreeMap::new(),
        complete: true,
        repository_complete: true,
        runner_repo_only,
        shell_dump: false,
    };
    let physical_root = std::fs::canonicalize(root).ok();
    let mut wanted = Vec::with_capacity(candidates.len());
    for name in candidates {
        if scannable(name) {
            wanted.push(name.as_str());
        } else {
            result
                .reasons
                .insert(name.clone(), "name cannot be scanned as text".into());
        }
    }
    let only_runner_names = wanted.iter().all(|name| runner_volatile(name));
    // A binary may pass a pointer into the middle of a stored string.
    // Substring matching also works across arbitrary non-UTF-8 delimiters.
    let matcher = match regex::bytes::RegexSet::new(wanted.iter().map(|name| {
        let decoded;
        let bytes = if name.starts_with('\0') {
            decoded = crate::run::env_name(name);
            decoded.as_encoded_bytes()
        } else {
            name.as_bytes()
        };
        let encoded: String = bytes.iter().map(|byte| format!(r"\x{byte:02X}")).collect();
        format!("(?-u:{encoded})")
    })) {
        Ok(matcher) => matcher,
        Err(_) => {
            result.incomplete(None);
            return result;
        }
    };
    let shell_dump = regex::bytes::Regex::new(
        r"(?m)(?:^|[^A-Za-z0-9_])(?:export(?:[ \t]+-[A-Za-z]*p[A-Za-z]*)?|(?:declare|typeset)[ \t]+-[A-Za-z]*[px][A-Za-z]*|compgen[ \t]+-e|set[ \t]*(?:[;|)&>`]|$)|cat[ \t]+/proc/[^ \t\n]*/environ)(?:$|[^A-Za-z0-9_])",
    )
    .expect("constant shell dump pattern");
    let overlap = wanted
        .iter()
        .map(|name| name.len())
        .max()
        .unwrap_or(0)
        .saturating_add(2)
        .max(64);
    let mut bytes = vec![0; SCAN_CHUNK_BYTES];
    let mut tail = Vec::new();
    let mut window = Vec::with_capacity(SCAN_CHUNK_BYTES.saturating_add(overlap));
    for input in inputs {
        let path = from_key(root, &input.path);
        let inside = inside_repository(physical_root.as_deref(), &path);
        if runner_repo_only && !detect_dump && only_runner_names && inside == Some(false) {
            continue;
        }
        let Some(expected_hash) = input
            .id
            .strip_prefix("f:")
            .or_else(|| input.id.strip_prefix("x:"))
        else {
            if input.id == "u" {
                result.incomplete(inside);
            }
            continue;
        };
        if inside.is_none() {
            result.repository_complete = false;
        }
        let Ok(mut file) = open_input(&path) else {
            result.incomplete(inside);
            continue;
        };
        if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
            result.incomplete(inside);
            continue;
        }
        let mut hasher = blake3::Hasher::new();
        tail.clear();
        let mut scan_shell = detect_dump && input.id.starts_with("f:");
        let mut first_chunk = true;
        let mut skip_shebang = false;
        let mut read_ok = true;
        loop {
            let count = match file.read(&mut bytes) {
                Ok(count) => count,
                Err(_) => {
                    result.incomplete(inside);
                    read_ok = false;
                    break;
                }
            };
            if count == 0 {
                break;
            }
            if first_chunk && bytes[..count].starts_with(b"#!") {
                skip_shebang = true;
                scan_shell = detect_dump;
            } else if first_chunk && bytes[..count].contains(&0) {
                // Shell commands cannot contain NUL. Binary strings such as "set"
                // must not be interpreted as shell environment dumps.
                scan_shell = false;
            }
            first_chunk = false;
            hasher.update(&bytes[..count]);
            window.clear();
            window.extend_from_slice(&tail);
            window.extend_from_slice(&bytes[..count]);
            if skip_shebang {
                if let Some(end) = window.iter().position(|byte| *byte == b'\n') {
                    skip_shebang = false;
                    if scan_shell && shell_dump.is_match(&window[end + 1..]) {
                        result.shell_dump = true;
                    }
                }
            } else if scan_shell && shell_dump.is_match(&window) {
                result.shell_dump = true;
            }
            for index in matcher.matches(&window).iter() {
                let name = wanted[index];
                if !runner_repo_only || !runner_volatile(name) || inside == Some(true) {
                    result
                        .reasons
                        .entry(name.to_owned())
                        .or_insert_with(|| format!("named in file {}", input.path));
                }
            }
            let keep = overlap.min(window.len());
            tail.clear();
            tail.extend_from_slice(&window[window.len() - keep..]);
        }
        if read_ok && hasher.finalize().to_hex().as_str() != expected_hash {
            result.incomplete(inside);
        }
    }
    result
}

pub(crate) fn mention_hash(mention: &str) -> String {
    // Deliberately incompatible with the old policy in both directions.
    blake3::hash(format!("env-relevance-v2:{}:{mention}", count_all()).as_bytes())
        .to_hex()
        .to_string()
}

pub(crate) fn count_all() -> bool {
    std::env::var_os("STOOP_ENV_COUNT_ALL").is_some_and(|v| v == "1")
}

pub(crate) fn runner_volatile(name: &str) -> bool {
    ["HOSTNAME", "INVOCATION_ID", "JOURNAL_STREAM"].contains(&name)
        || [
            "GITHUB_",
            "ACTIONS_",
            "RUNNER_",
            "NSC_",
            "NAMESPACE_",
            "CI_",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// A runtime-control key, including raw Unix names encoded by `env_key`.
pub(crate) fn reserved_shim_name(name: &str) -> bool {
    name.starts_with("STOOP_SHIM")
        || name.strip_prefix('\0').is_some_and(|hex| {
            hex.get(..20)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("53544f4f505f5348494d"))
        })
}

/// Stoop's own mode selectors are not command inputs unless the command names them.
pub(crate) fn requires_mention(name: &str) -> bool {
    runner_volatile(name)
        || reserved_shim_name(name)
        || name == "STOOP_TEST_TRACE_DROP"
        || matches!(
            name,
            "STOOP_FULL"
                | "STOOP_OFF"
                | "STOOP_SHADOW"
                | "STOOP_NO_RECORD"
                | "STOOP_SPLIT"
                | "STOOP_SPLIT_GROUP"
                | "STOOP_DEBUG"
                | "STOOP_MAX_AGE"
                | "STOOP_DROP_ON_FAILURE"
                | "STOOP_LOOKUP_TIMEOUT"
                | "STOOP_ENV_SCAN_ALL"
                | "STOOP_ENV_COUNT_ALL"
                | "STOOP_STORE"
                | "STOOP_STORE_STATE"
                | "STOOP_OUTPUTS_STORE"
                | "STOOP_RESTORE"
                | "STOOP_SYNC"
                | "STOOP_SYNC_WRITE"
                | "STOOP_PASS"
                | "STOOP_PASS_MODE"
                | "STOOP_REPORT"
                | "STOOP_DTRACE_DIAGNOSTIC"
                | "STOOP_LEARN_VOLATILE"
                | "STOOP_ENV_SALT"
                | "STOOP_REDACT_PATHS"
                | "STOOP_STRICT_ACTIONS"
                | "STOOP_DEFAULT_BRANCH"
                | "STOOP_RUN_NUMBER"
                | "STOOP_JOB_WORKFLOW_REF"
                | "STOOP_ALLOW_USES"
                | "STOOP_MATRIX"
                | "STOOP_PASS_ENV"
        )
}

fn direct_reason(
    name: &str,
    mention: &str,
    forced: &[String],
    observed: Option<&BTreeMap<String, &'static str>>,
    maintenance: Option<u32>,
) -> Option<&'static str> {
    if forced.iter().any(|item| item == name) {
        Some("forced by --env")
    } else if let Some(reason) = observed.and_then(|names| names.get(name)) {
        Some(*reason)
    } else if crate::volatile::mentioned(name, mention) {
        Some("named in command")
    } else if maintenance.is_some_and(|count| crate::run::maintenance_override(name, count)) {
        count_all().then_some("counted by default")
    } else if implicit(name) {
        Some("allowlisted")
    } else if count_all() && !requires_mention(name) {
        Some("counted by default")
    } else {
        None
    }
}

/// The words of a command line, each with whether it may name a dump program. A word is not one
/// when a command only tests or lists paths and so never runs it, as with `[ -e ./tools/printenv ]`,
/// `stat` or `ls`. Every other word may be one, so a form this matcher does not recognise still
/// counts.
fn dump_candidates(mention: &str) -> Vec<(&str, bool)> {
    const LOOKUPS: &[&str] = &[
        "[", "basename", "dirname", "file", "ls", "readlink", "stat", "test",
    ];
    const PREFIXES: &[&str] = &["!", "do", "elif", "else", "if", "then", "until", "while"];
    let mut words = Vec::new();
    for segment in
        mention.split(|c: char| matches!(c, ';' | '|' | '&' | '(' | ')' | '{' | '}' | '`' | '\n'))
    {
        // Whether the segment's command only looks at its operands, known once its name is read.
        let mut lookup: Option<bool> = None;
        for word in segment.split_whitespace() {
            if lookup.is_none() && !PREFIXES.contains(&word) {
                lookup = Some(LOOKUPS.contains(&word));
                words.push((word, true));
            } else {
                words.push((word, !lookup.unwrap_or(false)));
            }
        }
    }
    words
}

pub(crate) fn record(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
    mention: &str,
    forced: &[String],
    observed: &BTreeMap<String, &'static str>,
) -> EnvRelevance {
    // Environment dumps expose every name, including names absent from input files. A name that a
    // test, a stat or a listing only looks at (`[ -e ./tools/printenv ]`) is never run, so it is not
    // a dump. Any other mention counts, as before.
    let tokens = dump_candidates(mention);
    let words: Vec<&str> = tokens.iter().map(|(word, _)| *word).collect();
    let dumps_environment = words.iter().enumerate().any(|(i, word)| {
        let program = word.rsplit('/').next();
        let counts = tokens[i].1;
        (counts && program == Some("printenv"))
            || (counts
                && program == Some("env")
                && !{
                    let mut index = i + 1;
                    while words.get(index).is_some_and(|arg| {
                        matches!(*arg, "-i" | "--ignore-environment")
                            || (!arg.starts_with('-') && arg.contains('='))
                    }) {
                        index += 1;
                    }
                    words
                        .get(index)
                        .is_some_and(|arg| !arg.starts_with('-') && !arg.starts_with('>'))
                })
            || (*word == "export"
                && words.get(i + 1).is_none_or(|arg| {
                    (arg.starts_with('-') && arg.contains('p')) || arg.starts_with('>')
                }))
            || (matches!(*word, "declare" | "typeset")
                && words.get(i + 1).is_some_and(|arg| {
                    arg.starts_with('-') && (arg.contains('p') || arg.contains('x'))
                }))
            || (*word == "compgen" && words.get(i + 1) == Some(&"-e"))
            || (*word == "set" && words.get(i + 1).is_none_or(|arg| arg.starts_with('>')))
            || (*word == "cat"
                && words
                    .get(i + 1)
                    .is_some_and(|arg| arg.starts_with("/proc/") && arg.ends_with("/environ")))
    }) || inputs
        .iter()
        .any(|input| input.path.starts_with("/proc/") && input.path.ends_with("/environ"));
    if dumps_environment {
        return record_full(root, inputs, candidates, mention, forced, observed);
    }
    let mut scanned = scan(root, inputs, candidates, true, true);
    if scanned.shell_dump {
        return record_full(root, inputs, candidates, mention, forced, observed);
    }
    let maintenance = crate::run::maintenance_count();
    for name in candidates {
        if let Some(reason) = direct_reason(name, mention, forced, Some(observed), maintenance) {
            if forced.contains(name) || observed.contains_key(name) {
                scanned.reasons.insert(name.clone(), reason.into());
            } else {
                scanned
                    .reasons
                    .entry(name.clone())
                    .or_insert_with(|| reason.into());
            }
        } else if !scanned.complete_for(name) {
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
        full_environment: false,
        write_targets: Some(Vec::new()),
        runtime_hooks: None,
        hook_floor: Some(observed.keys().cloned().collect()),
        hook_enumeration_floor: Some(false),
        hook_floor_legacy: false,
        active_runtime_hooks: None,
    }
}

/// Changed-unit hooks retain their existing conservative whole-environment guard.
pub(crate) fn record_all(candidates: &[String], mention: &str) -> EnvRelevance {
    EnvRelevance {
        reasons: candidates
            .iter()
            .map(|name| {
                (
                    name.clone(),
                    "environment dump or changed-unit hook counts the full environment".into(),
                )
            })
            .collect(),
        ignored: Vec::new(),
        // New names must count too, without relying on a recorded file scan.
        complete: false,
        mention_hash: mention_hash(mention),
        full_environment: true,
        write_targets: Some(Vec::new()),
        runtime_hooks: None,
        hook_floor: Some(BTreeSet::new()),
        hook_enumeration_floor: Some(false),
        hook_floor_legacy: false,
        active_runtime_hooks: None,
    }
}

/// Full-environment operations still exclude runner noise unless repository
/// inputs or the command name it explicitly. An incomplete scan counts it.
pub(crate) fn record_full(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
    mention: &str,
    forced: &[String],
    observed: &BTreeMap<String, &'static str>,
) -> EnvRelevance {
    record_full_inner(root, inputs, candidates, mention, forced, observed, true)
}

fn record_full_inner(
    root: &Path,
    inputs: &[Input],
    candidates: &[String],
    mention: &str,
    forced: &[String],
    observed: &BTreeMap<String, &'static str>,
    conservative: bool,
) -> EnvRelevance {
    let scanned = scan(root, inputs, candidates, false, true);
    let mut result = record_all(candidates, mention);
    result.reasons.retain(|name, reason| {
        if forced.contains(name) {
            *reason = "forced by --env".into();
            return true;
        }
        if let Some(found) = observed.get(name) {
            *reason = (*found).into();
            return true;
        }
        if !requires_mention(name) {
            return true;
        }
        if let Some(found) = scanned.reasons.get(name) {
            *reason = found.clone();
            return true;
        }
        crate::volatile::mentioned(name, mention) || (conservative && !scanned.complete_for(name))
    });
    result.ignored = candidates
        .iter()
        .filter(|name| !result.reasons.contains_key(*name))
        .cloned()
        .collect();
    result.complete = scanned.complete;
    result.hook_floor = Some(observed.keys().cloned().collect());
    result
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
    if saved.hook_enumeration_floor == Some(true) {
        return Some(
            candidates
                .iter()
                .map(|name| {
                    let reason = saved
                        .reasons
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| "enumerated through a runtime hook".into());
                    (name.clone(), reason)
                })
                .collect(),
        );
    }
    if saved.full_environment {
        let hook_evidence = saved
            .hook_floor
            .as_ref()
            .is_some_and(|names| !names.is_empty());
        let ignored: BTreeSet<&str> = saved.ignored.iter().map(String::as_str).collect();
        let mut reasons = BTreeMap::new();
        let mut new_names = Vec::new();
        for name in candidates {
            if let Some(reason) = saved.reasons.get(name) {
                reasons.insert(name.clone(), reason.clone());
            } else if !requires_mention(name) {
                reasons.insert(
                    name.clone(),
                    "environment dump or changed-unit hook counts the full environment".into(),
                );
            } else if forced.contains(name) || crate::volatile::mentioned(name, mention) {
                reasons.insert(name.clone(), "named in command or forced by --env".into());
            } else if !ignored.contains(name.as_str()) {
                if hook_evidence
                    && ((!saved.complete && !runner_volatile(name)) || !scannable(name))
                {
                    reasons.insert(
                        name.clone(),
                        "input scan incomplete; counted conservatively".into(),
                    );
                } else {
                    new_names.push(name.clone());
                }
            }
        }
        if !new_names.is_empty() {
            let scanned = scan(root, inputs, &new_names, false, false);
            for name in new_names {
                if let Some(reason) = scanned.reasons.get(&name) {
                    reasons.insert(name, reason.clone());
                } else if hook_evidence && !scanned.complete_for(&name) {
                    reasons.insert(name, "input scan incomplete; counted conservatively".into());
                }
            }
        }
        return Some(reasons);
    }
    let ignored: BTreeSet<&str> = saved.ignored.iter().map(String::as_str).collect();
    let mut relevant = BTreeMap::new();
    let mut maybe_new = Vec::new();
    let maintenance = crate::run::maintenance_count();
    for name in candidates {
        if let Some(reason) = direct_reason(name, mention, forced, None, maintenance) {
            let reason = if reason == "counted by default" {
                saved
                    .reasons
                    .get(name)
                    .map(String::as_str)
                    .unwrap_or(reason)
            } else {
                reason
            };
            relevant.insert(name.clone(), reason.into());
        } else if let Some(reason) = saved.reasons.get(name) {
            relevant.insert(name.clone(), reason.clone());
        } else if runner_volatile(name) || !ignored.contains(name.as_str()) {
            if (!saved.complete && !runner_volatile(name)) || !scannable(name) {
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
        let scan = scan(root, inputs, &maybe_new, true, false);
        for name in maybe_new {
            if let Some(reason) = scan.reasons.get(&name) {
                relevant.insert(name, reason.clone());
            } else if !scan.complete_for(&name) {
                relevant.insert(name, "input scan incomplete; counted conservatively".into());
            }
        }
    }
    Some(relevant)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn record(
        root: &Path,
        inputs: &[Input],
        candidates: &[String],
        mention: &str,
        forced: &[String],
    ) -> EnvRelevance {
        super::record(root, inputs, candidates, mention, forced, &BTreeMap::new())
    }

    fn record_full(
        root: &Path,
        inputs: &[Input],
        candidates: &[String],
        mention: &str,
        forced: &[String],
    ) -> EnvRelevance {
        super::record_full(root, inputs, candidates, mention, forced, &BTreeMap::new())
    }
    #[test]
    fn observed_unset_names_are_preserved_in_both_recording_modes() {
        let observed =
            BTreeMap::from([("GITHUB_DYNAMIC".to_string(), "read through the fake hook")]);
        let candidates = names(&["GITHUB_DYNAMIC", "GITHUB_UNUSED"]);
        for proof in [
            super::record(Path::new("."), &[], &candidates, "run", &[], &observed),
            super::record_full(Path::new("."), &[], &candidates, "run", &[], &observed),
        ] {
            assert_eq!(
                proof.reasons["GITHUB_DYNAMIC"],
                "read through the fake hook"
            );
            assert!(!proof.reasons.contains_key("GITHUB_UNUSED"));
            let now = current(Path::new("."), &[], &proof, &candidates, "run", &[]).unwrap();
            assert_eq!(now["GITHUB_DYNAMIC"], "read through the fake hook");
            assert!(!now.contains_key("GITHUB_UNUSED"));
        }
    }

    #[test]
    fn forced_names_take_precedence_over_observed_names() {
        let observed =
            BTreeMap::from([("GITHUB_DYNAMIC".to_string(), "read through the fake hook")]);
        let candidates = names(&["GITHUB_DYNAMIC"]);
        let proof = super::record(
            Path::new("."),
            &[],
            &candidates,
            "run",
            &candidates,
            &observed,
        );
        assert_eq!(proof.reasons["GITHUB_DYNAMIC"], "forced by --env");
    }

    #[test]
    fn shim_controls_require_an_explicit_mention() {
        for name in [
            "STOOP_SHIMS",
            "STOOP_SHIM_DIAGNOSTIC",
            "STOOP_SHIM_HOME",
            "STOOP_SHIM_EVENTS",
            "STOOP_SHIM_ORIG_NODE_OPTIONS",
            "STOOP_TEST_TRACE_DROP",
        ] {
            assert!(requires_mention(name), "{name}");
            assert_unmentioned_variable_is_irrelevant(name);
        }
    }

    #[test]
    fn pass_controls_count_only_when_named_forced_or_observed() {
        if std::env::var_os("STOOP_PASS_CONTROL_TEST_CHILD").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "env_relevance::tests::pass_controls_count_only_when_named_forced_or_observed",
                    "--nocapture",
                ])
                .env("STOOP_PASS_CONTROL_TEST_CHILD", "1")
                .env("STOOP_ENV_COUNT_ALL", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        assert!(count_all());
        let fixture = Fixture::new();
        for name in ["STOOP_PASS", "STOOP_PASS_MODE"] {
            let candidates = names(&[name]);
            let unnamed = fixture.file("unnamed", b"ordinary input");
            let proof = record(&fixture.0, &[unnamed], &candidates, "run", &[]);
            assert!(!proof.reasons.contains_key(name), "{name}");
            let named = fixture.file("named", name.as_bytes());
            assert!(record(&fixture.0, &[named], &candidates, "run", &[])
                .reasons
                .contains_key(name));
            assert_eq!(
                direct_reason(name, name, &[], None, None),
                Some("named in command")
            );
            assert_eq!(
                direct_reason(name, "run", &candidates, None, None),
                Some("forced by --env")
            );
            let observed = BTreeMap::from([(name.to_owned(), "read through a hook")]);
            assert_eq!(
                direct_reason(name, "run", &[], Some(&observed), None),
                Some("read through a hook")
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn encoded_shim_controls_share_the_reserved_prefix_policy() {
        use std::os::unix::ffi::OsStringExt;

        let mut bytes = b"STOOP_SHIM_PRIVATE_".to_vec();
        bytes.push(0xff);
        let name = crate::run::env_key(&std::ffi::OsString::from_vec(bytes.clone()));
        let fixture = Fixture::new();
        let absent = fixture.file("script", b"echo nothing");
        let named = fixture.file("script-with-name", &bytes);
        let candidates = vec![name.clone()];
        assert!(requires_mention(&name));
        for full in [false, true] {
            let classify = |input: &Input| {
                if full {
                    record_full(
                        &fixture.0,
                        std::slice::from_ref(input),
                        &candidates,
                        "run",
                        &[],
                    )
                } else {
                    record(
                        &fixture.0,
                        std::slice::from_ref(input),
                        &candidates,
                        "run",
                        &[],
                    )
                }
            };
            assert!(
                !classify(&absent).reasons.contains_key(&name),
                "full={full}"
            );
            assert!(classify(&named).reasons.contains_key(&name), "full={full}");
        }
    }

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

    #[test]
    fn hook_ignores_unnamed_runner_but_counts_other_variables() {
        let candidates = names(&["GITHUB_UNUSED"]);
        let hook = record_full(Path::new("."), &[], &candidates, "run", &[]);
        assert!(!hook.reasons.contains_key("GITHUB_UNUSED"));
        let added = names(&["NEW_UNMENTIONED"]);
        assert!(current(Path::new("."), &[], &hook, &added, "run", &[])
            .unwrap()
            .contains_key("NEW_UNMENTIONED"));
    }

    #[test]
    fn incomplete_scans_count_new_runner_names_in_both_modes() {
        let fixture = Fixture::new();
        let unreadable = Input {
            path: "unreadable".into(),
            id: "u".into(),
            oid: None,
            oid_basis: None,
        };
        let candidates = names(&["GITHUB_APPEARED"]);
        for full in [false, true] {
            let mut initial = if full {
                record_full(
                    &fixture.0,
                    std::slice::from_ref(&unreadable),
                    &[],
                    "run",
                    &[],
                )
            } else {
                record(
                    &fixture.0,
                    std::slice::from_ref(&unreadable),
                    &[],
                    "run",
                    &[],
                )
            };
            if full {
                initial.hook_enumeration_floor = Some(true);
            }
            assert!(!initial.complete);
            assert!(
                current(
                    &fixture.0,
                    std::slice::from_ref(&unreadable),
                    &initial,
                    &candidates,
                    "run",
                    &[]
                )
                .unwrap()
                .contains_key("GITHUB_APPEARED"),
                "previously incomplete scan, full={full}"
            );

            let file = fixture.file("script", b"nothing relevant");
            let mut initial = if full {
                record_full(&fixture.0, std::slice::from_ref(&file), &[], "run", &[])
            } else {
                record(&fixture.0, std::slice::from_ref(&file), &[], "run", &[])
            };
            if full {
                initial.hook_enumeration_floor = Some(true);
            }
            assert!(initial.complete);
            fs::remove_file(fixture.0.join("script")).unwrap();
            assert!(
                current(&fixture.0, &[file], &initial, &candidates, "run", &[])
                    .unwrap()
                    .contains_key("GITHUB_APPEARED"),
                "newly incomplete scan, full={full}"
            );
        }
    }

    #[test]
    fn no_hook_full_environment_keeps_main_incomplete_scan_behavior() {
        let fixture = Fixture::new();
        let unreadable = Input {
            path: "unreadable".into(),
            id: "u".into(),
            oid: None,
            oid_basis: None,
        };
        let saved = record_full(
            &fixture.0,
            std::slice::from_ref(&unreadable),
            &[],
            "run",
            &[],
        );
        assert_eq!(saved.hook_enumeration_floor, Some(false));
        assert!(!saved.complete);
        let current = current(
            &fixture.0,
            &[unreadable],
            &saved,
            &names(&["GITHUB_APPEARED"]),
            "run",
            &[],
        )
        .unwrap();
        assert!(!current.contains_key("GITHUB_APPEARED"));
    }

    #[test]
    fn full_environment_counts_named_runner_and_ignores_other_runner_names() {
        let fixture = Fixture::new();
        let input = fixture.file("script", b"echo $GITHUB_NAMED");
        let candidates = names(&["GITHUB_NAMED", "GITHUB_UNUSED", "OTHER"]);
        let proof = record_full(
            &fixture.0,
            std::slice::from_ref(&input),
            &candidates,
            "run",
            &[],
        );
        assert!(proof.reasons.contains_key("GITHUB_NAMED"));
        assert!(!proof.reasons.contains_key("GITHUB_UNUSED"));
        assert!(proof.reasons.contains_key("OTHER"));
        let current = current(&fixture.0, &[input], &proof, &candidates, "run", &[]).unwrap();
        assert_eq!(current, proof.reasons);
    }

    #[test]
    fn full_environment_reuses_recorded_names_and_scans_new_names() {
        let fixture = Fixture::new();
        let input = fixture.file("script", b"echo $GITHUB_NEW");
        let initial = names(&["GITHUB_UNUSED", "OTHER"]);
        let proof = record_full(
            &fixture.0,
            std::slice::from_ref(&input),
            &initial,
            "run",
            &[],
        );
        let expanded = names(&["GITHUB_UNUSED", "GITHUB_NEW", "OTHER"]);
        let classified = current(
            &fixture.0,
            std::slice::from_ref(&input),
            &proof,
            &expanded,
            "run",
            &[],
        )
        .unwrap();
        assert!(classified.contains_key("GITHUB_NEW"));
        assert!(!classified.contains_key("GITHUB_UNUSED"));
        fs::write(fixture.0.join("script"), b"GITHUB_UNUSED").unwrap();
        let known = current(&fixture.0, &[input], &proof, &initial, "run", &[]).unwrap();
        assert_eq!(known, proof.reasons);
    }

    #[test]
    fn mode_controls_count_only_when_named_but_passed_values_still_count() {
        let fixture = Fixture::new();
        let input = fixture.file("script", b"echo $STOOP_FULL");
        let candidates = names(&[
            "STOOP_FULL",
            "STOOP_SPLIT",
            "STOOP_STORE_STATE",
            "STOOP_CHANGED",
        ]);
        for proof in [
            record(
                &fixture.0,
                std::slice::from_ref(&input),
                &candidates,
                "run",
                &[],
            ),
            record_full(
                &fixture.0,
                std::slice::from_ref(&input),
                &candidates,
                "run",
                &[],
            ),
        ] {
            assert!(proof.reasons.contains_key("STOOP_FULL"));
            assert!(!proof.reasons.contains_key("STOOP_SPLIT"));
            assert!(!proof.reasons.contains_key("STOOP_STORE_STATE"));
            assert_eq!(
                proof.reasons.contains_key("STOOP_CHANGED"),
                proof.full_environment
            );
        }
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
    fn unmentioned_non_runner_environment_is_irrelevant() {
        assert_unmentioned_variable_is_irrelevant("SHLVL");
    }

    #[test]
    fn unmentioned_ci_environment_change_does_not_invalidate_skip() {
        assert_unmentioned_variable_is_irrelevant("CI_UNMENTIONED_VARIABLE");
    }

    #[test]
    fn read_file_names_match_substrings() {
        let fixture = Fixture::new();
        let input = fixture.file("script", b"CI_MODE OTHER_SETTING FOO_EXTRA");
        let candidates = names(&["CI_MODE", "OTHER_SETTING", "FOO", "UNKNOWN"]);
        let proof = record(&fixture.0, &[input], &candidates, "run", &[]);
        assert!(proof.complete);
        assert_eq!(proof.reasons["CI_MODE"], "named in file script");
        assert_eq!(proof.reasons["OTHER_SETTING"], "named in file script");
        assert_eq!(proof.reasons["FOO"], "named in file script");
        assert!(!proof.reasons.contains_key("UNKNOWN"));
        let actual = current(&fixture.0, &[], &proof, &candidates, "run", &[]).unwrap();
        assert!(actual.contains_key("FOO") && !actual.contains_key("UNKNOWN"));
    }

    #[test]
    fn newly_added_file_name_is_detected_and_irrelevant_names_are_ignored() {
        let fixture = Fixture::new();
        let input = fixture.file("settings", b"USE_NEW_VAR");
        let proof = record(&fixture.0, std::slice::from_ref(&input), &[], "run", &[]);
        let candidates = names(&["USE_NEW_VAR", "NOT_IN_ANY_FILE"]);
        let actual = current(&fixture.0, &[input], &proof, &candidates, "run", &[]).unwrap();
        assert!(actual.contains_key("USE_NEW_VAR"));
        assert!(!actual.contains_key("NOT_IN_ANY_FILE"));
    }

    #[test]
    fn implicit_command_and_forced_names_are_always_counted() {
        let candidates = names(&[
            "PATH",
            "NODE_ENV",
            "LC_TIME",
            "CARGO_TARGET_DIR",
            "GIT_CONFIG_GLOBAL",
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
        for name in &candidates[..5] {
            assert_eq!(proof.reasons[name], "allowlisted");
        }
    }

    #[test]
    fn runtime_environment_families_count_without_a_mention() {
        let expected = [
            "CI",
            "LANGUAGE",
            "LC_TIME",
            "TZDIR",
            "TMP",
            "TEMP",
            "USERPROFILE",
            "CARGO_BUILD_TARGET",
            "RUSTUP_TOOLCHAIN",
            "RUSTDOCFLAGS",
            "RUSTC_WRAPPER",
            "NODE_OPTIONS",
            "NODE_ENV",
            "PYTHONUTF8",
            "PYTHONWARNINGS",
            "GOFLAGS",
            "GOPATH",
            "GOTOOLCHAIN",
            "CGO_CFLAGS",
            "JAVA_TOOL_OPTIONS",
            "MAKEFLAGS",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "CC",
            "CXX",
            "GIT_DIR",
            "SOURCE_DATE_EPOCH",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "DYLD_LIBRARY_PATH",
            "LD_LIBRARY_PATH",
            "SHELLOPTS",
            "BASHOPTS",
            "BASH_ENV",
            "ENV",
            "PS4",
            "NPM_CONFIG_REGISTRY",
            "npm_config_ignore_scripts",
            "Npm_Config_ignore_scripts",
            "PIP_REQUIRE_VIRTUALENV",
            "PNPM_HOME",
            "BASH_FUNC_fixture%%",
        ];
        for name in expected {
            assert!(implicit(name), "{name} affects runtime behavior");
        }
        for name in [
            "CI_CARGO_BUILD_TARGET",
            "CI_DEBUG",
            "UNRELATED_ENV",
            "GOOGLE_PROJECT",
        ] {
            assert!(!implicit(name), "{name} is not an implicit runtime input");
        }
    }

    #[test]
    fn substrings_and_non_word_names_in_read_files_count() {
        let fixture = Fixture::new();
        let input = fixture.file(
            "settings",
            "PREFIX_CI_SWITCH_SUFFIX HAS-DASH café_MODE".as_bytes(),
        );
        let candidates = names(&["CI_SWITCH", "SWITCH", "HAS-DASH", "café_MODE", "ABSENT"]);
        let proof = record(&fixture.0, &[input], &candidates, "run", &[]);
        for name in &candidates[2..4] {
            assert_eq!(
                proof.reasons.get(name).map(String::as_str),
                Some("named in file settings")
            );
        }
        assert!(proof.reasons.contains_key("CI_SWITCH"));
        assert!(proof.reasons.contains_key("SWITCH"));
        assert!(!proof.reasons.contains_key("ABSENT"));
    }

    #[test]
    fn ci_name_in_command_counts_even_without_a_read_file() {
        let candidates = names(&["CI_DEBUG", "CI_UNUSED"]);
        let proof = record(Path::new("."), &[], &candidates, "echo $CI_DEBUG", &[]);
        assert_eq!(
            proof.reasons.get("CI_DEBUG").map(String::as_str),
            Some("named in command")
        );
        assert!(!proof.reasons.contains_key("CI_UNUSED"));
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
    fn binary_file_names_and_invalid_name_encoding_count() {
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
        assert!(proof.reasons.contains_key("CI_VAR"));
        assert!(proof.reasons.contains_key("\0ff"));
        assert!(!proof.reasons.contains_key("HAS-DASH"));
    }

    #[test]
    fn binary_shell_keywords_do_not_indicate_an_environment_dump() {
        let fixture = Fixture::new();
        let binary = fixture.file("library", b"\x7fELF\0set\nexport -p\nGITHUB_NAMED\0");
        let proof = record(
            &fixture.0,
            &[binary],
            &names(&["GITHUB_NAMED", "GITHUB_UNUSED"]),
            "run",
            &[],
        );
        assert!(!proof.full_environment);
        assert!(proof.reasons.contains_key("GITHUB_NAMED"));
        assert!(proof.ignored.contains(&"GITHUB_UNUSED".to_string()));
    }

    #[test]
    fn binary_classification_requires_the_recorded_content_hash() {
        let fixture = Fixture::new();
        let candidates = names(&["NEEDED_VARIABLE"]);
        for late_nul in [false, true] {
            let input = fixture.file("changed-binary", b"NEEDED_VARIABLE");
            let old = record(&fixture.0, std::slice::from_ref(&input), &[], "run", &[]);
            let mut changed = vec![b'x'; if late_nul { BINARY_SAMPLE_BYTES } else { 0 }];
            changed.push(0);
            fs::write(fixture.0.join("changed-binary"), changed).unwrap();
            let proof = record(
                &fixture.0,
                std::slice::from_ref(&input),
                &candidates,
                "run",
                &[],
            );
            assert!(!proof.complete, "late NUL: {late_nul}");
            assert!(proof.reasons.contains_key("NEEDED_VARIABLE"));
            let decision = current(&fixture.0, &[input], &old, &candidates, "run", &[]).unwrap();
            assert!(decision.contains_key("NEEDED_VARIABLE"));
        }
    }

    #[test]
    fn an_unchanged_large_binary_can_be_excluded() {
        let fixture = Fixture::new();
        let input = fixture.file("large-binary", &vec![0; MAX_TEXT_BYTES as usize + 1]);
        let proof = record(&fixture.0, &[input], &names(&["NOT_IN_TEXT"]), "run", &[]);
        assert!(proof.complete);
        assert!(!proof.reasons.contains_key("NOT_IN_TEXT"));
    }

    #[test]
    fn names_across_chunk_boundaries_are_detected() {
        let fixture = Fixture::new();
        let mut bytes = vec![b' '; SCAN_CHUNK_BYTES - 4];
        bytes.extend_from_slice(b"GITHUB_OUTPUT ");
        let input = fixture.file("large", &bytes);
        let proof = record(
            &fixture.0,
            &[input],
            &names(&["GITHUB_OUTPUT", "GITHUB_STATE"]),
            "run",
            &[],
        );
        assert!(proof.complete);
        assert!(proof.reasons.contains_key("GITHUB_OUTPUT"));
        assert!(!proof.reasons.contains_key("GITHUB_STATE"));
    }

    #[test]
    fn binary_substrings_survive_invalid_bytes_and_chunk_boundaries() {
        let fixture = Fixture::new();
        let mut bytes = vec![0xff; SCAN_CHUNK_BYTES - 4];
        bytes.extend_from_slice(b"XXGITHUB_OUTPUT\xff");
        let input = fixture.file("binary", &bytes);
        let proof = record(
            &fixture.0,
            &[input],
            &names(&["GITHUB_OUTPUT", "GITHUB_UNUSED"]),
            "run",
            &[],
        );
        assert!(proof.complete);
        assert_eq!(proof.reasons["GITHUB_OUTPUT"], "named in file binary");
        assert!(!proof.reasons.contains_key("GITHUB_UNUSED"));
    }

    #[test]
    fn environment_dump_excludes_unnamed_runner_variables() {
        let candidates = names(&["GITHUB_OUTPUT", "OTHER"]);
        for command in ["printenv", "/usr/bin/env"] {
            let proof = record(Path::new("."), &[], &candidates, command, &[]);
            assert!(proof.full_environment);
            assert!(!proof.reasons.contains_key("GITHUB_OUTPUT"));
            assert!(proof.reasons.contains_key("OTHER"));
        }
    }

    #[test]
    fn a_name_only_looked_at_is_not_a_dump_and_a_run_one_is() {
        let candidates = names(&["OTHER"]);
        let looked_at =
            "if [ -e ./tools/printenv ]; then echo present > result; else echo absent > result; fi";
        assert!(!record(Path::new("."), &[], &candidates, looked_at, &[]).full_environment);
        assert!(!record(Path::new("."), &[], &candidates, "stat printenv", &[]).full_environment);
        for command in [
            "printenv",
            "/usr/bin/env",
            "if true; then printenv; fi",
            "env printenv",
            "[ -e x ] && printenv",
        ] {
            let proof = record(Path::new("."), &[], &candidates, command, &[]);
            assert!(proof.full_environment, "{command}");
        }
    }

    #[test]
    fn executable_script_environment_dump_counts_all_names() {
        let fixture = Fixture::new();
        let mut input = fixture.file("script", b"#!/bin/sh\nexport -p > result\n");
        input.id = input.id.replacen("f:", "x:", 1);
        let proof = record(&fixture.0, &[input], &names(&["GITHUB_UNUSED"]), "run", &[]);
        assert!(proof.full_environment);
    }

    #[test]
    fn shell_dump_forms_and_clean_wrappers_are_distinguished() {
        let fixture = Fixture::new();
        for (index, text) in [
            "(export -p)",
            "{ declare -px; }",
            "$(typeset -xp)",
            "`export -pn`",
            "compgen -e",
        ]
        .iter()
        .enumerate()
        {
            let input = fixture.file(&format!("dump-{index}"), text.as_bytes());
            let proof = record(
                &fixture.0,
                &[input],
                &names(&["GITHUB_UNUSED"]),
                "sh script",
                &[],
            );
            assert!(proof.full_environment, "{text}");
        }
        let mut script = fixture.file("wrapper", b"#!/usr/bin/env sh\nenv FIXED=value /bin/true\n");
        script.id = script.id.replacen("f:", "x:", 1);
        let proof = record(
            &fixture.0,
            &[script],
            &names(&["GITHUB_UNUSED"]),
            "sh wrapper",
            &[],
        );
        assert!(!proof.full_environment);
    }

    #[test]
    fn runner_ids_and_context_are_scanned() {
        let volatile = names(&[
            "GITHUB_ENV",
            "GITHUB_OUTPUT",
            "GITHUB_PATH",
            "GITHUB_STATE",
            "GITHUB_STEP_SUMMARY",
            "GITHUB_RUN_ID",
            "GITHUB_RUN_NUMBER",
            "ACTIONS_ORCHESTRATION_ID",
            "RUNNER_NAME",
            "RUNNER_TRACKING_ID",
            "HOSTNAME",
            "INVOCATION_ID",
            "JOURNAL_STREAM",
        ]);
        let context = names(&[
            "GITHUB_RUN_ATTEMPT",
            "GITHUB_EVENT_NAME",
            "GITHUB_ACTOR",
            "GITHUB_REF",
            "GITHUB_REF_NAME",
            "GITHUB_SHA",
            "GITHUB_EVENT_PATH",
        ]);
        let fixture = Fixture::new();
        let input = fixture.file("script", b"GITHUB_OUTPUT");
        let mut candidates = volatile.clone();
        candidates.extend(context.clone());
        let proof = record(&fixture.0, &[input], &candidates, "run", &[]);
        assert!(proof.reasons.contains_key("GITHUB_OUTPUT"));
        for name in &volatile[1..] {
            if name != "GITHUB_OUTPUT" {
                assert!(!proof.reasons.contains_key(name), "{name}");
            }
        }
        for name in context {
            assert!(!proof.reasons.contains_key(&name), "{name}");
        }
    }

    #[test]
    fn runner_names_use_repository_inputs_while_ordinary_names_use_all_inputs() {
        let repo = Fixture::new();
        let outside = Fixture::new();
        let mut tool = outside.file("tool", b"HOSTNAME GITHUB_EVENT_NAME SHLVL");
        tool.path = outside.0.join("tool").to_string_lossy().into_owned();
        let candidates = names(&["HOSTNAME", "GITHUB_EVENT_NAME", "SHLVL"]);
        let proof = record(
            &repo.0,
            std::slice::from_ref(&tool),
            &candidates,
            "run",
            &[],
        );
        assert!(!proof.reasons.contains_key("HOSTNAME"));
        assert!(!proof.reasons.contains_key("GITHUB_EVENT_NAME"));
        assert!(proof.reasons["SHLVL"].starts_with("named in file "));
        let repository_file = repo.file("config", b"HOSTNAME GITHUB_EVENT_NAME");
        let proof = record(&repo.0, &[tool, repository_file], &candidates, "run", &[]);
        assert_eq!(proof.reasons["HOSTNAME"], "named in file config");
        assert_eq!(proof.reasons["GITHUB_EVENT_NAME"], "named in file config");
        for name in ["HOSTNAME", "GITHUB_EVENT_NAME"] {
            let command = format!("run {name}");
            let proof = record(&repo.0, &[], &candidates, &command, &[]);
            assert_eq!(proof.reasons[name], "named in command");
        }
    }

    #[test]
    fn full_environment_keeps_outside_runner_mentions() {
        let repo = Fixture::new();
        let outside = Fixture::new();
        let mut tool = outside.file("tool", b"GITHUB_MODE");
        tool.path = outside.0.join("tool").to_string_lossy().into_owned();
        let candidates = names(&["GITHUB_MODE"]);
        let ordinary = record(
            &repo.0,
            std::slice::from_ref(&tool),
            &candidates,
            "run",
            &[],
        );
        assert!(!ordinary.reasons.contains_key("GITHUB_MODE"));
        let full = record_full(&repo.0, &[tool], &candidates, "run", &[]);
        assert!(full.reasons["GITHUB_MODE"].starts_with("named in file "));
    }

    #[test]
    fn ignored_runner_names_are_rechecked_in_a_different_checkout() {
        let first = Fixture::new();
        let second = Fixture::new();
        let mut input = second.file("config", b"GITHUB_MODE");
        input.path = second.0.join("config").to_string_lossy().into_owned();
        let candidates = names(&["GITHUB_MODE"]);
        let proof = record(
            &first.0,
            std::slice::from_ref(&input),
            &candidates,
            "run",
            &[],
        );
        assert!(!proof.reasons.contains_key("GITHUB_MODE"));
        let same = current(
            &first.0,
            std::slice::from_ref(&input),
            &proof,
            &candidates,
            "run",
            &[],
        )
        .unwrap();
        assert!(!same.contains_key("GITHUB_MODE"));
        let moved = current(&second.0, &[input], &proof, &candidates, "run", &[]).unwrap();
        assert!(moved["GITHUB_MODE"].starts_with("named in file "));
    }

    #[test]
    fn outside_scan_failure_does_not_invalidate_a_complete_repository_scan() {
        let repo = Fixture::new();
        let outside = Fixture::new();
        let mut tool = outside.file("tool", b"old");
        tool.path = outside.0.join("tool").to_string_lossy().into_owned();
        fs::write(&tool.path, b"changed").unwrap();
        let repository_file = repo.file("config", b"no variable names");
        let inputs = [tool, repository_file];
        let candidates = names(&["HOSTNAME", "GITHUB_EVENT_NAME", "SHLVL"]);
        let proof = record(&repo.0, &inputs, &candidates, "run", &[]);
        assert!(!proof.complete);
        assert!(!proof.reasons.contains_key("HOSTNAME"));
        assert!(!proof.reasons.contains_key("GITHUB_EVENT_NAME"));
        assert_eq!(
            proof.reasons["SHLVL"],
            "input scan incomplete; counted conservatively"
        );
        let later = current(
            &repo.0,
            &inputs,
            &proof,
            &names(&["GITHUB_NEW"]),
            "run",
            &[],
        )
        .unwrap();
        assert!(!later.contains_key("GITHUB_NEW"));
        fs::remove_file(repo.0.join("config")).unwrap();
        let later = current(
            &repo.0,
            &inputs,
            &proof,
            &names(&["GITHUB_NEW"]),
            "run",
            &[],
        )
        .unwrap();
        assert_eq!(
            later["GITHUB_NEW"],
            "input scan incomplete; counted conservatively"
        );
    }

    #[cfg(unix)]
    #[test]
    fn runner_location_follows_physical_paths_across_links() {
        use std::os::unix::fs::symlink;

        let repo = Fixture::new();
        let outside = Fixture::new();
        let mut tool = outside.file("tool", b"HOSTNAME");
        symlink(&outside.0, repo.0.join("vendor")).unwrap();
        tool.path = "vendor/tool".into();
        let candidates = names(&["HOSTNAME"]);
        let proof = record(&repo.0, &[tool], &candidates, "run", &[]);
        assert!(!proof.reasons.contains_key("HOSTNAME"));
        let mut repo_file = repo.file("config", b"HOSTNAME");
        symlink(&repo.0, outside.0.join("checkout")).unwrap();
        repo_file.path = outside
            .0
            .join("checkout/config")
            .to_string_lossy()
            .into_owned();
        let proof = record(&repo.0, &[repo_file], &candidates, "run", &[]);
        assert!(proof.reasons.contains_key("HOSTNAME"));
    }

    #[test]
    fn earlier_relevance_policy_is_not_accepted() {
        let mut proof = record(Path::new("."), &[], &[], "run", &[]);
        for old in ["false:run", "true:run"] {
            proof.mention_hash = blake3::hash(old.as_bytes()).to_hex().to_string();
            assert!(current(Path::new("."), &[], &proof, &[], "run", &[]).is_none());
        }
    }

    #[test]
    fn changed_command_text_invalidates_the_relevance_decision() {
        let proof = record(Path::new("."), &[], &[], "before", &[]);
        assert!(current(Path::new("."), &[], &proof, &[], "after", &[]).is_none());
    }
}

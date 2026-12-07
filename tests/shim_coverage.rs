//! Differential coverage of the existing v1 Node and CPython hooks.
#![cfg(feature = "fault-injection")]

mod common;
mod support;

#[cfg(target_os = "linux")]
use common::shim::ShimCapture;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use common::shim::{require, ShimFixture};
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use serde_json::{json, Value};
#[cfg(target_os = "linux")]
use std::collections::{BTreeMap, HashMap};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize)]
struct Manifest {
    schema: u32,
    fixture: String,
    runtime: String,
    version: String,
    abi: String,
    roles: Vec<String>,
    observations: Vec<Expected>,
    #[serde(default)]
    forced: Vec<Forced>,
    #[serde(default)]
    conditional: Vec<Conditional>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize)]
struct Forced {
    call: String,
    arch: String,
    reason: String,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize)]
struct Conditional {
    name: String,
    arch: String,
    path_contains: String,
    library_name: String,
    loader_token: String,
    rows_per_process: usize,
    reason: String,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug, Deserialize)]
struct Expected {
    role: String,
    op: String,
    path: Option<String>,
    env: Option<String>,
    outcome: String,
    hook: bool,
    phase: Option<String>,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Debug)]
struct Fact {
    role: String,
    process: (u64, u64),
    pid: u64,
    op: String,
    path: Option<PathBuf>,
    name: Option<String>,
    ok: Option<bool>,
    at: usize,
}

#[cfg(target_os = "linux")]
fn manifest(runtime: &str) -> Manifest {
    let text = match runtime {
        "node" => include_str!("fixtures/shim/coverage/node.json"),
        "python" => include_str!("fixtures/shim/coverage/python.json"),
        _ => panic!("unknown runtime"),
    };
    let result: Manifest = serde_json::from_str(text).expect("valid fixture manifest");
    assert_eq!(result.schema, 1);
    assert_eq!(result.runtime, runtime);
    assert!(!result.abi.is_empty());
    assert!(result.roles.iter().any(|role| role == "root"));
    result
}

#[cfg(target_os = "linux")]
fn parse_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            };
            Some(digit(pair[0])? << 4 | digit(pair[1])?)
        })
        .collect()
}

#[cfg(target_os = "linux")]
fn path_from_hex(text: &str) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    Some(PathBuf::from(std::ffi::OsString::from_vec(parse_hex(
        text,
    )?)))
}

#[cfg(target_os = "linux")]
fn path_hex(path: &Path) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt;
    let mut encoded = String::new();
    for byte in path.as_os_str().as_bytes() {
        write!(encoded, "{byte:02x}").unwrap();
    }
    encoded
}

#[cfg(target_os = "linux")]
fn event_path(event: &Value) -> Option<PathBuf> {
    if let Some(path) = event.get("p").and_then(Value::as_str) {
        Some(PathBuf::from(path))
    } else {
        path_from_hex(event.get("px")?.as_str()?)
    }
}

#[cfg(target_os = "linux")]
fn expected_fact(expected: &Expected, fact: &Fact, root: &Path) -> bool {
    let same_identity = if let Some(path) = &expected.path {
        fact.path.as_ref() == Some(&root.join(path))
    } else {
        fact.name.as_ref() == expected.env.as_ref()
    };
    same_identity
        && fact.role == expected.role
        && fact.op == expected.op
        && (expected.env.is_some() || fact.ok == Some(expected.outcome == "success"))
}

#[cfg(target_os = "linux")]
/// Only the declared data directory is the application differential. Other hook
/// events remain in the receipt and in the full tracer reconciliation.
fn compare(manifest: &Manifest, facts: &[Fact], root: &Path) -> Vec<String> {
    let mut errors = Vec::new();
    for expected in &manifest.observations {
        let present = facts.iter().any(|fact| expected_fact(expected, fact, root));
        if expected.hook != present {
            errors.push(format!(
                "{} {} {} expected hook={} got {}",
                expected.role,
                expected.op,
                expected
                    .path
                    .as_deref()
                    .or(expected.env.as_deref())
                    .unwrap_or("?"),
                expected.hook,
                present
            ));
        }
    }
    for fact in facts {
        let Some(path) = fact.path.as_deref() else {
            continue;
        };
        if !path.starts_with(root.join("data")) {
            continue;
        }
        if !manifest
            .observations
            .iter()
            .any(|expected| expected.hook && expected_fact(expected, fact, root))
        {
            errors.push(format!(
                "unexpected {} {} {}",
                fact.role,
                fact.op,
                path.display()
            ));
        }
    }
    errors.sort();
    errors.dedup();
    errors
}

#[cfg(target_os = "linux")]
fn escaped(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    path.as_os_str()
        .as_bytes()
        .iter()
        .flat_map(|byte| std::ascii::escape_default(*byte))
        .map(char::from)
        .collect()
}

#[cfg(target_os = "linux")]
fn normalized(path: &Path, prefixes: &[(&Path, &str)]) -> String {
    for (prefix, label) in prefixes {
        if let Ok(rest) = path.strip_prefix(prefix) {
            if rest.as_os_str().is_empty() {
                return (*label).to_owned();
            }
            return format!("{label}/{}", escaped(rest));
        }
    }
    escaped(path)
}

#[cfg(target_os = "linux")]
fn unique_normalization<'a>(
    paths: impl IntoIterator<Item = &'a Path>,
    prefixes: &[(&Path, &str)],
) -> Result<(), String> {
    let mut seen: HashMap<String, PathBuf> = HashMap::new();
    for path in paths {
        let row = normalized(path, prefixes);
        if seen
            .insert(row.clone(), path.to_path_buf())
            .is_some_and(|previous| previous != path)
        {
            return Err(format!("normalization collision for {row}"));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn normalization_uses_exact_issued_directory_and_rejects_collisions() {
    let events = Path::new("/fixture/shims/runs/issued/l0");
    let root = Path::new("/fixture");
    let other = Path::new("/fixture/shims/runs/other/l0/input");
    let prefixes = [(events, "<hook-events>"), (root, "<fixture>")];
    assert_eq!(
        normalized(&events.join("input"), &prefixes),
        "<hook-events>/input"
    );
    assert_eq!(
        normalized(other, &prefixes),
        "<fixture>/shims/runs/other/l0/input"
    );
    let colliding = [(Path::new("/a"), "<same>"), (Path::new("/b"), "<same>")];
    assert!(unique_normalization([Path::new("/a/x"), Path::new("/b/x")], &colliding).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn comparator_rejects_wrong_operation_and_omitted_path() {
    let root = Path::new("/fixture/root");
    let expected = Expected {
        role: "root".into(),
        op: "open".into(),
        path: Some("data/input".into()),
        env: None,
        outcome: "success".into(),
        hook: true,
        phase: None,
    };
    let mut spec = Manifest {
        schema: 1,
        fixture: "comparator".into(),
        runtime: "node".into(),
        version: "test".into(),
        abi: "test".into(),
        roles: vec!["root".into()],
        observations: vec![expected],
        forced: Vec::new(),
        conditional: Vec::new(),
    };
    let facts = vec![Fact {
        role: "root".into(),
        process: (1, 1),
        pid: 1,
        op: "open".into(),
        path: Some(root.join("data/input")),
        name: None,
        ok: Some(true),
        at: 0,
    }];
    assert!(compare(&spec, &facts, root).is_empty());
    spec.observations[0].op = "stat".into();
    assert!(!compare(&spec, &facts, root).is_empty());
    spec.observations[0].op = "open".into();
    spec.observations[0].outcome = "failure".into();
    assert!(!compare(&spec, &facts, root).is_empty());
    spec.observations.clear();
    assert!(!compare(&spec, &facts, root).is_empty());
}

/// Read classes of the §3.3 oracle, in the order Amendment 2 (A2.1) gives them.
/// The classifier is pure: the caller derives each input from the trace and the
/// hook streams, and the controls below drive it with synthetic traces, given as
/// trace positions.
// Linux runs the measurement and uses every item here. macOS runs only the controls.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod classify {
    use std::fmt::Write as _;

    /// What the oracle can prove about one image's hook.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Proof {
        /// One verified hook stream, with its role marker.
        Hooked,
        /// No verified hook stream of its own.
        Unhooked,
        /// Streams the oracle cannot attribute to one role.
        Unproven,
    }

    /// The class of one tracer read.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Class {
        Matched,
        Repeat,
        /// Never assigned in C0a; it exists for a named auxiliary method.
        #[allow(dead_code)]
        Auxiliary,
        HookOwned,
        PreHook,
        Bypass,
        Unhooked,
        Unexplained,
    }

    impl Class {
        /// Every class, in the order the table prints its counts.
        pub(super) const ALL: [Class; 8] = [
            Class::Matched,
            Class::Repeat,
            Class::Auxiliary,
            Class::HookOwned,
            Class::PreHook,
            Class::Bypass,
            Class::Unhooked,
            Class::Unexplained,
        ];

        pub(super) fn name(self) -> &'static str {
            match self {
                Class::Matched => "matched",
                Class::Repeat => "repeat",
                Class::Auxiliary => "auxiliary",
                Class::HookOwned => "hook-owned",
                Class::PreHook => "pre-hook",
                Class::Bypass => "bypass",
                Class::Unhooked => "unhooked",
                Class::Unexplained => "unexplained",
            }
        }

        /// A miss. Any miss makes the standalone verdict `no`.
        pub(super) fn is_missed(self) -> bool {
            matches!(
                self,
                Class::Repeat
                    | Class::PreHook
                    | Class::Unhooked
                    | Class::Bypass
                    | Class::Unexplained
            )
        }

        fn meaning(self) -> &'static str {
            match self {
                Class::Matched => "The hook recorded the same path with a compatible operation at or after its hook start. Covered.",
                Class::Repeat => "The v1 hook deduplicates by process image and operation/path key (including outcome in Python), so a repeat may be hooked or a native bypass and is unproven for the verdict.",
                Class::Auxiliary => "Covered by a named auxiliary method with its own receipt. No C0a row takes this class.",
                Class::HookOwned => "Ignored shim-home I/O from an image with a verified hook start. Listed, not a miss.",
                Class::PreHook => "Read by the runtime or loader before the image's first thread and its hook start, or in the root launch image. A miss.",
                Class::Bypass => "A declared read the hook does not record (`hook: false`) in a hooked role. A miss.",
                Class::Unhooked => "Read in an image with no proven hook of its own: a shell, a native child, a fork copy or an unproven image. A miss.",
                Class::Unexplained => "Any other read the hook did not record. A miss.",
            }
        }
    }

    /// What A2.1 reads about one tracer read and its image.
    #[derive(Clone, Copy, Debug)]
    pub(super) struct Read {
        /// Trace position of the read.
        pub index: usize,
        /// The read is in the root launch image (instance 1, image 0).
        pub root_launch: bool,
        /// The tap's own ignore verdict for the read.
        pub ignored: bool,
        /// The path is the shim home or inside it.
        pub in_shim_home: bool,
        /// What the oracle proved about the read's image.
        pub proof: Proof,
        /// Trace position of the image's hook start, its first verified write.
        pub hook_start: Option<usize>,
        /// Trace position of the image's first thread creation.
        pub first_thread: Option<usize>,
        /// A verified record of the image, at or after its hook start, has this path and a compatible operation.
        pub recorded_after_start: bool,
        pub repeat_after_start: bool,
        /// The manifest declares this path, role and operation with `hook: false`.
        pub declared_bypass: bool,
    }

    impl Read {
        pub(super) fn before_hook_start(&self) -> bool {
            self.hook_start.is_some_and(|start| self.index < start)
        }

        fn after_hook_start(&self) -> bool {
            self.hook_start.is_some_and(|start| self.index >= start)
        }

        /// Before the image's first thread, or the image has none.
        pub(super) fn before_first_thread(&self) -> bool {
            self.first_thread.is_none_or(|thread| self.index < thread)
        }
    }

    /// The class of one read. The first rule that holds wins.
    pub(super) fn classify(read: &Read) -> Class {
        if read.ignored
            && read.in_shim_home
            && read.proof == Proof::Hooked
            && read.hook_start.is_some()
        {
            Class::HookOwned
        } else if read.root_launch
            || (read.proof == Proof::Hooked
                && read.before_hook_start()
                && read.before_first_thread())
        {
            Class::PreHook
        } else if read.proof != Proof::Hooked {
            Class::Unhooked
        } else if read.recorded_after_start && read.after_hook_start() {
            Class::Matched
        } else if read.repeat_after_start && read.after_hook_start() {
            Class::Repeat
        } else if read.declared_bypass {
            Class::Bypass
        } else {
            Class::Unexplained
        }
    }

    /// The standalone verdict: `yes` only with no miss, every image hooked and
    /// provable, and no capture or attribution fault.
    pub(super) fn verdict(classes: &[Class], proofs: &[Proof], faults: usize) -> &'static str {
        let clean = faults == 0
            && proofs.iter().all(|proof| *proof == Proof::Hooked)
            && classes.iter().all(|class| !class.is_missed());
        if clean {
            "yes"
        } else {
            "no"
        }
    }

    /// A directory read needs a readdir fact; an open needs an open fact.
    pub(super) fn op_matches(trace_op: &str, hook_op: &str) -> bool {
        match trace_op {
            "open" => hook_op == "open",
            "list" => hook_op == "readdir",
            "lookup" => matches!(
                hook_op,
                "stat" | "lstat" | "access" | "readlink" | "realpath"
            ),
            _ => false,
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Claim {
        Matched,
        Repeat,
        None,
        Ambiguous,
    }

    /// Claim one fact from one hook dedup key. If coarse trace operations cannot
    /// distinguish the candidate keys, none may be claimed.
    pub(super) fn claim_fact<'a>(
        used: &mut [bool],
        mut key: impl FnMut(usize) -> Option<(&'a str, Option<bool>)>,
    ) -> Claim {
        let mut found = None;
        let mut available = None;
        for (index, was_used) in used.iter().copied().enumerate() {
            if let Some(candidate) = key(index) {
                if found.is_some_and(|first| first != candidate) {
                    return Claim::Ambiguous;
                }
                found = Some(candidate);
                if !was_used && available.is_none() {
                    available = Some(index);
                }
            }
        }
        match (found, available) {
            (_, Some(index)) => {
                used[index] = true;
                Claim::Matched
            }
            (Some(_), None) => Claim::Repeat,
            (None, None) => Claim::None,
        }
    }

    /// The tap has no directory fd lifecycle. Count consecutive list reads per image,
    /// thread and path as one listing; another read on that thread ends the run.
    #[derive(Default)]
    pub(super) struct ListingRuns<'a> {
        last: std::collections::HashMap<(u64, u64, u64), &'a str>,
    }

    impl<'a> ListingRuns<'a> {
        pub(super) fn continuation(
            &mut self,
            image: (u64, u64),
            tid: u64,
            op: &str,
            path: &'a str,
        ) -> bool {
            let thread = (image.0, image.1, tid);
            if op == "list" {
                self.last.insert(thread, path) == Some(path)
            } else {
                self.last.remove(&thread);
                false
            }
        }
    }

    /// The tracer's operation for a manifest operation, when the tracer reports one.
    pub(super) fn trace_op_for(manifest_op: &str) -> Option<&'static str> {
        match manifest_op {
            "open" => Some("open"),
            "readdir" => Some("list"),
            "stat" | "lstat" | "access" => Some("lookup"),
            _ => None,
        }
    }

    /// Whether a `hook: false` declaration covers this path, role and operation.
    pub(super) fn declares_bypass(
        declared: &[(&str, &str, &str)],
        path: &str,
        role: &str,
        op: &str,
    ) -> bool {
        declared
            .iter()
            .any(|(d_path, d_role, d_op)| *d_path == path && *d_role == role && *d_op == op)
    }

    /// Every read must belong to an image in the start, exec or fork census.
    pub(super) fn unattributed(has_record: bool) -> bool {
        !has_record
    }

    /// A read of the shim home or of a declared data path that the tap ignores.
    pub(super) fn location_fault(guarded: bool, ignored: bool) -> bool {
        guarded && ignored
    }

    /// What the loader's `--help` says about one glibc-hwcaps subdirectory.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Listing {
        /// Listed, and the loader says it searches the subdirectory.
        Searched,
        /// Listed without that statement: a bare name, a masked level or `not searched`.
        NotSearched,
        /// No line names the token, or there is no section.
        Unknown,
    }

    impl Listing {
        pub(super) fn name(self) -> &'static str {
            match self {
                Listing::Searched => "searched",
                Listing::NotSearched => "not-searched",
                Listing::Unknown => "unknown",
            }
        }
    }

    /// The loader's listing for one token, read from its saved glibc-hwcaps block. A line names
    /// the token only as its first word. `searched` in the rest of that line, without `not
    /// searched`, is the loader's statement that it searches the subdirectory.
    pub(super) fn loader_listing(block: &[impl AsRef<str>], token: &str) -> Listing {
        let named = block
            .iter()
            .map(|line| line.as_ref().trim())
            .find(|line| line.split_whitespace().next() == Some(token));
        match named {
            None => Listing::Unknown,
            Some(line) => {
                let rest = &line[token.len()..];
                if rest.contains("searched") && !rest.contains("not searched") {
                    Listing::Searched
                } else {
                    Listing::NotSearched
                }
            }
        }
    }

    /// The conditional group's state for one launch: present in every hooked process or absent
    /// from every one. A loader that says it searches the subdirectory must find the group
    /// present, one that says it does not must find it absent, and with no statement the rows
    /// alone decide.
    pub(super) fn conditional_state(
        per_process: &[usize],
        rows_per_process: usize,
        listing: Listing,
    ) -> Result<bool, String> {
        if per_process.is_empty() {
            return Err("no hooked process to measure the group in".into());
        }
        let present = per_process.iter().all(|count| *count == rows_per_process);
        let absent = per_process.iter().all(|count| *count == 0);
        if !present && !absent {
            return Err(format!(
                "partial group: {per_process:?} reads per hooked process, expected {rows_per_process} in each or none"
            ));
        }
        let disagreement = match listing {
            Listing::Searched if !present => {
                Some("the loader searches the directory, but the group is absent")
            }
            Listing::NotSearched if present => {
                Some("the loader does not search the directory, but the group is present")
            }
            _ => None,
        };
        if let Some(problem) = disagreement {
            return Err(problem.into());
        }
        Ok(present)
    }

    /// Compare class, role, operation and path as an exact structured tuple.
    pub(super) fn launch_differences(
        main: &[String],
        undeclared: &[String],
        planted: &[[&str; 4]],
    ) -> Vec<String> {
        fn fields(line: &str) -> Option<[&str; 4]> {
            let mut values = line
                .strip_prefix("| ")?
                .strip_suffix(" |")?
                .splitn(4, " | ");
            Some([
                values.next()?,
                values.next()?,
                values.next()?,
                values.next()?,
            ])
        }
        let mut differences = Vec::new();
        let mut parse = |lines: &[String], label: &str| {
            lines
                .iter()
                .filter_map(|line| {
                    let row = fields(line);
                    if row.is_none() {
                        differences.push(format!("invalid {label} row: {line}"));
                    }
                    row.map(|row| row.map(str::to_owned))
                })
                .collect::<std::collections::BTreeSet<_>>()
        };
        let mine = parse(main, "main");
        let other = parse(undeclared, "undeclared");
        let expected: std::collections::BTreeSet<[String; 4]> =
            planted.iter().map(|row| row.map(str::to_owned)).collect();
        for row in &expected {
            if mine.contains(row) {
                differences.push(format!("planted row in main: {row:?}"));
            }
            if !other.contains(row) {
                differences.push(format!("missing planted row: {row:?}"));
            }
        }
        let kept: std::collections::BTreeSet<_> = other.difference(&expected).cloned().collect();
        for row in mine.difference(&kept) {
            differences.push(format!("main only: {row:?}"));
        }
        for row in kept.difference(&mine) {
            differences.push(format!("undeclared only: {row:?}"));
        }
        differences
    }

    pub(super) fn fixture_succeeded(status_success: bool, text: &str) -> bool {
        status_success
            && [
                "coverage root ok",
                "coverage child ok",
                "coverage grandchild ok",
                "coverage native child ok",
            ]
            .iter()
            .all(|marker| text.contains(marker))
    }

    pub(super) fn drop_refusal_ok(
        success: bool,
        text: &str,
        runtime: &str,
        path: &str,
        trace_seen: bool,
        hook_seen: bool,
        no_proof: bool,
    ) -> bool {
        let reason = format!("the {runtime} hook saw open {path}, which the tracer did not see");
        success
            && text.contains("not recorded")
            && text.contains(&reason)
            && trace_seen
            && hook_seen
            && no_proof
    }

    /// The generated legend block. Every coverage job checks it against the table.
    pub(super) fn legend() -> String {
        let mut text = String::from(
            "<!-- coverage:legend:start -->\n### Read classes\n\n| Class | Meaning |\n|---|---|\n",
        );
        for class in Class::ALL {
            let _ = writeln!(text, "| {} | {} |", class.name(), class.meaning());
        }
        text.push_str("\nA listing is a run of list reads for the same image, thread and path, ending at another read on that thread; the tap lacks descriptor boundaries and cannot link the directory open to the run.\n");
        text.push_str("A coarse tracer read that could match multiple hook operation or Python outcome keys stays unexplained.\n");
        text.push_str("<!-- coverage:legend:end -->\n");
        text
    }

    /// The class-boundary controls (plan step 5). Each names the rule it guards.
    /// They use synthetic traces: the image's first thread at position 4, its hook
    /// start at 8, and the read at the position given.
    pub(super) fn controls() {
        let synthetic = |index: usize| Read {
            index,
            root_launch: false,
            ignored: false,
            in_shim_home: false,
            proof: Proof::Hooked,
            hook_start: Some(8),
            first_thread: Some(4),
            recorded_after_start: false,
            repeat_after_start: false,
            declared_bypass: false,
        };
        // hook-owned: ignored and inside the shim home, and nothing else
        let home = Read {
            ignored: true,
            in_shim_home: true,
            ..synthetic(9)
        };
        assert_eq!(classify(&home), Class::HookOwned, "ignored shim-home read");
        let not_ignored = Read {
            ignored: false,
            in_shim_home: true,
            ..synthetic(9)
        };
        assert_ne!(
            classify(&not_ignored),
            Class::HookOwned,
            "shim home not ignored"
        );
        let outside = Read {
            ignored: true,
            in_shim_home: false,
            ..synthetic(9)
        };
        assert_ne!(
            classify(&outside),
            Class::HookOwned,
            "ignored read outside home"
        );
        let unhooked_home = Read {
            proof: Proof::Unhooked,
            ..home
        };
        assert_eq!(
            classify(&unhooked_home),
            Class::Unhooked,
            "unhooked reader of shim home"
        );
        let unproven_home = Read {
            proof: Proof::Unproven,
            ..home
        };
        assert_eq!(
            classify(&unproven_home),
            Class::Unhooked,
            "unproven reader of shim home"
        );
        let no_start_home = Read {
            hook_start: None,
            ..home
        };
        assert_eq!(
            classify(&no_start_home),
            Class::Unexplained,
            "no hook start in shim home"
        );
        // pre-hook: before both the first thread and the hook start
        let early = Read {
            first_thread: None,
            ..synthetic(2)
        };
        assert_eq!(
            classify(&early),
            Class::PreHook,
            "before first thread and hook start"
        );
        let threaded = synthetic(6);
        assert_eq!(
            classify(&threaded),
            Class::Unexplained,
            "after first thread, before hook start"
        );
        // pre-hook needs a read before the hook start: a later read with no thread is not pre-hook
        let late_no_thread = Read {
            first_thread: None,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&late_no_thread),
            Class::Unexplained,
            "after hook start in an image with no thread"
        );
        let launch = Read {
            root_launch: true,
            proof: Proof::Unhooked,
            hook_start: None,
            first_thread: None,
            ..synthetic(1)
        };
        assert_eq!(classify(&launch), Class::PreHook, "root launch image");
        let pre_exec = Read {
            proof: Proof::Unhooked,
            hook_start: None,
            first_thread: None,
            ..synthetic(2)
        };
        assert_eq!(
            classify(&pre_exec),
            Class::Unhooked,
            "another instance's image 0"
        );
        // unhooked: an unhooked image's early read is not a pre-hook read
        let unhooked_early = Read {
            proof: Proof::Unhooked,
            ..synthetic(2)
        };
        assert_eq!(
            classify(&unhooked_early),
            Class::Unhooked,
            "early read in an unhooked image"
        );
        // matched: at or after the hook start, with a compatible record
        let recorded = Read {
            recorded_after_start: true,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&recorded),
            Class::Matched,
            "recorded after hook start"
        );
        let repeated = Read {
            repeat_after_start: true,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&repeated),
            Class::Repeat,
            "deduplicated observation"
        );
        assert_eq!(
            verdict(&[Class::Repeat], &[Proof::Hooked], 0),
            "no",
            "repeat cannot prove standalone coverage"
        );
        let before = Read {
            recorded_after_start: true,
            ..synthetic(6)
        };
        assert_ne!(
            classify(&before),
            Class::Matched,
            "record before hook start"
        );
        assert!(
            !op_matches("open", "readdir"),
            "directory open is not a listing without fd evidence"
        );
        assert!(op_matches("list", "readdir"));
        let mut used = [false];
        assert_eq!(
            claim_fact(&mut used, |i| (i == 0).then_some(("open", Some(true)))),
            Claim::Matched,
            "first open"
        );
        assert_eq!(
            claim_fact(&mut used, |i| (i == 0).then_some(("open", Some(true)))),
            Claim::Repeat,
            "second open"
        );
        assert_eq!(
            claim_fact(&mut used, |_| None),
            Claim::None,
            "no matching process or path"
        );
        let mut different_outcomes = [false, false];
        assert_eq!(
            claim_fact(&mut different_outcomes, |i| Some(("open", Some(i == 0)))),
            Claim::Ambiguous,
            "unknown syscall outcome must not merge Python dedup keys"
        );
        assert_eq!(
            different_outcomes,
            [false, false],
            "ambiguous candidates remain unclaimed"
        );
        let mut runs = ListingRuns::default();
        assert!(!runs.continuation((1, 1), 10, "list", "P"));
        assert!(
            runs.continuation((1, 1), 10, "list", "P"),
            "second getdents chunk"
        );
        assert!(!runs.continuation((1, 1), 10, "open", "P"));
        assert!(
            !runs.continuation((1, 1), 10, "list", "P"),
            "second listing"
        );
        assert!(
            !runs.continuation((2, 1), 20, "list", "P"),
            "different process"
        );
        let unproven = Read {
            proof: Proof::Unproven,
            recorded_after_start: true,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&unproven),
            Class::Unhooked,
            "unproven image matches nothing"
        );
        // unhooked: an image without its own stream, even when declared
        let other_image = Read {
            proof: Proof::Unhooked,
            declared_bypass: true,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&other_image),
            Class::Unhooked,
            "declared read in unhooked image"
        );
        // bypass: a same-role, same-operation hook: false declaration
        let declared = Read {
            declared_bypass: true,
            ..synthetic(9)
        };
        assert_eq!(
            classify(&declared),
            Class::Bypass,
            "declared hook: false read"
        );
        let decls = [("coverage.node", "root", "open")];
        assert!(declares_bypass(&decls, "coverage.node", "root", "open"));
        assert!(
            !declares_bypass(&decls, "coverage.node", "child", "open"),
            "another role"
        );
        assert!(
            !declares_bypass(&decls, "coverage.node", "root", "lookup"),
            "another operation"
        );
        assert!(
            !declares_bypass(&decls, "data/other.txt", "root", "open"),
            "another path"
        );
        // unexplained: both placements of an undeclared read
        for read in [synthetic(6), synthetic(9)] {
            assert_eq!(
                classify(&read),
                Class::Unexplained,
                "undeclared read at {}",
                read.index
            );
        }
        assert_eq!(trace_op_for("readdir"), Some("list"));
        assert_eq!(trace_op_for("access"), Some("lookup"));
        assert_eq!(trace_op_for("get"), None);
        // Attribution requires an image record, including for the root launch.
        assert!(
            unattributed(false),
            "unrecorded image, including a missing root launch"
        );
        assert!(!unattributed(true), "recorded image");
        // two launches: one differing line fails; planted rows may differ
        let main = vec!["| pre-hook | root | open | `<fixture>/data/a` |".to_owned()];
        let planted = [[
            "unexplained",
            "root",
            "open",
            "`<fixture>/root/data/undeclared.txt`",
        ]];
        let mut with_planted = main.clone();
        with_planted.push(
            "| unexplained | root | open | `<fixture>/root/data/undeclared.txt` |".to_owned(),
        );
        assert!(launch_differences(&main, &with_planted, &planted).is_empty());
        let mut extra = with_planted.clone();
        extra.push(
            "| unexplained | root | open | `<fixture>/root/data/undeclared-extra.txt` |".into(),
        );
        assert!(
            !launch_differences(&main, &extra, &planted).is_empty(),
            "undeclared extra row"
        );
        for wrong in [
            "| unexplained | child | open | `<fixture>/root/data/undeclared.txt` |",
            "| pre-hook | root | open | `<fixture>/root/data/undeclared.txt` |",
            "| unexplained | root | lookup | `<fixture>/root/data/undeclared.txt` |",
        ] {
            let mut altered = main.clone();
            altered.push(wrong.to_owned());
            assert!(
                !launch_differences(&main, &altered, &planted).is_empty(),
                "{wrong}"
            );
        }
        let changed = vec!["| unhooked | root | open | `<fixture>/data/a` |".to_owned()];
        assert!(!launch_differences(&main, &changed, &planted).is_empty());
        let markers =
            "coverage root ok\ncoverage child ok\ncoverage grandchild ok\ncoverage native child ok";
        assert!(fixture_succeeded(true, markers), "successful fixture");
        assert!(
            !fixture_succeeded(false, markers),
            "failed fixture with all markers"
        );
        assert!(
            !fixture_succeeded(true, "coverage root ok"),
            "fixture missing markers"
        );
        let refusal = "stoop: not recorded\nthe node hook saw open /tmp/input.txt, which the tracer did not see";
        assert!(drop_refusal_ok(
            true,
            refusal,
            "node",
            "/tmp/input.txt",
            true,
            true,
            true
        ));
        assert!(
            !drop_refusal_ok(true, refusal, "node", "/tmp/other.txt", true, true, true),
            "wrong input"
        );
        assert!(
            !drop_refusal_ok(true, refusal, "node", "/tmp/input.txt", false, true, true),
            "tap missed input"
        );
        assert!(
            !drop_refusal_ok(true, refusal, "node", "/tmp/input.txt", true, false, true),
            "hook missed input"
        );
        assert!(
            !drop_refusal_ok(true, refusal, "node", "/tmp/input.txt", true, true, false),
            "proof was written"
        );
        // location guard
        assert!(location_fault(true, true), "guarded read ignored");
        assert!(!location_fault(true, false), "guarded read recorded");
        assert!(!location_fault(false, true), "unguarded read ignored");
        // verdict: clean is yes; each miss, an unhooked or unproven image, or a fault is no
        let clean = [Class::Matched, Class::HookOwned, Class::Matched];
        assert_eq!(verdict(&clean, &[Proof::Hooked], 0), "yes");
        for missed in [
            Class::PreHook,
            Class::Repeat,
            Class::Unhooked,
            Class::Bypass,
            Class::Unexplained,
        ] {
            let mut classes = clean.to_vec();
            classes.push(missed);
            assert_eq!(verdict(&classes, &[Proof::Hooked], 0), "no", "{missed:?}");
        }
        assert_eq!(verdict(&clean, &[Proof::Hooked, Proof::Unhooked], 0), "no");
        assert_eq!(verdict(&clean, &[Proof::Hooked, Proof::Unproven], 0), "no");
        assert_eq!(verdict(&clean, &[Proof::Hooked], 1), "no");
        // the legend names every class
        let text = legend();
        for class in Class::ALL {
            assert!(text.contains(class.name()), "legend names {}", class.name());
        }
        // conditional group: present or absent in every hooked process, and the loader must agree
        assert_eq!(
            conditional_state(&[2, 2, 2], 2, Listing::Searched),
            Ok(true),
            "present, loader searches it"
        );
        assert_eq!(
            conditional_state(&[0, 0, 0], 2, Listing::NotSearched),
            Ok(false),
            "absent, loader does not search it"
        );
        assert_eq!(
            conditional_state(&[2, 2, 2], 2, Listing::Unknown),
            Ok(true),
            "present, no loader statement"
        );
        assert_eq!(
            conditional_state(&[0, 0, 0], 2, Listing::Unknown),
            Ok(false),
            "absent, no loader statement"
        );
        assert!(
            conditional_state(&[2, 0, 2], 2, Listing::Unknown).is_err(),
            "partial group"
        );
        assert!(
            conditional_state(&[2, 2, 2], 2, Listing::NotSearched).is_err(),
            "present, loader does not search it"
        );
        assert!(
            conditional_state(&[0, 0, 0], 2, Listing::Searched).is_err(),
            "absent, loader searches it"
        );
        assert!(
            conditional_state(&[], 2, Listing::Unknown).is_err(),
            "no hooked process"
        );
        // loader listing: the first word names the token; `searched` in the rest means searched
        let real = [
            "Subdirectories of glibc-hwcaps directories, in priority order:",
            "  x86-64-v4 (supported, searched)",
            "  x86-64-v3 (supported, searched)",
            "  x86-64-v2 (supported, searched)",
        ];
        assert_eq!(
            loader_listing(&real, "x86-64-v4"),
            Listing::Searched,
            "v4 in real output"
        );
        assert_eq!(
            loader_listing(&real, "x86-64-v3"),
            Listing::Searched,
            "v3 in real output"
        );
        assert_eq!(
            loader_listing(&real, "x86-64-v2"),
            Listing::Searched,
            "v2 in real output"
        );
        let bare = [
            "Subdirectories of glibc-hwcaps directories, in priority order:",
            "  x86-64-v4",
        ];
        assert_eq!(
            loader_listing(&bare, "x86-64-v4"),
            Listing::NotSearched,
            "bare name"
        );
        let masked = [
            "Subdirectories of glibc-hwcaps directories, in priority order:",
            "  x86-64-v4 (supported, masked)",
        ];
        assert_eq!(
            loader_listing(&masked, "x86-64-v4"),
            Listing::NotSearched,
            "masked level"
        );
        assert_eq!(
            loader_listing(&["  x86-64-v4 (supported, not searched)"], "x86-64-v4"),
            Listing::NotSearched,
            "not searched"
        );
        let without = [
            "Subdirectories of glibc-hwcaps directories, in priority order:",
            "  x86-64-v3 (supported, searched)",
        ];
        assert_eq!(
            loader_listing(&without, "x86-64-v4"),
            Listing::Unknown,
            "token not printed"
        );
        assert_eq!(
            loader_listing(&real, "x86-64-v"),
            Listing::Unknown,
            "prefix of first word"
        );
        let none: [&str; 0] = [];
        assert_eq!(
            loader_listing(&none, "x86-64-v4"),
            Listing::Unknown,
            "no section"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::BTreeSet;

    type Image = (u64, u64);
    type HookedImages = BTreeMap<Image, (String, u64, usize)>;
    type StreamFacts = (Vec<Fact>, HookedImages, Vec<String>);

    #[derive(Clone, Debug, Serialize)]
    struct Process {
        instance: u64,
        image: u64,
        pid: u64,
        role: String,
        hook: String,
        executable_hex: Option<String>,
    }

    #[derive(Clone, Debug, Serialize)]
    struct Row {
        instance: u64,
        image: u64,
        pid: u64,
        tid: u64,
        thread: usize,
        role: String,
        op: String,
        path_hex: String,
        group: String,
        product_ignored: bool,
        observations: u64,
        index: usize,
        before_hook_start: bool,
        single_threaded: bool,
        conditional: Option<String>,
    }

    struct Analysis {
        facts: Vec<Fact>,
        processes: Vec<Process>,
        rows: Vec<Row>,
        classes: Vec<classify::Class>,
        events: PathBuf,
        faults: Vec<String>,
    }

    fn output_text(capture: &ShimCapture) -> String {
        format!(
            "{}{}",
            String::from_utf8_lossy(&capture.output.stdout),
            String::from_utf8_lossy(&capture.output.stderr)
        )
    }

    fn field(event: &Value, name: &str) -> u64 {
        event[name].as_u64().expect("numeric trace field")
    }

    fn image(event: &Value) -> Image {
        (field(event, "instance"), field(event, "image"))
    }

    /// A row is missed unless the hook covers it: matched, auxiliary or hook-owned.
    fn row_missed(row: &Row) -> bool {
        !matches!(row.group.as_str(), "matched" | "auxiliary" | "hook-owned")
    }

    /// The `Forced:` line for one architecture, from the manifest's forced calls.
    fn forced_line(spec: &Manifest, arch: &str) -> String {
        let calls: Vec<String> = spec
            .forced
            .iter()
            .filter(|call| call.arch == arch)
            .map(|call| format!("{} ({})", call.call, call.reason))
            .collect();
        if calls.is_empty() {
            "none".into()
        } else {
            calls.join("; ")
        }
    }

    /// The data rows of a generated section, without its header.
    fn table_rows(text: &str) -> Vec<String> {
        text.lines()
            .filter(|line| line.starts_with("| ") && !line.starts_with("| Group"))
            .map(str::to_owned)
            .collect()
    }

    fn conditional_paths(process: &Process, group: &Conditional) -> Option<(PathBuf, PathBuf)> {
        let executable = process.executable_hex.as_deref().and_then(path_from_hex)?;
        let install = executable.parent()?.parent()?;
        let directory = install
            .join("lib")
            .join(group.path_contains.trim_start_matches('/'));
        let library = directory.join(&group.library_name);
        Some((directory, library))
    }

    /// Only the two exact operation/path pairs belong to the conditional group.
    fn conditional_identity(
        process: &Process,
        op: &str,
        path: &Path,
        group: &Conditional,
    ) -> Option<usize> {
        let (directory, library) = conditional_paths(process, group)?;
        if op == "lookup" && path == directory {
            Some(0)
        } else if op == "open" && path == library {
            Some(1)
        } else {
            None
        }
    }

    /// Check both distinct identities exactly once per hooked image, or neither.
    fn group_state(
        analysis: &Analysis,
        group: &Conditional,
        listing: classify::Listing,
    ) -> (Vec<usize>, Result<bool, String>) {
        let mut observed = Vec::new();
        let mut detail = Vec::new();
        let mut invalid = Vec::new();
        for process in analysis
            .processes
            .iter()
            .filter(|process| process.hook == "hooked")
        {
            let mut counts = [0usize; 2];
            for row in analysis.rows.iter().filter(|row| {
                (row.instance, row.image) == (process.instance, process.image)
                    && row.conditional.as_deref() == Some(group.name.as_str())
            }) {
                let identity = path_from_hex(&row.path_hex)
                    .and_then(|path| conditional_identity(process, &row.op, &path, group));
                if let Some(identity) = identity {
                    counts[identity] += row.observations as usize;
                } else {
                    invalid.push(format!("{}: unexpected conditional row", process.role));
                }
            }
            observed.push(counts.iter().sum());
            let Some((directory, library)) = conditional_paths(process, group) else {
                invalid.push(format!("{}: missing executable identity", process.role));
                continue;
            };
            let mut missing = Vec::new();
            if counts[0] == 0 {
                missing.push(format!("lookup {}", directory.display()));
            }
            if counts[1] == 0 {
                missing.push(format!("open {}", library.display()));
            }
            detail.push(format!(
                "{}: lookup={}, open={}, missing [{}]",
                process.role,
                counts[0],
                counts[1],
                missing.join(", ")
            ));
            if counts[0] > 1 || counts[1] > 1 || (counts[0] == 0) != (counts[1] == 0) {
                invalid.push(format!(
                    "{}: partial or duplicate group, missing [{}]",
                    process.role,
                    missing.join(", ")
                ));
            }
        }
        let state = if group.rows_per_process != 2 {
            Err("conditional group must define exactly two identities".into())
        } else if !invalid.is_empty() {
            Err(invalid.join("; "))
        } else {
            classify::conditional_state(&observed, group.rows_per_process, listing)
                .map_err(|message| format!("{message}; {}", detail.join(" | ")))
        };
        (observed, state)
    }

    #[test]
    fn conditional_group_rejects_duplicate_without_other_identity() {
        let group = manifest("python").conditional.remove(0);
        let process = Process {
            instance: 1,
            image: 1,
            pid: 1,
            role: "root".into(),
            hook: "hooked".into(),
            executable_hex: Some(path_hex(Path::new("/runtime/bin/python3.14"))),
        };
        let row = Row {
            instance: 1,
            image: 1,
            pid: 1,
            tid: 1,
            thread: 0,
            role: "root".into(),
            op: "lookup".into(),
            path_hex: path_hex(Path::new("/runtime/lib/glibc-hwcaps/x86-64-v4")),
            group: "pre-hook".into(),
            product_ignored: false,
            observations: 2,
            index: 1,
            before_hook_start: true,
            single_threaded: true,
            conditional: Some(group.name.clone()),
        };
        let mut analysis = Analysis {
            facts: vec![],
            processes: vec![process],
            rows: vec![row],
            classes: vec![],
            events: PathBuf::from("/events"),
            faults: vec![],
        };
        let (_, state) = group_state(&analysis, &group, classify::Listing::Searched);
        let error = state.expect_err("two directory lookups do not prove a library open");
        assert!(error.contains("missing"), "{error}");
        let directory = Path::new("/runtime/lib/glibc-hwcaps/x86-64-v4");
        let library = directory.join("libpython3.14.so.1.0");
        let process = &analysis.processes[0];
        assert_eq!(
            conditional_identity(process, "lookup", directory, &group),
            Some(0)
        );
        assert_eq!(
            conditional_identity(process, "open", &library, &group),
            Some(1)
        );
        assert_eq!(
            conditional_identity(process, "open", directory, &group),
            None
        );
        assert_eq!(
            conditional_identity(process, "lookup", &library, &group),
            None
        );
        assert_eq!(
            conditional_identity(process, "open", &directory.join("other.so"), &group),
            None
        );
        analysis.rows[0].observations = 1;
        let mut library_row = analysis.rows[0].clone();
        library_row.op = "open".into();
        library_row.path_hex = path_hex(&library);
        analysis.rows.push(library_row);
        assert_eq!(
            group_state(&analysis, &group, classify::Listing::Searched).1,
            Ok(true)
        );
        analysis.rows[1].observations = 2;
        assert!(group_state(&analysis, &group, classify::Listing::Searched)
            .1
            .is_err());
    }

    /// What the system loader prints about the glibc-hwcaps subdirectories it searches.
    struct Loader {
        interpreter: String,
        section: bool,
        block: Vec<String>,
        note: String,
    }

    impl Loader {
        fn text(&self) -> String {
            format!(
                "interpreter: {}\nglibc-hwcaps section: {}\nnote: {}\n{}\n",
                self.interpreter,
                self.section,
                self.note,
                self.block.join("\n")
            )
        }
    }

    /// The path the executable names in its PT_INTERP program header.
    fn elf_interpreter(path: &Path) -> Result<PathBuf, String> {
        let bytes = fs::read(path).map_err(|error| error.to_string())?;
        if bytes.len() < 64 || bytes[..4] != *b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
            return Err("not a little-endian ELF64 file".into());
        }
        let word16 = |at: usize| usize::from(u16::from_le_bytes([bytes[at], bytes[at + 1]]));
        let word32 = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let word64 = |at: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[at..at + 8]);
            u64::from_le_bytes(raw) as usize
        };
        let phoff = word64(0x20);
        for index in 0..word16(0x38) {
            let header = phoff + index * word16(0x36);
            if header + 56 > bytes.len() {
                return Err("truncated program header table".into());
            }
            if word32(header) == 3 {
                let offset = word64(header + 8);
                let size = word64(header + 32);
                let raw = bytes
                    .get(offset..offset + size)
                    .ok_or_else(|| "PT_INTERP lies outside the file".to_owned())?;
                let text = String::from_utf8_lossy(raw);
                return Ok(PathBuf::from(text.trim_end_matches('\0')));
            }
        }
        Err("no PT_INTERP program header".into())
    }

    /// Asks the loader the executable names in PT_INTERP for its glibc-hwcaps section, keeping
    /// its lines verbatim. When the section is absent, the rows alone decide.
    fn loader_report(executable: &Path) -> Loader {
        let mut report = Loader {
            interpreter: String::new(),
            section: false,
            block: Vec::new(),
            note: String::new(),
        };
        let interpreter = match elf_interpreter(executable) {
            Ok(path) => path,
            Err(error) => {
                report.note = format!("PT_INTERP not read ({error}); the rows alone decide");
                return report;
            }
        };
        report.interpreter = interpreter.display().to_string();
        let output = match Command::new(&interpreter).arg("--help").output() {
            Ok(output) => output,
            Err(error) => {
                report.note = format!("loader --help did not run ({error}); the rows alone decide");
                return report;
            }
        };
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let lines: Vec<&str> = text.lines().collect();
        match lines
            .iter()
            .position(|line| line.contains("glibc-hwcaps") && line.trim_end().ends_with(':'))
        {
            None => {
                report.note =
                    "loader --help printed no glibc-hwcaps section; the rows alone decide".into();
            }
            Some(start) => {
                report.section = true;
                report.block.push(lines[start].to_owned());
                for line in &lines[start + 1..] {
                    if !(line.starts_with(' ') || line.starts_with('\t')) || line.trim().is_empty()
                    {
                        break;
                    }
                    report.block.push((*line).to_owned());
                }
                report.note = "loader --help printed its glibc-hwcaps section".into();
            }
        }
        report
    }

    fn stream_facts(
        capture: &ShimCapture,
        root: &Path,
        spec: &Manifest,
        baseline: bool,
    ) -> StreamFacts {
        let trace = capture.trace.as_ref().expect("tracer capture required");
        let events = trace
            .first()
            .and_then(|event| event["events_hex"].as_str())
            .and_then(path_from_hex)
            .expect("issued events directory required");
        let mut facts = Vec::new();
        let mut processes: BTreeMap<Image, (String, u64, usize)> = BTreeMap::new();
        let mut faults = capture.faults.clone();
        let root_pid = field(&trace[0], "pid");
        let mut streams_per_image: BTreeMap<Image, usize> = BTreeMap::new();
        for stream in &capture.streams {
            let issued = events
                .parent()
                .and_then(Path::file_name)
                .and_then(|name| name.to_str());
            let hello = &stream[0];
            if hello["run"].as_str() != issued
                || hello["rt"] != spec.runtime
                || hello["rtv"] != spec.version
                || hello["sync"] != true
                || hello["ppid"].as_u64().is_none()
            {
                faults.push("hello does not match the issued session and runtime".into());
                continue;
            }
            let Some(pid) = hello["pid"].as_u64() else {
                faults.push("hello is missing a PID".into());
                continue;
            };
            let Some(instance) = hello["inst"].as_str() else {
                faults.push("hello is missing an instance".into());
                continue;
            };
            let filename = format!("{pid}-{instance}.ndjson");
            let stream_path = events.join(filename);
            let stream_hex = path_hex(&stream_path);
            let writes: Vec<usize> = trace
                .iter()
                .enumerate()
                .filter_map(|(index, event)| {
                    (event["t"] == "stream_write" && event["path_hex"] == stream_hex)
                        .then_some(index)
                })
                .collect();
            if writes.len() != stream.len() {
                faults.push(format!(
                    "stream write census has {} writes for {} events",
                    writes.len(),
                    stream.len()
                ));
                continue;
            }
            let Some(&first) = writes.first() else {
                continue;
            };
            let key = image(&trace[first]);
            if field(&trace[first], "pid") != pid {
                faults.push("hello PID does not match the traced writer".into());
                continue;
            }
            if writes.iter().any(|index| image(&trace[*index]) != key) {
                faults.push("one stream spans multiple process images".into());
                continue;
            }
            let role = ["root", "child", "grandchild"]
                .into_iter()
                .find(|role| {
                    let marker = root.join(format!("data/active-{role}.txt"));
                    stream.iter().any(|event| {
                        event["t"] == "file" && event_path(event).as_ref() == Some(&marker)
                    })
                })
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    if baseline && pid == root_pid {
                        "root".into()
                    } else {
                        "unproven".into()
                    }
                });
            *streams_per_image.entry(key).or_default() += 1;
            processes.insert(key, (role.clone(), pid, first));
            for (event, at) in stream.iter().zip(writes) {
                let kind = event["t"].as_str().unwrap_or("");
                if kind == "file" || kind == "env" {
                    facts.push(Fact {
                        role: role.clone(),
                        process: key,
                        pid,
                        op: event["op"].as_str().unwrap_or("").to_owned(),
                        path: event_path(event),
                        name: event["name"].as_str().map(str::to_owned),
                        ok: event["ok"].as_bool(),
                        at,
                    });
                }
            }
        }
        for (key, count) in streams_per_image {
            if count > 1 {
                if let Some(process) = processes.get_mut(&key) {
                    process.0 = "unproven".into();
                }
                for fact in facts.iter_mut().filter(|fact| fact.process == key) {
                    fact.role = "unproven".into();
                }
            }
        }
        (facts, processes, faults)
    }

    fn outcome_discrepancies(trace: &[Value], facts: &[Fact], root: &Path) -> Vec<String> {
        let mut errors = Vec::new();
        for event in trace.iter().filter(|event| event["t"] == "outcome") {
            let Some(nr) = event["syscall"].as_i64() else {
                continue;
            };
            let open = nr == libc::SYS_openat || nr == libc::SYS_openat2;
            #[cfg(target_arch = "x86_64")]
            let open = open || nr == libc::SYS_open;
            if !open {
                continue;
            }
            let Some(raw) = event["lexical_hex"].as_str().and_then(path_from_hex) else {
                continue;
            };
            let path = if raw.is_absolute() {
                raw
            } else {
                root.join(raw)
            };
            if !path.starts_with(root.join("data")) {
                continue;
            }
            let Some(success) = event["success"].as_bool() else {
                continue;
            };
            let same: Vec<&Fact> = facts
                .iter()
                .filter(|fact| {
                    fact.process == image(event)
                        && fact.op == "open"
                        && fact.path.as_ref() == Some(&path)
                        && fact.ok.is_some()
                })
                .collect();
            if !same.is_empty() && !same.iter().any(|fact| fact.ok == Some(success)) {
                errors.push(format!(
                    "hook and tracer outcomes differ for {}",
                    path.display()
                ));
            }
        }
        errors
    }

    fn image_census(trace: &[Value]) -> BTreeMap<Image, (u64, Option<String>, usize)> {
        let mut images = BTreeMap::new();
        for (index, event) in trace.iter().enumerate() {
            if event["t"] == "start" {
                images.insert(
                    (field(event, "instance"), 0),
                    (field(event, "pid"), None, index),
                );
            } else if event["t"] == "exec" {
                images.insert(
                    image(event),
                    (
                        field(event, "pid"),
                        event["path_hex"].as_str().map(str::to_owned),
                        index,
                    ),
                );
            } else if event["t"] == "fork" && event["thread"] == false {
                let key = (field(event, "child_instance"), field(event, "child_image"));
                images
                    .entry(key)
                    .or_insert((field(event, "child_pid"), None, index));
            }
        }
        images
    }

    #[test]
    fn image_census_includes_root_launch() {
        let trace = vec![
            json!({"t":"start", "pid":42, "instance":1}),
            json!({"t":"exec", "pid":42, "instance":1, "image":1}),
        ];
        let images = image_census(&trace);
        assert_eq!(
            images.get(&(1, 0)),
            Some(&(42, None, 0)),
            "root launch image"
        );
        assert!(images.contains_key(&(1, 1)), "exec image");
    }

    fn analyze(
        capture: &ShimCapture,
        fixture: &ShimFixture,
        spec: &Manifest,
        baseline: bool,
    ) -> Analysis {
        let trace = capture.trace.as_ref().expect("missing tracer capture");
        let events = trace
            .first()
            .and_then(|event| event["events_hex"].as_str())
            .and_then(path_from_hex)
            .expect("missing issued event directory");
        let (facts, hooked, mut faults) = stream_facts(capture, &fixture.root, spec, baseline);
        if capture.streams.is_empty() {
            faults.push("no hook stream was captured".into());
        }
        if !baseline {
            for role in ["root", "child", "grandchild"] {
                if !hooked.values().any(|(actual, _, _)| actual == role) {
                    faults.push(format!("no attributable {role} hook stream"));
                }
            }
        }
        let all_images = image_census(trace);
        let native_path = fixture.root.join("data/raw-child.txt");
        let native_hex = path_hex(&native_path);
        let native = trace
            .iter()
            .find(|event| event["t"] == "read" && event["path_hex"] == native_hex)
            .map(image);
        let mut images = Vec::new();
        let mut unknown = 0;
        for (key, (pid, executable_hex, _)) in &all_images {
            let (role, hook) = if *key == (1, 0) {
                ("launch".into(), "unhooked")
            } else if let Some((role, _, _)) = hooked.get(key) {
                (
                    role.clone(),
                    if role == "unproven" {
                        "unproven"
                    } else {
                        "hooked"
                    },
                )
            } else if Some(*key) == native {
                ("native".into(), "unhooked")
            } else {
                unknown += 1;
                (format!("unhooked-{unknown}"), "unhooked")
            };
            images.push(Process {
                instance: key.0,
                image: key.1,
                pid: *pid,
                role,
                hook: hook.into(),
                executable_hex: executable_hex.clone(),
            });
        }
        let by_key: BTreeMap<Image, &Process> = images
            .iter()
            .map(|process| ((process.instance, process.image), process))
            .collect();
        let mut thread_counts = BTreeMap::<u64, usize>::new();
        let mut thread_roles = BTreeMap::<(u64, u64), usize>::new();
        for event in trace {
            if event["t"] == "fork" && event["thread"] == true {
                let instance = field(event, "child_instance");
                let tid = field(event, "child_tid");
                let number = thread_counts.entry(instance).or_default();
                *number += 1;
                thread_roles.insert((instance, tid), *number);
            }
        }
        let mut thread_starts = BTreeMap::<Image, usize>::new();
        for (index, event) in trace.iter().enumerate() {
            if event["t"] == "fork" && event["thread"] == true {
                thread_starts
                    .entry((field(event, "child_instance"), field(event, "child_image")))
                    .or_insert(index);
            }
        }
        let bypasses: Vec<(&str, &str, &str)> = spec
            .observations
            .iter()
            .filter(|expected| !expected.hook)
            .filter_map(|expected| {
                Some((
                    expected.path.as_deref()?,
                    expected.role.as_str(),
                    classify::trace_op_for(&expected.op)?,
                ))
            })
            .collect();
        let data_paths: Vec<PathBuf> = spec
            .observations
            .iter()
            .filter_map(|expected| expected.path.as_deref())
            .filter(|path| path.starts_with("data/"))
            .map(|path| fixture.root.join(path))
            .collect();
        let conditional = spec
            .conditional
            .iter()
            .find(|group| group.arch == std::env::consts::ARCH);
        let mut rows: BTreeMap<(u64, u64, String, String, String), Row> = BTreeMap::new();
        let mut classes = Vec::new();
        let mut used_facts = vec![false; facts.len()];
        let mut listing_runs = classify::ListingRuns::default();
        for (index, event) in trace
            .iter()
            .enumerate()
            .filter(|(_, event)| event["t"] == "read")
        {
            let key = image(event);
            let Some(encoded_path) = event["path_hex"].as_str() else {
                faults.push("invalid trace path".into());
                continue;
            };
            let Some(path) = path_from_hex(encoded_path) else {
                faults.push("invalid trace path".into());
                continue;
            };
            let pid = field(event, "pid");
            let tid = field(event, "tid");
            let thread = if tid == pid {
                0
            } else if let Some(number) = thread_roles.get(&(key.0, tid)) {
                *number
            } else {
                faults.push("thread observation lacks lifecycle attribution".into());
                0
            };
            let op = event["op"].as_str().unwrap_or("unknown");
            if listing_runs.continuation(key, tid, op, encoded_path) {
                continue;
            }
            let ignored = event["ignored"].as_bool().unwrap_or(false);
            let process = by_key.get(&key).copied();
            let role = process.map_or("pre-exec", |process| process.role.as_str());
            let root_launch = key == (1, 0);
            let hook_start = hooked.get(&key).map(|(_, _, at)| *at);
            let proof = match process.map(|process| process.hook.as_str()) {
                Some("hooked") => classify::Proof::Hooked,
                Some("unproven") => classify::Proof::Unproven,
                _ => classify::Proof::Unhooked,
            };
            let relative = path
                .strip_prefix(&fixture.root)
                .ok()
                .and_then(|rel| rel.to_str());
            let claim = hook_start.map_or(classify::Claim::None, |start| {
                if proof != classify::Proof::Hooked
                    || index < start
                    || (ignored && path.starts_with(&fixture.home))
                {
                    return classify::Claim::None;
                }
                classify::claim_fact(&mut used_facts, |index| {
                    let fact = &facts[index];
                    (fact.process == key
                        && fact.at >= start
                        && fact.path.as_ref() == Some(&path)
                        && fact.ok.is_some()
                        && classify::op_matches(op, &fact.op))
                    .then(|| {
                        (
                            fact.op.as_str(),
                            if spec.runtime == "python" {
                                fact.ok
                            } else {
                                None
                            },
                        )
                    })
                })
            });
            let read = classify::Read {
                index,
                root_launch,
                ignored,
                in_shim_home: path.starts_with(&fixture.home),
                proof,
                hook_start,
                first_thread: thread_starts.get(&key).copied(),
                recorded_after_start: claim == classify::Claim::Matched,
                repeat_after_start: claim == classify::Claim::Repeat,
                declared_bypass: relative
                    .is_some_and(|rel| classify::declares_bypass(&bypasses, rel, role, op)),
            };
            let class = classify::classify(&read);
            classes.push(class);
            let conditional_name = conditional
                .filter(|group| {
                    class == classify::Class::PreHook
                        && process.is_some_and(|process| {
                            process.hook == "hooked"
                                && conditional_identity(process, op, &path, group).is_some()
                        })
                })
                .map(|group| group.name.clone());
            let guarded = path == fixture.home || data_paths.contains(&path);
            if classify::location_fault(guarded, ignored) {
                faults.push(format!(
                    "shim home or declared data read is ignored: {}",
                    path.display()
                ));
            }
            if classify::unattributed(process.is_some()) {
                faults.push(format!(
                    "read in an image with no start, exec or fork record: {}",
                    path.display()
                ));
            }
            let path_text = path_hex(&path);
            let row_key = (
                key.0,
                key.1,
                op.to_owned(),
                path_text.clone(),
                class.name().to_owned(),
            );
            rows.entry(row_key)
                .and_modify(|row| row.observations += 1)
                .or_insert(Row {
                    instance: key.0,
                    image: key.1,
                    pid,
                    tid,
                    thread,
                    role: role.to_owned(),
                    op: op.into(),
                    path_hex: path_text,
                    group: class.name().into(),
                    product_ignored: ignored,
                    observations: 1,
                    index,
                    before_hook_start: read.before_hook_start(),
                    single_threaded: read.before_first_thread(),
                    conditional: conditional_name,
                });
        }
        Analysis {
            facts,
            processes: images,
            rows: rows.into_values().collect(),
            classes,
            events,
            faults,
        }
    }

    fn setup(runtime: &str, version: &str) -> Option<(ShimFixture, PathBuf)> {
        let executable = require(runtime, if runtime == "node" { "node" } else { "python3" })?;
        let output = Command::new(&executable)
            .arg("--version")
            .output()
            .expect("runtime version");
        assert!(output.status.success());
        let actual = String::from_utf8_lossy(&output.stdout)
            .trim()
            .trim_start_matches('v')
            .trim_start_matches("Python ")
            .to_owned();
        assert_eq!(actual, version, "coverage requires the pinned runtime");
        let fixture = ShimFixture::new(&format!("coverage-{runtime}"));
        for role in ["root", "child", "grandchild"] {
            fixture.write(
                &format!("data/active-{role}.txt"),
                &format!("active-{role}"),
            );
            fixture.write(&format!("data/{role}.txt"), role);
        }
        for (path, content) in [
            ("data/listing/member", "member"),
            ("data/list-repeat/member", "member"),
            ("data/list-native/member", "member"),
            ("data/list-mixed/member", "member"),
            ("data/list-cross/member", "member"),
            ("data/map-api.txt", "api-map"),
            ("data/native.txt", "native"),
            ("data/map-native.txt", "native-map"),
            ("data/raw-child.txt", "raw-child"),
            ("data/undeclared.txt", "undeclared"),
            ("data/undeclared-early.txt", "undeclared-early"),
            ("data/node-pre.env", "COVERAGE_PREHOOK=present\n"),
            ("data/python-pre.txt", "prehook"),
        ] {
            fixture.write(path, content);
        }
        fixture.write("node.cjs", include_str!("fixtures/shim/coverage/node.cjs"));
        fixture.write(
            "python.py",
            include_str!("fixtures/shim/coverage/python.py"),
        );
        fixture.write("native.c", include_str!("fixtures/shim/coverage/native.c"));
        fixture.write(
            "node-native.c",
            include_str!("fixtures/shim/coverage/node-native.c"),
        );
        let site = fixture.root.join("py-user/lib/python3.14/site-packages");
        fs::create_dir_all(&site).unwrap();
        let prehook = fixture.root.join("data/python-pre.txt");
        fs::write(
            site.join("coverage-pre.pth"),
            format!(
                "import builtins; builtins.open({:?}, 'rb').read()\n",
                prehook.to_string_lossy()
            ),
        )
        .unwrap();
        let status = Command::new("cc")
            .current_dir(&fixture.root)
            .args(["native.c", "-o", "coverage-native"])
            .status()
            .expect("C compiler");
        assert!(status.success(), "compile raw syscall fixture");
        if runtime == "node" {
            let real = fs::canonicalize(&executable).expect("resolve node");
            let include = real
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("include/node");
            let status = Command::new("cc")
                .current_dir(&fixture.root)
                .args(["-shared", "-fPIC", "-DNODE_GYP_MODULE_NAME=coverage", "-I"])
                .arg(include)
                .args(["node-native.c", "-o", "coverage.node"])
                .status()
                .expect("C compiler");
            assert!(status.success(), "compile Node addon");
        } else {
            let status = Command::new("cc")
                .current_dir(&fixture.root)
                .args([
                    "-shared",
                    "-fPIC",
                    "-DCOVERAGE_SHARED",
                    "native.c",
                    "-o",
                    "coverage-native.so",
                ])
                .status()
                .expect("C compiler");
            assert!(status.success(), "compile ctypes library");
        }
        Some((fixture, executable))
    }

    fn environment<'a>(
        runtime: &'a str,
        userbase: &'a str,
        undeclared: &'a str,
    ) -> Vec<(&'a str, &'a str)> {
        vec![
            ("STOOP_SHIMS", runtime),
            ("COVERAGE_PROBE", "present"),
            ("COVERAGE_UNDECLARED", undeclared),
            ("PYTHONUSERBASE", userbase),
            ("PYTHONDONTWRITEBYTECODE", "1"),
        ]
    }

    fn assert_declared_trace(spec: &Manifest, analysis: &Analysis, root: &Path) -> Vec<String> {
        let mut faults = Vec::new();
        for expected in &spec.observations {
            let Some(path) = expected.path.as_ref() else {
                continue;
            };
            let hex = path_hex(&root.join(path));
            let Some(op) = classify::trace_op_for(&expected.op) else {
                continue;
            };
            let rows: Vec<&Row> = analysis
                .rows
                .iter()
                .filter(|row| row.path_hex == hex && row.op == op && row.role == expected.role)
                .collect();
            if rows.is_empty() {
                faults.push(format!("missing tracer {} {} {}", expected.role, op, path));
            }
            if !expected.hook {
                // A2.4(3): a declared hook: false read has the class its declaration implies.
                let implied = if expected.phase.as_deref() == Some("pre-hook") {
                    "pre-hook"
                } else if expected.role == "native" {
                    "unhooked"
                } else {
                    "bypass"
                };
                for row in rows {
                    if row.group != implied {
                        faults.push(format!(
                            "{} {} {} is {}, declared {}",
                            expected.role, op, path, row.group, implied
                        ));
                    }
                }
            }
        }
        faults
    }

    fn fingerprint(runtime: &str) -> String {
        let mut hash = blake3::Hasher::new();
        for bytes in [
            &include_bytes!("../src/trace/linux.rs")[..],
            &include_bytes!("../src/trace/mod.rs")[..],
            &include_bytes!("../src/shim/session.rs")[..],
            &include_bytes!("../src/shim/assets.rs")[..],
            &include_bytes!("../src/ignore.rs")[..],
            &include_bytes!("../src/pathutil.rs")[..],
            &include_bytes!("../src/run.rs")[..],
            &include_bytes!("common/shim.rs")[..],
            &include_bytes!("shim_coverage.rs")[..],
            &include_bytes!("fixtures/shim/coverage/native.c")[..],
        ] {
            hash.update(bytes);
        }
        match runtime {
            "node" => {
                hash.update(include_bytes!("../shims/node/hook.cjs"));
                hash.update(include_bytes!("fixtures/shim/coverage/node.cjs"));
                hash.update(include_bytes!("fixtures/shim/coverage/node-native.c"));
                hash.update(include_bytes!("fixtures/shim/coverage/node.json"));
            }
            _ => {
                hash.update(include_bytes!("../shims/python/_stoop_hook.py"));
                hash.update(include_bytes!("../shims/python/sitecustomize.py"));
                hash.update(include_bytes!("fixtures/shim/coverage/python.py"));
                hash.update(include_bytes!("fixtures/shim/coverage/python.json"));
            }
        }
        hash.finalize().to_hex().to_string()
    }

    fn revision() -> String {
        let output = Command::new("git")
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git revision");
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    /// Refuses two different raw paths that render to one label, so every
    /// normalized row maps back to exactly one raw path.
    fn unique_rendering(labelled: Vec<(String, PathBuf)>) -> Result<Vec<String>, String> {
        let mut seen = HashMap::<String, PathBuf>::new();
        let mut texts = Vec::with_capacity(labelled.len());
        for (text, path) in labelled {
            if seen
                .insert(text.clone(), path.clone())
                .is_some_and(|previous| previous != path)
            {
                return Err(format!("normalization collision for {text}"));
            }
            texts.push(text);
        }
        Ok(texts)
    }

    /// `/proc/<pid>/...` renders as `/proc/<role>/...` only when `<pid>` is a
    /// traced process the oracle has given a role: the image that ran last under
    /// that pid. Anything else, a thread id or an unmapped pid included, stays raw.
    fn proc_normalized(path: &Path, processes: &[Process]) -> Option<String> {
        let rest = path.to_str()?.strip_prefix("/proc/")?;
        let (digits, tail) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, ""),
        };
        let pid: u64 = digits.parse().ok()?;
        if pid.to_string() != digits {
            return None;
        }
        let role = processes
            .iter()
            .filter(|process| process.pid == pid && process.role != "pre-exec")
            .max_by_key(|process| (process.instance, process.image))?
            .role
            .as_str();
        Some(format!("/proc/<{role}>{}", escaped(Path::new(tail))))
    }

    #[test]
    fn proc_paths_render_only_for_traced_pids_and_collisions_are_refused() {
        let process = |instance: u64, image: u64, pid: u64, role: &str| Process {
            instance,
            image,
            pid,
            role: role.into(),
            hook: "hooked".into(),
            executable_hex: None,
        };
        let processes = vec![
            process(1, 1, 3241, "root"),
            process(2, 0, 3248, "unhooked-1"),
            process(2, 1, 3248, "child"),
        ];
        let rendered = |raw: &str| proc_normalized(Path::new(raw), &processes);
        assert_eq!(
            rendered("/proc/3241/stat").as_deref(),
            Some("/proc/<root>/stat")
        );
        assert_eq!(rendered("/proc/3241").as_deref(), Some("/proc/<root>"));
        assert_eq!(rendered("/proc/3248").as_deref(), Some("/proc/<child>"));
        assert_eq!(rendered("/proc/3242/stat"), None);
        assert_eq!(rendered("/proc/9999/stat"), None);
        assert_eq!(rendered("/proc/03241/stat"), None);
        let shared = vec![process(3, 1, 10, "root"), process(4, 1, 11, "root")];
        let labelled = ["/proc/10/x", "/proc/11/x"].map(|raw| {
            (
                proc_normalized(Path::new(raw), &shared).unwrap(),
                PathBuf::from(raw),
            )
        });
        assert!(unique_rendering(labelled.to_vec()).is_err());
    }

    #[test]
    fn unique_rendering_accepts_one_raw_path_twice() {
        let repeat = vec![
            ("x".to_owned(), PathBuf::from("/a")),
            ("x".to_owned(), PathBuf::from("/a")),
        ];
        assert_eq!(
            unique_rendering(repeat).unwrap(),
            vec!["x".to_owned(), "x".to_owned()]
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn table(
        runtime: &str,
        version: &str,
        arch: &str,
        analysis: &Analysis,
        fixture: &ShimFixture,
        executable: &Path,
        verdict: &str,
        forced: &str,
        conditional: Option<&Conditional>,
    ) -> Result<String, String> {
        let root = fixture.base();
        let real = fs::canonicalize(executable).map_err(|error| error.to_string())?;
        let runtime_dir = real
            .parent()
            .and_then(Path::parent)
            .ok_or("runtime install missing")?;
        let prefixes = [
            (analysis.events.as_path(), "<hook-events>"),
            (runtime_dir, "<runtime-install>"),
            (root, "<fixture>"),
        ];
        // The conditional group's rows print once, as one line below, so the table is the same on every runner.
        let plain: Vec<&Row> = analysis
            .rows
            .iter()
            .filter(|row| row.conditional.is_none())
            .collect();
        let mut labelled = Vec::new();
        for row in &plain {
            let path = path_from_hex(&row.path_hex).expect("valid path");
            let text = proc_normalized(&path, &analysis.processes)
                .unwrap_or_else(|| normalized(&path, &prefixes));
            labelled.push((text, path));
        }
        let paths = unique_rendering(labelled)?;
        let mut groups = BTreeMap::<&str, usize>::new();
        for row in &plain {
            *groups.entry(row.group.as_str()).or_default() += 1;
        }
        let hooked = analysis
            .processes
            .iter()
            .filter(|process| process.hook == "hooked")
            .count();
        let group_size = conditional.map_or(0, |group| group.rows_per_process * hooked);
        let plus = conditional.map_or(String::new(), |_| {
            format!(" plus the conditional group of {group_size}")
        });
        let missed_rows = plain.iter().filter(|row| row_missed(row)).count();
        let unhooked = analysis
            .processes
            .iter()
            .filter(|process| process.hook != "hooked")
            .count();
        let pre_hook_in_hooked = plain
            .iter()
            .filter(|row| {
                row.group == "pre-hook"
                    && (row.instance, row.image) != (1, 0)
                    && analysis.processes.iter().any(|process| {
                        (process.instance, process.image) == (row.instance, row.image)
                            && process.hook == "hooked"
                    })
            })
            .count();
        let unexplained = groups.get("unexplained").copied().unwrap_or(0);
        let mut text = format!(
            "<!-- coverage:{runtime}:{arch}:start -->\n### {runtime} {version} on {arch}\n\nSource fingerprint: `{}`. Standalone: **{verdict}**. Basis: {missed_rows} missed rows{plus}, {unhooked} unhooked or unproven images, {} faults. Pre-hook rows in hooked images: {pre_hook_in_hooked}{plus}. Unexplained rows: {unexplained}.\nArtifact: `coverage-{runtime}-{arch}`. Forced: {forced}.\n\n",
            fingerprint(runtime),
            analysis.faults.len()
        );
        for class in classify::Class::ALL {
            let extra = if class == classify::Class::PreHook {
                plus.as_str()
            } else {
                ""
            };
            text.push_str(&format!(
                "{}: {}{extra}. ",
                class.name(),
                groups.get(class.name()).copied().unwrap_or(0)
            ));
        }
        text.push_str("\n\n| Group | Process | Operation | Path |\n|---|---|---|---|\n");
        let mut lines = BTreeSet::new();
        for (row, path) in plain.iter().zip(paths) {
            let path = path.replace('|', "\\|").replace('`', "\\`");
            lines.insert(format!(
                "| {} | {} | {} | `{}` |\n",
                row.group, row.role, row.op, path
            ));
        }
        if let Some(group) = conditional {
            let roles: Vec<&str> = analysis
                .processes
                .iter()
                .filter(|process| process.hook == "hooked")
                .map(|process| process.role.as_str())
                .collect();
            lines.insert(format!(
                "| pre-hook, conditional: {} | {} | open, lookup | paths containing `{}`: {} reads, present only where the loader lists {} |\n",
                group.name,
                roles.join(", "),
                group.path_contains,
                group_size,
                group.loader_token
            ));
        }
        for line in lines {
            text.push_str(&line);
        }
        text.push_str("\nUnhooked or unproven process images:\n");
        for process in analysis
            .processes
            .iter()
            .filter(|process| process.hook != "hooked")
        {
            let executable = process
                .executable_hex
                .as_deref()
                .and_then(path_from_hex)
                .map(|path| normalized(&path, &prefixes))
                .unwrap_or_else(|| "inherited image".into());
            text.push_str(&format!(
                "- {}: {} (`{}`)\n",
                process.role, process.hook, executable
            ));
        }
        text.push_str(&format!("\n<!-- coverage:{runtime}:{arch}:end -->\n"));
        Ok(text)
    }

    fn section_matches(original: &str, start: &str, end: &str, section: &str) -> bool {
        if original.matches(start).count() != 1 || original.matches(end).count() != 1 {
            return false;
        }
        let actual = original.find(start).and_then(|first| {
            original[first..]
                .find(end)
                .map(|last| &original[first..first + last + end.len()])
        });
        actual == Some(section.trim_end())
    }

    #[test]
    pub(super) fn stale_table_control_rejects_changed_and_missing_sections() {
        let start = "<!-- coverage:node:test:start -->";
        let end = "<!-- coverage:node:test:end -->";
        let section = format!("{start}\nactual measurement\n{end}");
        assert!(section_matches(&section, start, end, &section));
        assert!(!section_matches(
            &section.replace("actual", "stale"),
            start,
            end,
            &section
        ));
        assert!(!section_matches("", start, end, &section));
        assert!(!section_matches(
            &format!("{section}\n{section}"),
            start,
            end,
            &section
        ));
        assert!(!section_matches(
            &format!("{section}\n{start}"),
            start,
            end,
            &section
        ));
        assert!(!section_matches(
            &format!("{section}\n{end}"),
            start,
            end,
            &section
        ));
    }

    fn check_table(runtime: &str, arch: &str, section: &str) {
        let start = format!("<!-- coverage:{runtime}:{arch}:start -->");
        let end = format!("<!-- coverage:{runtime}:{arch}:end -->");
        check_block(&start, &end, section);
    }

    /// The generated legend is one block of the same file, checked the same way.
    fn check_block(start: &str, end: &str, section: &str) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("shims/COVERAGE.md");
        let original = fs::read_to_string(&path).unwrap_or_default();
        if std::env::var_os("STOOP_COVERAGE_UPDATE").is_some() {
            let updated = if let Some(first) = original.find(start) {
                let last = original[first..]
                    .find(end)
                    .expect("unterminated table section")
                    + first
                    + end.len();
                format!(
                    "{}{}{}",
                    &original[..first],
                    section.trim_end(),
                    &original[last..]
                )
            } else {
                format!("{}\n{}", original.trim_end(), section)
            };
            fs::write(path, updated).expect("update coverage table");
        } else {
            assert!(
                section_matches(&original, start, end, section),
                "coverage table section missing or stale; generated section is in the artifact"
            );
        }
    }

    fn proof_contains(capture: &ShimCapture, path: &str) -> bool {
        capture.proof.as_ref().is_some_and(|proof| {
            proof["proofs"].as_array().is_some_and(|proofs| {
                proofs.iter().any(|proof| {
                    proof["inputs"].as_array().is_some_and(|inputs| {
                        inputs.iter().any(|input| {
                            input["path"] == path
                                && input["id"].as_str().is_some_and(|id| id.starts_with("f:"))
                        })
                    })
                })
            })
        })
    }

    pub(super) fn measure(runtime: &str) {
        let spec = manifest(runtime);
        let arch = std::env::consts::ARCH;
        let artifact = std::env::var_os("STOOP_COVERAGE_ARTIFACT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                std::env::temp_dir().join(format!("stoop-shim-coverage-{}", std::process::id()))
            });
        fs::create_dir_all(&artifact).unwrap();
        let basename = format!("coverage-{runtime}-{arch}");
        let runner_details = Command::new("uname")
            .arg("-a")
            .output()
            .ok()
            .filter(|output| output.status.success())
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_owned())
            .unwrap_or_else(|| "unknown".into());
        for suffix in ["", "-noop", "-undeclared", "-drop", "-hooks-off"] {
            let unfinished = json!({
                "schema": 1, "source_revision": revision(), "source_fingerprint": fingerprint(runtime),
                "runtime": runtime, "version": spec.version, "abi": spec.abi,
                "fixture": format!("{}{suffix}", spec.fixture),
                "arch": arch, "capture_complete": false, "can_record_alone": "no",
                "capture_faults": ["fixture did not finish"], "processes": [],
                "matched_observations": [], "raw_hook_misses": [], "missed_reads": [],
                "auxiliary_receipts": [], "unhooked_processes": []
            });
            fs::write(
                artifact.join(format!("{basename}{suffix}.json")),
                serde_json::to_vec_pretty(&unfinished).unwrap(),
            )
            .unwrap();
        }
        let Some((fixture, executable)) = setup(runtime, &spec.version) else {
            return;
        };
        let exe = executable.to_str().unwrap();
        let userbase = fixture.root.join("py-user");
        let userbase = userbase.to_str().unwrap();
        let env = environment(runtime, userbase, "0");
        let argv = if runtime == "node" {
            vec![exe, "--env-file=data/node-pre.env", "node.cjs", "root"]
        } else {
            vec![exe, "python.py", "root"]
        };
        let noop = if runtime == "node" {
            vec![exe, "--env-file=data/node-pre.env", "-e", ""]
        } else {
            vec![exe, "-c", "pass"]
        };
        let baseline = fixture.capture(&noop, &env);
        let baseline_analysis = analyze(&baseline, &fixture, &spec, true);
        let prehook = spec
            .observations
            .iter()
            .find(|entry| entry.phase.as_deref() == Some("pre-hook"))
            .and_then(|entry| entry.path.as_deref())
            .expect("manifest has a pre-hook control");
        let prehook_path = fixture.root.join(prehook);
        let prehook_hex = path_hex(&prehook_path);
        let baseline_ok = baseline.output.status.success()
            && baseline_analysis
                .rows
                .iter()
                .any(|row| row.path_hex == prehook_hex && row.group == "pre-hook")
            && !baseline_analysis
                .facts
                .iter()
                .any(|fact| fact.path.as_ref() == Some(&prehook_path));
        let captured = fixture.capture(&argv, &env);
        let mut result = analyze(&captured, &fixture, &spec, false);
        let declared_faults = assert_declared_trace(&spec, &result, &fixture.root);
        result.faults.extend(declared_faults);
        let mut discrepancies = compare(&spec, &result.facts, &fixture.root);
        if !result.processes.iter().any(|process| {
            (process.instance, process.image) == (1, 0)
                && process.role == "launch"
                && process.hook == "unhooked"
        }) {
            discrepancies.push("root launch image missing from process receipt".into());
        }
        let same_path = path_hex(&fixture.root.join("data/root.txt"));
        for expected_class in ["matched", "repeat"] {
            if !result.rows.iter().any(|row| {
                row.role == "root"
                    && row.path_hex == same_path
                    && row.op == "open"
                    && row.group == expected_class
            }) {
                discrepancies.push(format!(
                    "hooked and native opens of data/root.txt must include {expected_class}"
                ));
            }
        }
        type ListingCase = (&'static str, &'static str, &'static [(&'static str, u64)]);
        let listing_cases: &[ListingCase] = &[
            ("data/list-repeat", "root", &[("matched", 1), ("repeat", 1)]),
            ("data/list-mixed", "root", &[("matched", 1), ("repeat", 1)]),
            ("data/list-native", "root", &[("unexplained", 1)]),
            ("data/list-cross", "root", &[("matched", 1)]),
            ("data/list-cross", "child", &[("unexplained", 1)]),
        ];
        for (path, role, expected) in listing_cases {
            let hex = path_hex(&fixture.root.join(path));
            let mut actual = BTreeMap::<&str, u64>::new();
            for row in result
                .rows
                .iter()
                .filter(|row| row.role == *role && row.path_hex == hex && row.op == "list")
            {
                *actual.entry(row.group.as_str()).or_default() += row.observations;
            }
            let expected: BTreeMap<&str, u64> = expected.iter().copied().collect();
            if actual != expected {
                discrepancies.push(format!(
                    "{role} listing {path}: expected {expected:?}, got {actual:?}"
                ));
            }
        }
        discrepancies.extend(outcome_discrepancies(
            captured.trace.as_deref().unwrap_or(&[]),
            &result.facts,
            &fixture.root,
        ));
        if !baseline_ok {
            discrepancies.push("same-runtime no-op did not prove the pre-hook read".into());
        }
        let mut altered = spec.clone();
        altered
            .observations
            .iter_mut()
            .find(|entry| entry.role == "root" && entry.path.as_deref() == Some("data/root.txt"))
            .unwrap()
            .op = "stat".into();
        if compare(&altered, &result.facts, &fixture.root).is_empty() {
            discrepancies.push("wrong-operation comparator control passed".into());
        }
        altered = spec.clone();
        altered.observations.retain(|entry| {
            !(entry.role == "root" && entry.path.as_deref() == Some("data/root.txt"))
        });
        if compare(&altered, &result.facts, &fixture.root).is_empty() {
            discrepancies.push("omitted-path comparator control passed".into());
        }
        let unknown = fixture.capture(&argv, &environment(runtime, userbase, "1"));
        let unknown_analysis = analyze(&unknown, &fixture, &spec, false);
        let untraced = fixture.capture(
            &["./coverage-native", "--untraced"],
            &[("STOOP_SHIMS", "0")],
        );
        let untraced_ok = untraced.output.status.success()
            && output_text(&untraced).contains("coverage untraced child ok")
            && untraced
                .trace
                .as_ref()
                .and_then(|trace| trace.last())
                .is_some_and(|end| end["t"] == "end" && end["complete"] == false)
            && untraced
                .faults
                .iter()
                .any(|fault| fault == "tracer capture is incomplete")
            && untraced.proof.is_none();
        let planted = ["data/undeclared.txt", "data/undeclared-early.txt"];
        if !planted.iter().all(|name| {
            let hex = path_hex(&fixture.root.join(name));
            unknown_analysis
                .rows
                .iter()
                .any(|row| row.path_hex == hex && row.group == "unexplained")
        }) {
            discrepancies.push("undeclared planted reads were not unexplained".into());
        }
        let loader = loader_report(&executable);
        fs::write(
            artifact.join(format!("{basename}-loader.txt")),
            loader.text(),
        )
        .unwrap();
        let applicable: Vec<&Conditional> = spec
            .conditional
            .iter()
            .filter(|group| group.arch == arch)
            .collect();
        assert!(
            applicable.len() <= 1,
            "one conditional group per architecture"
        );
        let conditional = applicable.first().copied();
        let listing = conditional.map_or(classify::Listing::Unknown, |group| {
            classify::loader_listing(loader.block.as_slice(), &group.loader_token)
        });
        let mut conditional_json = Value::Null;
        if let Some(group) = conditional {
            let (observed, state) = group_state(&result, group, listing);
            let (observed_undeclared, state_undeclared) =
                group_state(&unknown_analysis, group, listing);
            if let Err(message) = &state {
                discrepancies.push(format!("{}: {message}", group.name));
            }
            if let Err(message) = &state_undeclared {
                discrepancies.push(format!("{} (undeclared launch): {message}", group.name));
            }
            if state.as_ref().ok() != state_undeclared.as_ref().ok() {
                discrepancies.push(format!("{}: the two launches disagree", group.name));
            }
            conditional_json = json!({
                "name": group.name,
                "reason": group.reason,
                "rows_per_process": group.rows_per_process,
                "loader_token": group.loader_token,
                "loader_lists_token": listing.name(),
                "loader_note": loader.note,
                "observed_per_hooked_process": observed,
                "observed_per_hooked_process_undeclared": observed_undeclared,
                "present": state.as_ref().ok(),
            });
        }
        let forced = forced_line(&spec, arch);
        let main_table = table(
            runtime,
            &spec.version,
            arch,
            &result,
            &fixture,
            &executable,
            "pending",
            &forced,
            conditional,
        )
        .expect("main coverage table");
        let undeclared_table = table(
            runtime,
            &spec.version,
            arch,
            &unknown_analysis,
            &fixture,
            &executable,
            "no",
            &forced,
            conditional,
        )
        .expect("undeclared coverage table");
        fs::write(
            artifact.join(format!("{basename}-undeclared.md")),
            &undeclared_table,
        )
        .unwrap();
        let differences = classify::launch_differences(
            &table_rows(&main_table),
            &table_rows(&undeclared_table),
            &[
                [
                    "unexplained",
                    "root",
                    "open",
                    "`<fixture>/root/data/undeclared.txt`",
                ],
                [
                    "unexplained",
                    "root",
                    "open",
                    "`<fixture>/root/data/undeclared-early.txt`",
                ],
            ],
        );
        if !differences.is_empty() {
            discrepancies.push(format!("two launches differ: {}", differences.join("; ")));
        }
        let all_output = output_text(&captured);
        let text_ok = classify::fixture_succeeded(captured.output.status.success(), &all_output);
        let unknown_output = output_text(&unknown);
        let unknown_ok =
            classify::fixture_succeeded(unknown.output.status.success(), &unknown_output);
        let product_ok =
            all_output.contains("stoop: recorded") && proof_contains(&captured, "data/native.txt");
        let unchanged = fixture.explain_capture(&captured, &argv, &env);
        fixture.write("data/native.txt", "changed");
        let changed = fixture.explain_capture(&captured, &argv, &env);
        fixture.write("data/native.txt", "native");
        let explain_ok = unchanged.contains("stoop: skip")
            && changed.contains("would run")
            && changed.contains("native.txt");
        let drop_fixture = ShimFixture::new(&format!("coverage-drop-{runtime}"));
        drop_fixture.write("input.txt", "drop-control");
        if runtime == "node" {
            drop_fixture.write(
                "control.cjs",
                "console.log(require('node:fs').readFileSync('input.txt','utf8'))\n",
            );
        } else {
            drop_fixture.write("control.py", "print(open('input.txt').read())\n");
        }
        let script = if runtime == "node" {
            "control.cjs"
        } else {
            "control.py"
        };
        let drop_path = drop_fixture.root.join("input.txt");
        let drop_path = drop_path.to_str().unwrap();
        let drop_capture = drop_fixture.capture(
            &[exe, script],
            &[
                ("STOOP_SHIMS", runtime),
                ("STOOP_TEST_TRACE_DROP", drop_path),
            ],
        );
        let drop_text = output_text(&drop_capture);
        let drop_analysis = analyze(&drop_capture, &drop_fixture, &spec, true);
        let off_fixture = ShimFixture::new(&format!("coverage-off-{runtime}"));
        off_fixture.write("input.txt", "drop-control");
        if runtime == "node" {
            off_fixture.write(
                "control.cjs",
                "console.log(require('node:fs').readFileSync('input.txt','utf8'))\n",
            );
        } else {
            off_fixture.write("control.py", "print(open('input.txt').read())\n");
        }
        let off_path = off_fixture.root.join("input.txt");
        let off = off_fixture.capture(
            &[exe, script],
            &[
                ("STOOP_SHIMS", "0"),
                ("STOOP_TEST_TRACE_DROP", off_path.to_str().unwrap()),
            ],
        );
        let drop_input = Path::new(drop_path);
        let trace_seen = drop_capture.trace.as_ref().is_some_and(|trace| {
            trace.iter().any(|event| {
                event["t"] == "read"
                    && event["op"] == "open"
                    && event["path_hex"]
                        .as_str()
                        .and_then(path_from_hex)
                        .as_deref()
                        == Some(drop_input)
            })
        });
        let hook_seen = drop_analysis.facts.iter().any(|fact| {
            fact.op == "open"
                && fact.path.as_deref() == Some(drop_input)
                && drop_capture.trace.as_ref().is_some_and(|trace| {
                    trace.iter().any(|event| {
                        event["t"] == "read"
                            && event["op"] == "open"
                            && image(event) == fact.process
                            && event["path_hex"]
                                .as_str()
                                .and_then(path_from_hex)
                                .as_deref()
                                == Some(drop_input)
                    })
                })
        });
        let proofs_empty = match fs::read_dir(drop_fixture.store.join("proofs")) {
            Ok(mut entries) => entries.next().is_none(),
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        };
        let drop_ok = classify::drop_refusal_ok(
            drop_capture.output.status.success(),
            &drop_text,
            runtime,
            drop_path,
            trace_seen,
            hook_seen,
            drop_capture.proof.is_none() && proofs_empty,
        ) && off.output.status.success()
            && off.streams.is_empty()
            && output_text(&off).contains("stoop: recorded");
        let missed = result.rows.iter().any(row_missed);
        let unhooked = result
            .processes
            .iter()
            .any(|process| process.hook != "hooked");
        let complete = result.faults.is_empty()
            && baseline_analysis.faults.is_empty()
            && unknown_analysis.faults.is_empty()
            && drop_capture.faults.is_empty()
            && drop_analysis.faults.is_empty()
            && off.faults.is_empty()
            && drop_capture.trace.is_some()
            && off.trace.is_some();
        let proofs: Vec<classify::Proof> = result
            .processes
            .iter()
            .map(|process| match process.hook.as_str() {
                "hooked" => classify::Proof::Hooked,
                "unproven" => classify::Proof::Unproven,
                _ => classify::Proof::Unhooked,
            })
            .collect();
        let standalone = classify::verdict(&result.classes, &proofs, result.faults.len());
        let verdict = if complete
            && discrepancies.is_empty()
            && text_ok
            && unknown_ok
            && product_ok
            && explain_ok
            && drop_ok
            && untraced_ok
            && standalone == "yes"
        {
            "yes"
        } else {
            "no"
        };
        let missing: Vec<&Row> = result.rows.iter().filter(|row| row_missed(row)).collect();
        let raw_misses: Vec<&Row> = result
            .rows
            .iter()
            .filter(|row| row.group != "matched")
            .collect();
        let extra_facts: Vec<Value> = result.facts.iter().map(|fact| json!({
            "role": fact.role, "pid": fact.pid, "instance": fact.process.0, "image": fact.process.1,
            "op": fact.op, "path_hex": fact.path.as_deref().map(path_hex), "name": fact.name, "ok": fact.ok,
            "trace_order": fact.at
        })).collect();
        let summary = json!({
            "schema": 1, "source_revision": revision(), "source_fingerprint": fingerprint(runtime),
            "runtime": runtime, "version": spec.version, "abi": spec.abi, "fixture": spec.fixture,
            "arch": arch, "runner": std::env::var("RUNNER_OS").unwrap_or_else(|_| "linux".into()),
            "runner_details": runner_details,
            "capture_complete": complete, "capture_faults": result.faults,
            "can_record_alone": verdict, "processes": result.processes,
            "matched_observations": result.rows.iter().filter(|row| row.group == "matched").collect::<Vec<_>>(),
            "raw_hook_misses": raw_misses, "missed_reads": missing, "auxiliary_receipts": [],
            "unhooked_processes": result.processes.iter().filter(|process| process.hook != "hooked").collect::<Vec<_>>(),
            "observations": result.rows, "hook_facts": extra_facts, "trace": captured.trace,
            "baseline_trace": baseline.trace, "baseline_faults": baseline_analysis.faults,
            "control_trace_phase": "before STOOP_TEST_TRACE_DROP",
            "conditional": conditional_json,
            "manifest_discrepancies": discrepancies, "product_recorded_bypass": product_ok,
            "explain_checks_bypass": explain_ok,
            "drop_refusal_and_fresh_hooks_off": drop_ok,
            "untraced_child_control": {"failed_closed": untraced_ok, "trace": &untraced.trace, "faults": &untraced.faults}
        });
        fs::write(
            artifact.join(format!("{basename}.json")),
            serde_json::to_vec_pretty(&summary).unwrap(),
        )
        .unwrap();
        for (id, analysis, capture) in [
            ("noop", &baseline_analysis, &baseline),
            ("undeclared", &unknown_analysis, &unknown),
            ("drop", &drop_analysis, &drop_capture),
        ] {
            let complete = analysis.faults.is_empty() && capture.trace.is_some();
            let remaining: Vec<&Row> = analysis.rows.iter().filter(|row| row_missed(row)).collect();
            let unhooked: Vec<&Process> = analysis
                .processes
                .iter()
                .filter(|process| process.hook != "hooked")
                .collect();
            let verdict = if id != "drop" && complete && remaining.is_empty() && unhooked.is_empty()
            {
                "yes"
            } else {
                "no"
            };
            let receipt = json!({
                "schema": 1, "source_revision": revision(), "source_fingerprint": fingerprint(runtime),
                "runtime": runtime, "version": spec.version, "abi": spec.abi,
                "fixture": format!("{}-{id}", spec.fixture), "arch": arch,
                "capture_complete": complete, "capture_faults": analysis.faults,
                "can_record_alone": verdict, "processes": analysis.processes,
                "matched_observations": analysis.rows.iter().filter(|row| row.group == "matched").collect::<Vec<_>>(),
                "raw_hook_misses": analysis.rows.iter().filter(|row| row.group != "matched").collect::<Vec<_>>(),
                "missed_reads": remaining, "auxiliary_receipts": [], "unhooked_processes": unhooked,
                "observations": analysis.rows, "trace": capture.trace
            });
            fs::write(
                artifact.join(format!("{basename}-{id}.json")),
                serde_json::to_vec_pretty(&receipt).unwrap(),
            )
            .unwrap();
        }
        let off_complete = off.output.status.success()
            && off.faults.is_empty()
            && off.streams.is_empty()
            && off.trace.is_some();
        let off_trace = off.trace.as_deref().unwrap_or(&[]);
        let off_reads: Vec<&Value> = off_trace
            .iter()
            .filter(|event| event["t"] == "read")
            .collect();
        let off_processes: Vec<Value> = off_trace
            .iter()
            .filter(|event| event["t"] == "exec")
            .map(|event| {
                json!({
                    "pid": event["pid"], "instance": event["instance"], "image": event["image"],
                    "executable_hex": event["path_hex"], "hook": "unhooked"
                })
            })
            .collect();
        let off_receipt = json!({
            "schema": 1, "source_revision": revision(), "source_fingerprint": fingerprint(runtime),
            "runtime": runtime, "version": spec.version, "abi": spec.abi,
            "fixture": format!("{}-hooks-off", spec.fixture), "arch": arch,
            "capture_complete": off_complete, "capture_faults": off.faults,
            "can_record_alone": "no", "processes": off_processes,
            "matched_observations": [], "raw_hook_misses": off_reads, "missed_reads": off_reads,
            "auxiliary_receipts": [], "unhooked_processes": off_processes, "trace": off.trace,
            "trace_phase": "before STOOP_TEST_TRACE_DROP"
        });
        fs::write(
            artifact.join(format!("{basename}-hooks-off.json")),
            serde_json::to_vec_pretty(&off_receipt).unwrap(),
        )
        .unwrap();
        let section = table(
            runtime,
            &spec.version,
            arch,
            &result,
            &fixture,
            &executable,
            verdict,
            &forced,
            conditional,
        )
        .unwrap_or_else(|error| {
            fs::write(artifact.join(format!("{basename}.error")), &error).unwrap();
            panic!("cannot generate coverage section: {error}")
        });
        fs::write(artifact.join(format!("{basename}.md")), &section).unwrap();
        assert!(text_ok, "fixture failed: {all_output}");
        assert!(unknown_ok, "undeclared fixture failed: {unknown_output}");
        assert!(
            untraced_ok,
            "untraced-child capture did not fail closed: {:?}, {}",
            untraced.faults,
            output_text(&untraced)
        );
        assert!(complete, "capture faults: {:?}", result.faults);
        assert!(
            discrepancies.is_empty(),
            "manifest discrepancies: {discrepancies:?}"
        );
        assert!(
            product_ok,
            "tracer-backed bypass was not recorded: {all_output}"
        );
        assert!(
            explain_ok,
            "bypass proof did not invalidate:\n{unchanged}\n{changed}"
        );
        assert!(drop_ok, "drop controls failed: {drop_text}");
        assert!(
            unhooked && missed && verdict == "no",
            "negative process and bypass controls must reject standalone"
        );
        fs::write(artifact.join("coverage-legend.md"), classify::legend()).unwrap();
        check_table(runtime, arch, &section);
        check_block(
            "<!-- coverage:legend:start -->",
            "<!-- coverage:legend:end -->",
            &classify::legend(),
        );
    }
}

#[cfg(target_os = "macos")]
fn diagnostic(runtime: &str) {
    let Some(executable) = require(runtime, if runtime == "node" { "node" } else { "python3" })
    else {
        return;
    };
    let fixture = ShimFixture::new(&format!("coverage-diagnostic-{runtime}"));
    fixture.write("input.txt", "input");
    let source = if runtime == "node" {
        "const fs=require('node:fs');if(fs.readFileSync('input.txt','utf8')!=='input')process.exit(1);fs.appendFileSync('count','x');console.log('coverage diagnostic');"
    } else {
        "assert open('input.txt').read() == 'input'; open('count','a').write('x'); print('coverage diagnostic')"
    };
    let flag = if runtime == "node" { "-e" } else { "-c" };
    let capture = fixture.capture(
        &[executable.to_str().unwrap(), flag, source],
        &[
            ("STOOP_SHIMS", runtime),
            ("STOOP_SHIM_DIAGNOSTIC", "1"),
            ("STOOP_MACOS_TRACE", "0"),
        ],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&capture.output.stdout),
        String::from_utf8_lossy(&capture.output.stderr)
    );
    assert!(capture.output.status.success(), "{text}");
    assert_eq!(fs::read_to_string(fixture.root.join("count")).unwrap(), "x");
    assert_eq!(text.matches("coverage diagnostic").count(), 1, "{text}");
    assert!(
        !text.contains("stoop: recorded") && !text.contains("stoop: skip"),
        "{text}"
    );
    assert!(capture.proof.is_none() && capture.trace.is_none());
    assert!(
        !capture.streams.is_empty() && capture.faults.is_empty(),
        "{:?}",
        capture.faults
    );
}

#[test]
fn coverage_workflows_track_shared_inputs() {
    for (name, workflow) in [
        ("node", include_str!("../.github/workflows/shim-node.yml")),
        (
            "python",
            include_str!("../.github/workflows/shim-python.yml"),
        ),
    ] {
        let pull_request_paths = workflow
            .split("  push:")
            .next()
            .expect("pull request paths");
        for input in ["src/pathutil.rs", "tests/support/**"] {
            let expected = format!("- '{input}'");
            assert!(
                pull_request_paths
                    .lines()
                    .any(|line| line.trim() == expected),
                "{name} workflow does not watch {input}"
            );
        }
    }
}

#[test]
fn classifier_controls_hold() {
    classify::controls();
}

#[test]
fn coverage_node() {
    classify::controls();
    #[cfg(target_os = "linux")]
    {
        normalization_uses_exact_issued_directory_and_rejects_collisions();
        comparator_rejects_wrong_operation_and_omitted_path();
        linux::stale_table_control_rejects_changed_and_missing_sections();
        linux::measure("node");
    }
    #[cfg(target_os = "macos")]
    diagnostic("node");
}

#[test]
fn coverage_python() {
    classify::controls();
    #[cfg(target_os = "linux")]
    {
        normalization_uses_exact_issued_directory_and_rejects_collisions();
        comparator_rejects_wrong_operation_and_omitted_path();
        linux::stale_table_control_rejects_changed_and_missing_sections();
        linux::measure("python");
    }
    #[cfg(target_os = "macos")]
    diagnostic("python");
}

//! Symbolically evaluate step proofs without executing repository code.
use super::spec::{Cause, CauseAt, Code, Decision, Evidence, JobSpec, RecordCheck, StepSpec};
use crate::gittree::{Entry, GitTree};
use crate::input::Input;
use crate::job::{JobRecord, JobStore, RecordStatus};
use crate::proof::{Proof, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(crate) fn steps_match<'a>(
    mut expected: impl Iterator<Item = &'a str>,
    saved: &[crate::job::StepRecord],
) -> bool {
    if saved.is_empty() {
        return false;
    }
    for step in saved {
        if expected.next() != Some(step.key.as_str()) {
            return false;
        }
    }
    expected.next().is_none()
}

/// Whether recorded git blob ids may decide a content comparison (`stoop plan --prefilter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prefilter {
    /// Let a recorded blob id decide when every check passes; hash the rest.
    On,
    /// Hash every content comparison.
    Off,
    /// Evaluate each record both ways; any difference runs the job with an error.
    Check,
}
pub struct PlanCtx<'a> {
    pub tree: &'a mut GitTree,
    pub proofs: &'a Store,
    pub jobs: &'a JobStore,
    pub check: &'a dyn RecordCheck,
    pub now: u64,
    pub max_age: u64,
    /// Raw values of known GitHub variables, not their recorded hashes.
    pub github_vars: BTreeMap<String, String>,
    pub salt: Option<Vec<u8>>,
    pub event_path: Option<String>,
    /// Identity of the current run's event payload, if readable.
    pub event: Option<String>,
    pub explain: bool,
    /// Whether recorded git blob ids may decide content comparisons.
    pub prefilter: Prefilter,
    pub protected_from_git: bool,
}

fn decision(code: Code, detail: String) -> Decision {
    Decision {
        skip: false,
        code,
        cause: None,
        detail,
        evidence: None,
        mismatches: Vec::new(),
        refusals: Vec::new(),
    }
}

impl Decision {
    fn with_cause(mut self, cause: Cause, step: usize, path: Option<String>) -> Self {
        self.cause = Some(CauseAt {
            cause,
            step: Some(step),
            path,
        });
        self
    }

    fn mismatch(mut self, cause: Cause, step: usize, path: String, why: String) -> Self {
        self.mismatches.push((step, path.clone(), why));
        self.with_cause(cause, step, Some(path))
    }

    /// CI reasons are built from fixed labels, never the local detail or mismatch text.
    #[cfg(unix)]
    pub(crate) fn safe_reason(&self, salt: Option<&[u8]>) -> String {
        use std::fmt::Write;

        let mut reason = code_name(&self.code);
        let Some(at) = &self.cause else {
            return reason;
        };
        reason.push_str(": ");
        reason.push_str(&code_name(&at.cause));
        if let Some(step) = at.step {
            write!(reason, ", step {step}").unwrap();
        }
        if let Some((salt, path)) = salt.zip(at.path.as_deref()) {
            if !salt.is_empty() && path != "." && valid_path(path) {
                let key = blake3::derive_key("stoop plan reason path v1", salt);
                let mut hasher = blake3::Hasher::new_keyed(&key);
                hasher.update(path.as_bytes());
                reason.push_str(", path h-");
                reason.push_str(&hasher.finalize().to_hex()[..12]);
            }
        }
        reason
    }
}

pub(crate) fn valid_path(p: &str) -> bool {
    p == "."
        || (!p.is_empty()
            && !p.contains('\u{fffd}')
            && !p.chars().any(char::is_control)
            && !p.starts_with('/')
            && p.split('/').all(|s| !s.is_empty() && s != "." && s != ".."))
}

#[derive(Clone)]
enum Identity {
    Object(String, bool),
    Recorded(String),
}

#[derive(Clone)]
enum State {
    Absent,
    Dir,
    File(Identity),
    Link(Identity),
}

/// The id a sparse checkout gives one entry of a path list, where this disk would
/// answer for the whole tree: the listing of what it writes, or `a` for a tracked
/// file it leaves out. `None` reads the disk.
pub(crate) fn sparse_entry_id(
    tree: &mut GitTree,
    ignore: &crate::ignore::Ignore,
    entry: &crate::pass::PathEntry,
) -> Option<String> {
    if Path::new(&entry.path).is_absolute() || entry.presence {
        return None;
    }
    if !entry.listed {
        return tree.hidden(&entry.path).then(|| "a".into());
    }
    let mut view = VirtualTree {
        tree,
        overlay: BTreeMap::new(),
        erased: BTreeSet::new(),
        ignore: Some(ignore.clone()),
    };
    let listing = Input {
        path: entry.path.clone(),
        id: "dl:".into(),
        oid: None,
        oid_basis: None,
    };
    view.compare(&listing, false).ok().map(|answer| answer.id)
}

struct VirtualTree<'a> {
    tree: &'a mut GitTree,
    overlay: BTreeMap<String, Option<String>>,
    erased: BTreeSet<String>,
    ignore: Option<crate::ignore::Ignore>,
}
impl VirtualTree<'_> {
    /// Whether the planned commit holds nothing at `path`, where the tracked rule applies (see
    /// `input::tracked_listing_applies`): no file, link, submodule, or directory with entries beneath it.
    fn absent_from_tree(&self, path: &str) -> bool {
        crate::input::tracked_listing_applies(self.tree.root(), &self.tree.root().join(path))
            && self.tree.entry(path).is_none()
            && self.tree.child_names_raw(path).is_empty()
    }

    fn erased_at(&self, path: &str) -> bool {
        self.erased.contains(path)
            || path
                .match_indices('/')
                .any(|(i, _)| self.erased.contains(&path[..i]))
    }
    fn remove_descendants(&mut self, path: &str) {
        let prefix = format!("{path}/");
        let keys: Vec<_> = self
            .overlay
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.overlay.remove(&key);
        }
    }
    fn overlay_affects(&self, path: &str) -> bool {
        self.overlay.contains_key(path)
            || path
                .match_indices('/')
                .any(|(i, _)| self.overlay.contains_key(&path[..i]))
            || {
                let prefix = format!("{path}/");
                self.overlay
                    .range(prefix.clone()..)
                    .next()
                    .is_some_and(|(p, _)| p.starts_with(&prefix))
            }
    }
    fn direct(&mut self, p: &str, hidden: bool) -> Result<State, String> {
        if let Some(value) = self.overlay.get(p) {
            return match value {
                None => Ok(State::Absent),
                Some(id) if id == "d" || id.starts_with("dl:") => Ok(State::Dir),
                Some(id) if id.starts_with("f:") || id.starts_with("x:") => {
                    Ok(State::File(Identity::Recorded(id.clone())))
                }
                Some(id) if id.starts_with("l:") => Ok(State::Link(Identity::Recorded(id.clone()))),
                _ => Err(format!("invalid output identity for {p}")),
            };
        }
        if hidden || self.erased_at(p) {
            return Ok(State::Absent);
        }
        if p == "." || p == ".git" {
            return Ok(State::Dir);
        }
        if self.tree.hidden(p) {
            return Ok(State::Absent);
        }
        match self.tree.entry(p).cloned() {
            Some(Entry::Tree | Entry::Gitlink) => Ok(State::Dir),
            Some(Entry::Blob { oid, exec, .. }) => Ok(State::File(Identity::Object(oid, exec))),
            Some(Entry::Link { oid }) => Ok(State::Link(Identity::Object(oid, false))),
            None => Ok(State::Absent),
        }
    }
    fn state(&mut self, p: &str) -> Result<State, String> {
        if !valid_path(p) {
            return Err(format!("invalid path {p}"));
        }
        if p == "." {
            return Ok(State::Dir);
        }
        let mut hidden = false;
        let mut prefix = String::new();
        let parts: Vec<_> = p.split('/').collect();
        for part in &parts[..parts.len() - 1] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            match self.direct(&prefix, hidden)? {
                State::Absent => hidden = true,
                State::Dir => {}
                State::File(_) => return Ok(State::Absent),
                State::Link(_) => {
                    return Err(format!("cannot evaluate a path through symlink {prefix}"))
                }
            }
        }
        let state = self.direct(p, hidden)?;
        if matches!(state, State::Absent) {
            let pre = format!("{p}/");
            if self
                .overlay
                .range(pre.clone()..)
                .take_while(|(k, _)| k.starts_with(&pre))
                .any(|(_, v)| v.is_some())
            {
                return Ok(State::Dir);
            }
        }
        Ok(state)
    }
    /// The id of `input.path` at rev, for comparison with the recorded `input.id`. A content
    /// comparison decides from git blob ids when `shortcut` is set and every check passes, and
    /// otherwise reads or hashes the blob, as before blob ids existed.
    fn compare(&mut self, input: &Input, shortcut: bool) -> Result<Answer, String> {
        let p = input.path.as_str();
        let expected = input.id.as_str();
        if p.split('/').any(|part| part == ".git") {
            return Err("git metadata is not represented by the commit tree".into());
        }
        let state = self.state(p)?;
        // A path the tracked rule dropped is held as absent from git (T7). The planned commit decides it,
        // so an untracked output of an earlier step does not make it appear.
        if expected == "a" && self.absent_from_tree(p) {
            return Ok(Answer::plain("a".into()));
        }
        Ok(match state {
            State::Absent => Answer::plain("a".into()),
            State::File(identity) if crate::input::is_presence(expected) => {
                let (oid, exec, projected) = match identity {
                    Identity::Object(oid, exec) => (oid, exec, None),
                    Identity::Recorded(id) => {
                        // A prior step's output is clean only if it matches the target tree.
                        let Some(Entry::Blob { oid, exec }) = self.tree.entry(p) else {
                            return Ok(Answer::plain(id));
                        };
                        (oid.clone(), *exec, Some(id))
                    }
                };
                if let Some(reason) = self
                    .tree
                    .conversion(p)
                    .map_err(|e| format!("git: {}", e.0))?
                {
                    return Err(format!("conversion: checkout converts {p} ({reason})"));
                }
                if let Some(id) = projected {
                    let underlying = self
                        .tree
                        .file_id(&oid, exec)
                        .map_err(|e| format!("git: {}", e.0))?;
                    if id != underlying {
                        return Ok(Answer::plain(id));
                    }
                }
                // An empty file can report EOF without a read reaching the observer.
                // Compare Git's empty blob id without fetching the file.
                if oid == crate::input::blob_oid(b"", oid.len() == 64) {
                    Answer::plain(crate::input::file_id(exec, &blake3::hash(b"").to_hex()))
                } else {
                    Answer::plain(crate::input::presence_id(exec).into())
                }
            }
            State::File(Identity::Recorded(id)) | State::Link(Identity::Recorded(id)) => {
                Answer::plain(id)
            }
            State::File(Identity::Object(oid, exec))
                if expected.starts_with("f:") || expected.starts_with("x:") =>
            {
                if let Some(reason) = self
                    .tree
                    .conversion(p)
                    .map_err(|e| format!("git: {}", e.0))?
                {
                    return Err(format!("conversion: checkout converts {p} ({reason})"));
                }
                match shortcut.then(|| file_by_oid(input, &oid, exec)) {
                    Some(Ok(id)) => Answer::compared(id, Content::Oid, None),
                    attempt => {
                        let id = self
                            .tree
                            .file_id(&oid, exec)
                            .map_err(|e| format!("git: {}", e.0))?;
                        Answer::compared(id, Content::Hashed, attempt.and_then(Result::err))
                    }
                }
            }
            State::File(Identity::Object(_, exec)) => {
                Answer::plain(if exec { "xk" } else { "fk" }.into())
            }
            State::Link(Identity::Object(oid, _)) if expected.starts_with("l:") => {
                match shortcut.then(|| link_by_oid(expected, &oid)) {
                    Some(Ok(id)) => Answer::compared(id, Content::Oid, None),
                    attempt => {
                        let target = self
                            .tree
                            .link_target(&oid)
                            .map_err(|e| format!("git: {}", e.0))?;
                        Answer::compared(
                            format!("l:{target}"),
                            Content::Hashed,
                            attempt.and_then(Result::err),
                        )
                    }
                }
            }
            State::Link(Identity::Object(oid, _)) => {
                let target = self
                    .tree
                    .link_target(&oid)
                    .map_err(|e| format!("git: {}", e.0))?;
                Answer::plain(format!("l:{target}"))
            }
            State::Dir if expected.starts_with("dl:") => {
                let prefix = if p == "." {
                    Vec::new()
                } else {
                    format!("{p}/").into_bytes()
                };
                let mut names = self.tree.child_names_raw(if p == "." { "" } else { p });
                let dir = if p == "." {
                    self.tree.root().to_path_buf()
                } else {
                    self.tree.root().join(p)
                };
                // Where the listing is the tracked names, an untracked name is not in it (see
                // `input::TrackedNames`); elsewhere every name on disk is.
                if !crate::input::tracked_listing_applies(self.tree.root(), &dir) {
                    if p == "." {
                        names.insert(b".git".to_vec());
                    }
                    let overlay_prefix = String::from_utf8(prefix.clone()).expect("UTF-8 path");
                    for (path, _) in self
                        .overlay
                        .range(overlay_prefix.clone()..)
                        .take_while(|(path, _)| path.starts_with(&overlay_prefix))
                    {
                        let rest = &path.as_bytes()[prefix.len()..];
                        if let Some(name) =
                            rest.split(|b| *b == b'/').next().filter(|s| !s.is_empty())
                        {
                            names.insert(name.to_vec());
                        }
                    }
                }
                let mut hash = blake3::Hasher::new();
                for name in names {
                    let mut child = prefix.clone();
                    child.extend_from_slice(&name);
                    if self
                        .ignore
                        .as_ref()
                        .is_some_and(|ignore| ignore.is_ignored_bytes(&child))
                    {
                        continue;
                    }
                    let present = match std::str::from_utf8(&child) {
                        Ok(child) => !matches!(self.state(child)?, State::Absent),
                        Err(_) => !self.erased_at(p),
                    };
                    if present {
                        hash.update(&(name.len() as u64).to_le_bytes());
                        hash.update(&name);
                    }
                }
                Answer::plain(format!("dl:{}", hash.finalize().to_hex()))
            }
            State::Dir => Answer::plain("d".into()),
        })
    }
}

/// Whether `s` is exactly `len` lowercase hexadecimal digits.
fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Decide a file comparison from git blob ids, or name the reason the blob must be read. The
/// recorded `oid` and the tree's blob id describe the same bytes: the recorder took both from one
/// read of the file, and the tree's blob is what checkout writes once no conversion applies at
/// either end. Equal ids therefore mean the step would read the same bytes at rev.
fn file_by_oid(input: &Input, tree_oid: &str, exec: bool) -> Result<String, &'static str> {
    let oid = input.oid.as_deref().ok_or("oid-unavailable")?;
    let basis = input.oid_basis.as_ref().ok_or("oid-unavailable")?;
    if !basis.allows_oid() {
        return Err("conversion");
    }
    let recorded = oid
        .strip_prefix("sha1:")
        .filter(|hex| lower_hex(hex, 40))
        .filter(|_| lower_hex(tree_oid, 40));
    let Some(recorded) = recorded else {
        return Err("object-format");
    };
    let hash = input.id.get(2..).unwrap_or("");
    if !lower_hex(hash, 64) {
        return Err("id-malformed");
    }
    if input.id.starts_with("x:") != exec {
        return Err("mode");
    }
    if recorded == tree_oid {
        Ok(crate::input::file_id(exec, hash))
    } else {
        Ok(format!("{}:git-{tree_oid}", if exec { "x" } else { "f" }))
    }
}

/// Decide a symbolic link from its recorded target. A link's blob is its target's bytes, and
/// checkout applies no conversion to links, so the blob id follows from the target. Text that
/// the recorder decoded lossily (U+FFFD) is not those bytes, so the blob is read instead.
fn link_by_oid(recorded: &str, tree_oid: &str) -> Result<String, &'static str> {
    if !lower_hex(tree_oid, 40) {
        return Err("object-format");
    }
    let target = &recorded["l:".len()..];
    if target.contains('\u{fffd}') {
        return Err("oid-unavailable");
    }
    if crate::input::blob_oid(target.as_bytes(), false) == tree_oid {
        Ok(recorded.to_owned())
    } else {
        Ok(format!("l:\0{tree_oid}"))
    }
}

/// Count one comparison, and under `--explain` say how blob ids decided it.
fn count(
    evidence: &mut Evidence,
    notes: &mut Vec<String>,
    explain: bool,
    step: usize,
    path: &str,
    answer: &Answer,
) {
    match answer.content {
        Some(Content::Oid) => {
            evidence.by_oid += 1;
            if explain {
                notes.push(format!("step {step}: {path}: matched by blob id"));
            }
        }
        Some(Content::Hashed) => evidence.hashed += 1,
        None => {}
    }
    if let Some(reason) = answer.declined {
        *evidence.declined.entry(reason).or_default() += 1;
        if explain && reason != "oid-unavailable" {
            notes.push(format!("step {step}: {path}: blob id not used: {reason}"));
        }
    }
}

/// How a content comparison was decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Content {
    /// From recorded and tree blob ids, with no blob read.
    Oid,
    /// From the blob's content hash, read or cached.
    Hashed,
}

/// One compared path's id at rev, its comparison route when it compared content, and the stable
/// reason blob ids were not used, when they were a candidate.
struct Answer {
    id: String,
    content: Option<Content>,
    declined: Option<&'static str>,
}

impl Answer {
    fn plain(id: String) -> Self {
        Self {
            id,
            content: None,
            declined: None,
        }
    }
    fn compared(id: String, content: Content, declined: Option<&'static str>) -> Self {
        Self {
            id,
            content: Some(content),
            declined,
        }
    }
}

fn known_github(name: &str) -> bool {
    name == "GITHUB_JOB" || crate::gha::context::VERIFIED_VARS.contains(&name)
}

use crate::trace::version::MIN_PLANNABLE_OVERLAY_VERSION;

/// Resolve only runner labels whose platform is known without executing the job.
fn declared_platform(runs_on: &serde_json::Value) -> Option<(&'static str, &'static str)> {
    let label = runs_on.as_str().or_else(|| {
        let labels = runs_on.as_array()?;
        (labels.len() == 1).then(|| labels[0].as_str()).flatten()
    })?;
    match label {
        "ubuntu-latest" | "ubuntu-22.04" | "ubuntu-24.04" | "ubuntu-26.04" => {
            Some(("linux", "x86_64"))
        }
        "ubuntu-latest-arm" | "ubuntu-22.04-arm" | "ubuntu-24.04-arm" | "ubuntu-26.04-arm" => {
            Some(("linux", "aarch64"))
        }
        "macos-latest" | "macos-13" | "macos-14" | "macos-15" | "macos-26" => Some(("macos", "")),
        "windows-latest" | "windows-2022" | "windows-2025" => Some(("windows", "")),
        _ => None,
    }
}

fn proof_platform(
    proof: &Proof,
    spec: &JobSpec,
    record: &JobRecord,
    recorded_on: Option<&(String, String)>,
) -> Result<(), &'static str> {
    let p = proof.provenance.as_ref().ok_or("proof lacks provenance")?;
    if recorded_on.map_or(p.os != "linux", |(os, arch)| p.os != *os || p.arch != *arch)
        || !p.tracer.starts_with("overlay-")
        || p.contract != Some(2)
        || !matches!(p.arch.as_str(), "x86_64" | "aarch64")
    {
        return Err("proof uses an unsupported platform or tracer");
    }
    if p.version < MIN_PLANNABLE_OVERLAY_VERSION {
        return Err("recorder too old: re-record");
    }
    // A portable signed pass was admitted for this platform by the policy.
    if recorded_on.is_some() {
        return Ok(());
    }
    if let Some((os, arch)) = declared_platform(&spec.runs_on) {
        if p.os != os || p.arch != arch {
            return Err("proof platform differs from declared runner");
        }
        return Ok(());
    }
    let os = record
        .host
        .get("os")
        .or_else(|| record.host.get("RUNNER_OS"));
    let arch = record
        .host
        .get("arch")
        .or_else(|| record.host.get("RUNNER_ARCH"));
    let matches_os = os.is_some_and(|value| value.eq_ignore_ascii_case(&p.os));
    let matches_arch = arch.is_some_and(|value| {
        value.eq_ignore_ascii_case(&p.arch)
            || (p.arch == "x86_64" && value.eq_ignore_ascii_case("X64"))
            || (p.arch == "aarch64" && value.eq_ignore_ascii_case("ARM64"))
    });
    if !matches_os || !matches_arch {
        return Err("proof platform differs from recorded runner or runner platform is unknown");
    }
    Ok(())
}

fn sort_records(records: &mut [JobRecord]) {
    records.sort_by(|a, b| b.retention_key().cmp(&a.retention_key()));
}

pub fn decide(spec: &JobSpec, ctx: &mut PlanCtx<'_>) -> Decision {
    let mut refusals = BTreeSet::new();
    let mut result = decide_records(spec, ctx, &mut refusals);
    if !result.skip {
        result.refusals = refusals.into_iter().collect();
    }
    result
}

fn decide_records(
    spec: &JobSpec,
    ctx: &mut PlanCtx<'_>,
    refusals: &mut BTreeSet<String>,
) -> Decision {
    if let Some(blocked) = &spec.blocked {
        return decision(Code::Blocked, blocked.detail.clone());
    }
    let Some(key) = &spec.key else {
        return decision(Code::Blocked, "job has no key".into());
    };
    let mut records = ctx.jobs.load(key);
    sort_records(&mut records);
    if records.is_empty() {
        return decision(Code::NoRecord, "no job record".into());
    }
    let mut newest = None;
    for record in &records {
        if record.started == 0 {
            if ctx.explain {
                eprintln!(
                    "stoop: record {}: legacy record has no start time",
                    super::output::escape(record.run.as_deref().unwrap_or("unknown"))
                );
            }
            if newest.is_none() {
                newest = Some(decision(
                    Code::Incomplete,
                    "legacy record has no start time".into(),
                ));
            }
            continue;
        }
        let result = match record.status {
            Some(RecordStatus::Failed) => {
                if ctx.explain {
                    eprintln!(
                        "stoop: record {}: failed at step {}; earlier records no longer count",
                        super::output::escape(record.run.as_deref().unwrap_or("unknown")),
                        super::output::escape(record.failed.as_deref().unwrap_or("unknown"))
                    );
                }
                return decision(
                    Code::Stale,
                    format!(
                        "run {} failed at step {}; earlier records no longer count",
                        record.run.as_deref().unwrap_or("unknown"),
                        record.failed.as_deref().unwrap_or("unknown")
                    ),
                );
            }
            Some(RecordStatus::Passed) => {
                let outcome = evaluate_record(spec, ctx, record);
                if ctx.explain {
                    explain_counts(record, &outcome);
                }
                let result = outcome.decision;
                if result.skip {
                    match ctx.check.check(spec, record) {
                        Ok(()) => result,
                        Err((code, reason)) => {
                            if code == Code::Unattested
                                && crate::attest::refusal_fix(&reason).is_some()
                            {
                                refusals.insert(reason.clone());
                            }
                            decision(
                                code,
                                format!("{reason}{}", super::spec::MATCHED_INPUTS_DETAIL),
                            )
                        }
                    }
                } else {
                    result
                }
            }
            _ => decision(Code::Incomplete, "record has not passed".into()),
        };
        if ctx.explain && !result.skip {
            eprintln!(
                "stoop: record {}: {}",
                super::output::escape(record.run.as_deref().unwrap_or("unknown")),
                super::output::escape(&result.detail)
            );
            for (step, path, why) in &result.mismatches {
                eprintln!(
                    "stoop: step {step}: {}: {}",
                    super::output::escape(path),
                    super::output::escape(why)
                );
            }
        }
        if result.code == Code::Error {
            return result;
        }
        if result.skip {
            return result;
        }
        if newest.is_none() {
            newest = Some(result);
        }
    }
    newest.expect("nonempty records")
}

/// One record's evaluation: its decision, the counters behind it, and its `--explain` lines.
struct Outcome {
    decision: Decision,
    counts: Evidence,
    notes: Vec<String>,
}

/// Evaluate one record in the mode the context selects. `check` evaluates both ways and fails
/// the record when the two disagree.
fn evaluate_record(spec: &JobSpec, ctx: &mut PlanCtx<'_>, record: &JobRecord) -> Outcome {
    match ctx.prefilter {
        Prefilter::On => run(spec, ctx, record, true),
        Prefilter::Off => run(spec, ctx, record, false),
        Prefilter::Check => {
            let on = run(spec, ctx, record, true);
            let off = run(spec, ctx, record, false);
            let (a, b) = (&on.decision, &off.decision);
            if a.skip != b.skip
                || a.code != b.code
                || a.cause != b.cause
                || a.detail != b.detail
                || a.mismatches != b.mismatches
            {
                let detail = format!(
                    "object-id shortcut disagrees with hashing on record {}: {} vs {}",
                    record.run.as_deref().unwrap_or("unknown"),
                    code_name(&a.code),
                    code_name(&b.code)
                );
                return Outcome {
                    decision: decision(Code::Error, detail),
                    ..on
                };
            }
            on
        }
    }
}

/// Evaluate one record once, with or without blob ids, and count what it read.
fn run(spec: &JobSpec, ctx: &mut PlanCtx<'_>, record: &JobRecord, shortcut: bool) -> Outcome {
    let mut counts = Evidence::new(record);
    let mut notes = Vec::new();
    let before = ctx.tree.blob_reads();
    let mut result = evaluate(
        spec,
        ctx,
        record,
        shortcut,
        &mut counts,
        &mut notes,
        (false, false, None),
    );
    counts.blob_reads = ctx.tree.blob_reads() - before;
    if result.skip {
        counts.record_digest = spec
            .key
            .as_deref()
            .and_then(|key| crate::attest::digest(key, record).ok());
        counts.proofs = record.steps.iter().map(|step| step.proof.clone()).collect();
        result.evidence = Some(counts.clone());
    }
    Outcome {
        decision: result,
        counts,
        notes,
    }
}

fn code_name(code: &impl serde::Serialize) -> String {
    match serde_json::to_value(code) {
        Ok(serde_json::Value::String(name)) => name,
        _ => "proof refused".into(),
    }
}

/// The `--explain` lines for one evaluated record: its counters, why blob ids were not used,
/// and each comparison they decided.
fn explain_counts(record: &JobRecord, outcome: &Outcome) {
    let c = &outcome.counts;
    let run = super::output::escape(record.run.as_deref().unwrap_or("unknown"));
    eprintln!(
        "stoop: record {run}: {} inputs, {} priors: {} by object id, {} hashed ({} blob reads), {} from earlier steps",
        c.inputs, c.priors, c.by_oid, c.hashed, c.blob_reads, c.overlay
    );
    if !c.declined.is_empty() {
        let reasons: Vec<String> = c
            .declined
            .iter()
            .map(|(reason, n)| format!("{reason} {n}"))
            .collect();
        eprintln!(
            "stoop: record {run}: blob ids not used: {}",
            reasons.join(", ")
        );
    }
    for note in &outcome.notes {
        eprintln!("stoop: {}", super::output::escape(note));
    }
}

/// The Actions path matched each step to its job evidence. Keep the normal
/// proof, input and output checks. Journal planning still refuses commands
/// that would need log replay.
#[cfg(unix)]
pub(crate) fn with_verified_job(
    spec: &JobSpec,
    ctx: &mut PlanCtx<'_>,
    job: &crate::ci::plan::VerifiedJob,
) -> Decision {
    let record = job.record();
    let mut evidence = Evidence::new(record);
    evaluate(
        spec,
        ctx,
        record,
        true,
        &mut evidence,
        &mut Vec::new(),
        (true, job.restore_safe, job.recorded_on.as_ref()),
    )
}

/// Compare protected inputs without including their paths in planner diagnostics.
fn compare_protected(
    tree: &mut VirtualTree<'_>,
    input: &Input,
    salt: Option<&[u8]>,
    step: usize,
    enabled: bool,
    windows: bool,
) -> Option<Decision> {
    protected_cause(input)?;
    let refuse = |cause| {
        decision(
            Code::Unplannable,
            format!("step {step}: a protected input needs a checkout comparison"),
        )
        .with_cause(cause, step, None)
    };
    if !enabled {
        return Some(refuse(Cause::ProtectedDisabled));
    }
    if !valid_path(&input.path) || input.path == "." {
        return Some(refuse(Cause::ProtectedInvalidPath));
    }
    if tree.overlay_affects(&input.path) {
        return Some(refuse(Cause::ProtectedOverlay));
    }
    if input
        .path
        .match_indices('/')
        .any(|(i, _)| matches!(tree.tree.entry(&input.path[..i]), Some(Entry::Gitlink)))
    {
        return Some(refuse(Cause::ProtectedGitlink));
    }
    // A directory an install made, such as an SDK's `lib/credentials`, holds only its
    // permission bits and is not in the tree. It is taken on trust like every other
    // untracked path: the lockfile that installs it is compared.
    if crate::input::protected_dir_mode(&input.id).is_some()
        && input.path.split('/').any(|part| part == "node_modules")
        && crate::input::protected_dir_allowed(&input.path)
        && tree.tree.entry(&input.path).is_none()
    {
        return None;
    }
    // A certificate or key a package ships is installed, not committed. Where the
    // environment binds the lockfile that installs it, it is taken on trust, as
    // every other installed file is.
    if tree.tree.installs_bound()
        && (input.id.starts_with("pf:") || input.id.starts_with("px:"))
        && crate::capture_guard::installed_key_material(&input.path)
        && tree.tree.entry(&input.path).is_none()
    {
        return None;
    }
    let changed = |cause| {
        decision(
            Code::InputChanged,
            format!("step {step}: a protected input changed"),
        )
        .with_cause(cause, step, None)
    };
    if input.id == "n" {
        return match tree.state(&input.path) {
            Ok(State::Absent) if tree.absent_from_tree(&input.path) => {
                let mut path = tree.tree.root().to_path_buf();
                let mut parts = input.path.split('/').peekable();
                loop {
                    let Some(part) = parts.next() else {
                        break Some(refuse(Cause::ProtectedAbsenceUncertain));
                    };
                    path.push(part);
                    match std::fs::symlink_metadata(&path) {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => break None,
                        Ok(meta) if parts.peek().is_some() && meta.is_dir() => {}
                        _ => break Some(refuse(Cause::ProtectedAbsenceUncertain)),
                    }
                }
            }
            Ok(State::Absent) | Err(_) => Some(refuse(Cause::ProtectedAbsenceUncertain)),
            Ok(_) => Some(changed(Cause::InputAppeared)),
        };
    }
    if windows {
        return Some(refuse(Cause::ProtectedWindows));
    }
    if !crate::input::protected_id(&input.id) {
        return Some(refuse(Cause::ProtectedLegacy));
    }
    let Some(Entry::Blob { oid, exec }) = tree.tree.entry(&input.path).cloned() else {
        return Some(refuse(Cause::ProtectedUntracked));
    };
    if !matches!(
        tree.state(&input.path),
        Ok(State::File(Identity::Object(_, _)))
    ) {
        return Some(refuse(Cause::ProtectedState));
    }
    if !matches!(tree.tree.conversion(&input.path), Ok(None)) {
        return Some(refuse(Cause::ProtectedConversion));
    }
    let raw = match tree.tree.file_id(&oid, exec) {
        Ok(raw) => raw,
        Err(_) => return Some(refuse(Cause::ProtectedRead)),
    };
    let Some((kind, hash)) = raw.split_once(':') else {
        return Some(refuse(Cause::ProtectedRead));
    };
    let digest = if let Some(salt) = salt {
        let key = blake3::derive_key("stoop protected input v1", salt);
        let mut hasher = blake3::Hasher::new_keyed(&key);
        hasher
            .update(input.path.as_bytes())
            .update(&[0])
            .update(hash.as_bytes());
        hasher.finalize().to_hex().to_string()
    } else {
        hash.to_owned()
    };
    if input.id == format!("p{kind}:{digest}") {
        None
    } else {
        Some(changed(Cause::InputContent))
    }
}

fn protected_cause(input: &Input) -> Option<Cause> {
    if !crate::input::protected_id(&input.id) && !crate::capture_guard::protected_input(&input.path)
    {
        return None;
    }
    Some(match input.id.as_str() {
        "n" | "a" => Cause::ProtectedAbsence,
        _ => Cause::ProtectedFingerprint,
    })
}

/// Whether every captured root is a tool's own cache inside an installed package tree.
fn only_tool_caches(restore: &crate::outputs::Restore) -> bool {
    !restore.roots.is_empty() && restore.roots.iter().all(|root| in_tool_cache(root))
}

/// Whether `path` is, or is inside, a tool's own cache in an installed package tree.
/// Nothing reads what a job that never starts would have left there.
fn in_tool_cache(path: &str) -> bool {
    let mut parts = path.split('/').skip_while(|part| *part != "node_modules");
    parts.next().is_some()
        && matches!(
            parts.next(),
            Some(".cache" | ".vite" | ".vite-temp" | ".vitest")
        )
}

/// Whether a recorder's reason only concerns directories moved or removed within tool
/// caches, such as a test runner swapping in the dependencies it rebuilt.
fn about_tool_caches(reason: &str) -> bool {
    if let Some(moved) = reason.strip_prefix("it renamed the directory ") {
        // A path holding " to " would split in the wrong place.
        return moved
            .split_once(" to ")
            .filter(|_| moved.matches(" to ").count() == 1)
            .is_some_and(|(from, to)| in_tool_cache(from) && in_tool_cache(to));
    }
    reason
        .strip_prefix("it removed the non-empty directory ")
        .is_some_and(in_tool_cache)
}

/// Whether a verified proof names a protected prior or input that needs a checkout comparison.
#[cfg(unix)]
pub(crate) fn needs_checkout(proof: &Proof, step: usize) -> Option<Decision> {
    if proof
        .priors
        .iter()
        .flatten()
        .any(|prior| protected_cause(prior).is_some())
    {
        return Some(
            decision(
                Code::Unplannable,
                format!("step {step}: a protected prior needs a checkout comparison"),
            )
            .with_cause(Cause::ProtectedPrior, step, None),
        );
    }
    proof.inputs.iter().find_map(protected_cause).map(|cause| {
        decision(
            Code::Unplannable,
            format!("step {step}: a protected input needs a checkout comparison"),
        )
        .with_cause(cause, step, None)
    })
}

fn evaluate(
    spec: &JobSpec,
    ctx: &mut PlanCtx<'_>,
    record: &JobRecord,
    shortcut: bool,
    evidence: &mut Evidence,
    notes: &mut Vec<String>,
    (verified_job, restore_safe, recorded_on): (bool, bool, Option<&(String, String)>),
) -> Decision {
    if record
        .event_path
        .as_deref()
        .is_none_or(|path| !Path::new(path).is_absolute())
    {
        return decision(
            Code::Incomplete,
            "record has no absolute event payload path".into(),
        );
    }
    let steps: Vec<_> = spec
        .steps
        .iter()
        .filter_map(|s| match s {
            StepSpec::Traced {
                index,
                key,
                max_age,
                ignore,
            } => Some((*index, key, *max_age, ignore)),
            _ => None,
        })
        .collect();
    if !steps_match(
        steps.iter().map(|(_, key, _, _)| key.as_str()),
        &record.steps,
    ) {
        return decision(
            Code::Incomplete,
            "record does not match traced steps".into(),
        );
    }
    let mut proofs: Vec<Proof> = Vec::new();
    for ((index, key, age, _), saved) in steps.iter().zip(&record.steps) {
        let mut loaded = ctx.proofs.load(key);
        let Some(proof_index) = loaded.iter().position(|p| p.digest() == saved.proof) else {
            if loaded.iter().any(|p| p.provenance.is_none()) {
                return decision(
                    Code::ProofPlatform,
                    format!("step {index}: proof lacks provenance"),
                );
            }
            return decision(Code::ProofMissing, format!("step {index}: proof missing"));
        };
        let proof = &loaded[proof_index];
        if let Err(reason) = proof_platform(proof, spec, record, recorded_on) {
            return decision(Code::ProofPlatform, format!("step {index}: {reason}"));
        }
        if proof.ignore.is_none() || proof.allow_network.is_none() {
            return decision(Code::OldProof, format!("step {index}: old proof"));
        }
        if ctx.max_age == 0 {
            return decision(Code::Error, "plan maximum age must be positive".into());
        }
        let max_age = age
            .filter(|a| *a != 0)
            .unwrap_or(ctx.max_age)
            .min(ctx.max_age);
        if ctx.now.saturating_sub(proof.created) > max_age {
            return decision(Code::Expired, format!("step {index}: proof expired"));
        }
        if proof.created > ctx.now.saturating_add(300) {
            return decision(
                Code::Expired,
                format!("step {index}: proof is from the future"),
            );
        }
        if !proof.probes.is_empty() {
            return decision(
                Code::Probe,
                format!("step {index}: probe cannot be evaluated"),
            );
        }
        proofs.push(loaded.swap_remove(proof_index));
    }
    evidence.steps = steps.len();
    let mut assumed_env = BTreeSet::new();
    let explain = ctx.explain;
    let protected_salt = ctx.salt.clone();
    let protected_from_git = ctx.protected_from_git;
    let mut tree = VirtualTree {
        tree: ctx.tree,
        overlay: BTreeMap::new(),
        erased: BTreeSet::new(),
        ignore: None,
    };
    let ignore_text = match tree.tree.entry(".stoopignore").cloned() {
        None => None,
        Some(Entry::Blob { oid, .. }) => {
            match tree.tree.conversion_local(".stoopignore") {
                Ok(Some(reason)) => {
                    return decision(
                        Code::Unplannable,
                        format!("checkout converts .stoopignore ({reason})"),
                    );
                }
                Ok(None) => {}
                Err(error) => {
                    return decision(
                        Code::Unplannable,
                        format!("cannot read attributes for .stoopignore: {}", error.0),
                    );
                }
            }
            let bytes = match tree.tree.blob_bounded(&oid, crate::ignore::FILE_LIMIT) {
                Ok(bytes) => bytes,
                Err(error) => {
                    return decision(
                        Code::Unplannable,
                        format!("cannot read .stoopignore: {}", error.0),
                    );
                }
            };
            match String::from_utf8(bytes) {
                Ok(text) => Some(text),
                Err(_) => return decision(Code::Unplannable, ".stoopignore is not UTF-8".into()),
            }
        }
        Some(_) => {
            return decision(
                Code::Unplannable,
                ".stoopignore is not a regular file".into(),
            )
        }
    };
    for ((index, _, _, flags), proof) in steps.iter().zip(&proofs) {
        if tree.overlay_affects(".stoopignore") || tree.erased_at(".stoopignore") {
            return decision(
                Code::Unplannable,
                format!("step {index}: an earlier step changes .stoopignore"),
            );
        }
        let step_ignore = crate::ignore::Ignore::from_text(ignore_text.as_deref(), flags, &[]);
        let patterns = step_ignore.patterns();
        tree.ignore = Some(step_ignore);
        if proof.ignore.as_ref().is_none_or(|saved| {
            saved.iter().collect::<BTreeSet<_>>() != patterns.iter().collect::<BTreeSet<_>>()
        }) {
            return decision(
                Code::RulesChanged,
                format!("step {index}: ignore rules changed"),
            );
        }
        // Caches a test runner leaves behind have no reader in a job that never starts.
        let restore_safe = restore_safe || proof.restore.as_ref().is_some_and(only_tool_caches);
        let output_paths: BTreeSet<&str> =
            proof.outputs.iter().map(|out| out.path.as_str()).collect();
        let mut pair_priors: BTreeMap<&str, Option<&Input>> = BTreeMap::new();
        if let Some(priors) = &proof.priors {
            for prior in priors {
                // A Git tree says nothing about the previous contents of a
                // protected checkout file. This also covers legacy Git markers.
                if protected_cause(prior).is_some() {
                    return decision(
                        Code::Unplannable,
                        format!("step {index}: a protected prior needs a checkout comparison"),
                    )
                    .with_cause(Cause::ProtectedPrior, *index, None);
                }
                if output_paths.contains(prior.path.as_str()) {
                    match pair_priors.entry(prior.path.as_str()) {
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            entry.insert(Some(prior));
                        }
                        std::collections::btree_map::Entry::Occupied(mut entry) => {
                            entry.insert(None);
                        }
                    }
                }
            }
        }
        macro_rules! stop {
            ($result:expr) => {
                return $result
            };
        }
        for input in &proof.inputs {
            if protected_cause(input).is_some() {
                if let Some(result) = compare_protected(
                    &mut tree,
                    input,
                    protected_salt.as_deref(),
                    *index,
                    protected_from_git,
                    proof
                        .provenance
                        .as_ref()
                        .is_none_or(|p| p.os.eq_ignore_ascii_case("windows")),
                ) {
                    stop!(result);
                }
                evidence.inputs += 1;
                continue;
            }
            if input.path.contains('\u{fffd}')
                || input.path.chars().any(char::is_control)
                || !(input.id == "a"
                    || input.id == "d"
                    || input.id.starts_with("dl:")
                    || input.id.starts_with("l:")
                    || input.id.starts_with("f:")
                    || input.id.starts_with("x:")
                    || crate::input::is_presence(&input.id))
                || (crate::input::is_presence(&input.id)
                    && (input.oid.is_some() || input.oid_basis.is_some()))
            {
                stop!(decision(
                    Code::Unplannable,
                    format!("step {index}: unsupported input {}", input.path),
                )
                .with_cause(Cause::UnsupportedInput, *index, None));
            }
            evidence.inputs += 1;
            if Path::new(&input.path).is_absolute() {
                if record.event_path.as_deref() == Some(&input.path)
                    || ctx.event_path.as_deref() == Some(&input.path)
                {
                    if ctx.event.as_deref() != Some(input.id.as_str()) {
                        stop!(decision(
                            Code::InputChanged,
                            format!("step {index}: event payload changed"),
                        )
                        .with_cause(Cause::EventPayload, *index, None));
                    }
                } else {
                    evidence.assumed_outside += 1;
                }
                continue;
            }
            let exact_pair = pair_priors
                .get(input.path.as_str())
                .and_then(|prior| *prior)
                .is_some_and(|prior| prior == input)
                && valid_path(&input.path)
                && input.path != "."
                && input
                    .id
                    .strip_prefix("f:")
                    .or_else(|| input.id.strip_prefix("x:"))
                    .is_some_and(|hash| lower_hex(hash, 64));
            if exact_pair {
                // The prior loop sees the same virtual tree before this step's outputs apply.
                continue;
            }
            let answer = match tree.compare(input, shortcut) {
                Ok(answer) => answer,
                Err(err) => {
                    stop!(decision(
                        if err.starts_with("git:") {
                            Code::Error
                        } else {
                            Code::Unplannable
                        },
                        format!("step {index}: {}: {err}", input.path),
                    ));
                }
            };
            if tree.overlay_affects(&input.path) {
                evidence.overlay += 1;
            } else {
                count(evidence, notes, explain, *index, &input.path, &answer);
            }
            let actual = answer.id.as_str();
            if actual != input.id {
                let (cause, why) = if actual == "a" {
                    (Cause::InputRemoved, "removed")
                } else if input.id == "a" {
                    (Cause::InputAppeared, "appeared")
                } else {
                    (Cause::InputContent, "changed")
                };
                stop!(decision(
                    Code::InputChanged,
                    format!(
                        "step {index}: {} {why}; setup or cache files need .stoopignore",
                        input.path
                    ),
                )
                .mismatch(cause, *index, input.path.clone(), why.into()));
            }
        }
        // The recorder left these names out, so the planner checks no value for them. A name in
        // both lists would be counted and excluded at once, which no recorder writes.
        if let Some(name) = proof
            .env_excluded
            .iter()
            .find(|name| proof.env.contains_key(*name))
        {
            stop!(decision(
                Code::Unplannable,
                format!("step {index}: {name} is both counted and excluded in its proof"),
            ));
        }
        // Marker-gated names outside the verified GitHub set are assumed whether they were
        // counted or excluded. Learned exclusions and verified names still cannot be replayed.
        for name in &proof.env_excluded {
            if proof
                .env_learned
                .as_ref()
                .is_some_and(|learned| learned.contains(name))
            {
                stop!(decision(
                    Code::Unplannable,
                    format!("step {index}: {name} was learned, so the planner cannot check its exclusion"),
                ));
            }
            if crate::volatile::curated_reason(name, &BTreeSet::new()).is_none() {
                let marker_gated =
                    crate::volatile::curated_reason(name, &crate::volatile::all_markers())
                        .is_some();
                if marker_gated && !known_github(name) && proof.env_learned.is_some() {
                    assumed_env.insert(name.clone());
                    continue;
                }
                let detail = if marker_gated {
                    format!(
                        "step {index}: {name} is excluded only where its provider marker is set, which the planner cannot check"
                    )
                } else {
                    format!(
                        "step {index}: {name} was learned, so the planner cannot check its exclusion"
                    )
                };
                stop!(decision(Code::Unplannable, detail));
            }
        }
        if proof
            .env_relevance
            .as_ref()
            .is_some_and(|relevance| !relevance.mention_ignore.is_empty())
        {
            stop!(decision(
                Code::Unplannable,
                format!(
                    "step {index}: its environment scan skipped files by --env-mention-ignore, which the planner cannot check"
                ),
            ));
        }
        if let Some(name) = proof.env_relevance.as_ref().and_then(|relevance| {
            relevance
                .reasons
                .keys()
                .find(|name| !proof.env.contains_key(*name))
        }) {
            stop!(decision(
                Code::Unplannable,
                format!("step {index}: {name} is relevant but its recorded value is unavailable"),
            ));
        }
        for (name, hash) in &proof.env {
            if known_github(name) {
                let value = if name == "GITHUB_JOB" {
                    Some(spec.job.as_str())
                } else {
                    ctx.github_vars.get(name).map(String::as_str)
                };
                let matches = match value {
                    None => hash == crate::run::ENV_UNSET,
                    Some(value) => {
                        hash != crate::run::ENV_UNSET
                            && &crate::run::env_hash(name, value, ctx.salt.as_deref()) == hash
                    }
                };
                if !matches {
                    stop!(decision(
                        Code::EnvChanged,
                        format!("step {index}: {name} changed or unavailable"),
                    )
                    .with_cause(Cause::GithubVariable, *index, None));
                }
            } else {
                assumed_env.insert(name.clone());
            }
        }
        if !restore_safe && proof.restore.is_some() {
            stop!(decision(
                Code::Unplannable,
                format!("step {index}: its outputs are restored on a skip, which a planned job skip cannot do")
            ));
        }
        // A skipped step replays its log; a planned job skip starts no step, so it cannot. A command
        // that printed nothing has no log object and replays nothing.
        if !verified_job && proof.log.as_ref().is_some_and(|log| log.object.is_some()) {
            stop!(decision(
                Code::Unplannable,
                format!("step {index}: {}", crate::log::LOG_UNPLANNABLE)
            ));
        }
        if let Some(reason) = proof.unplannable.iter().find(|reason| {
            (!verified_job || reason.as_str() != crate::log::LOG_UNPLANNABLE)
                && (!restore_safe || reason.as_str() != crate::run::RESTORE_UNPLANNABLE)
                && !about_tool_caches(reason)
        }) {
            stop!(decision(
                Code::Unplannable,
                format!("step {index}: {reason}")
            ));
        }
        if proof.priors.is_none() && (!proof.outputs.is_empty() || !proof.removed.is_empty()) {
            let path = proof
                .outputs
                .first()
                .map(|p| p.path.as_str())
                .or_else(|| proof.removed.first().map(String::as_str))
                .unwrap();
            stop!(decision(
                Code::Unplannable,
                format!("recorded without prior states, and it wrote {path}"),
            ));
        }
        for out in &proof.outputs {
            if !valid_path(&out.path)
                || out.path == "."
                || !(out.id == "d"
                    || out.id.starts_with("f:")
                    || out.id.starts_with("x:")
                    || out.id.starts_with("l:")
                    || out.id.starts_with("dl:"))
            {
                stop!(decision(
                    Code::Unplannable,
                    format!("step {index}: invalid output {}", out.path),
                ));
            }
        }
        for path in &proof.removed {
            if !valid_path(path) || path == "." {
                stop!(decision(
                    Code::Unplannable,
                    format!("step {index}: invalid removal {path}"),
                ));
            }
        }
        if let Some(priors) = &proof.priors {
            let prior_paths: BTreeSet<&str> = priors.iter().map(|p| p.path.as_str()).collect();
            let changed_paths: BTreeSet<&str> = proof
                .outputs
                .iter()
                .map(|p| p.path.as_str())
                .chain(proof.removed.iter().map(String::as_str))
                .collect();
            for path in proof
                .outputs
                .iter()
                .map(|i| &i.path)
                .chain(proof.removed.iter())
            {
                if !prior_paths.contains(path.as_str()) {
                    stop!(decision(
                        Code::Unplannable,
                        format!("output {path} has no prior state"),
                    ));
                }
            }
            // A planner installs nothing, so a tool's cache has no state here to compare.
            for prior in priors {
                if in_tool_cache(&prior.path) && tree.tree.entry(&prior.path).is_none() {
                    continue;
                }
                if prior.id == "a" && changed_paths.contains(prior.path.as_str()) {
                    let parent = prior.path.rsplit_once('/').map_or(".", |(p, _)| p);
                    let parent_named = if output_paths.contains(prior.path.as_str()) {
                        output_paths.contains(parent)
                    } else {
                        prior_paths.contains(parent)
                    };
                    if !parent_named && !matches!(tree.state(parent), Ok(State::Dir)) {
                        let why = format!("parent of {} is not a directory", prior.path);
                        stop!(decision(Code::PriorChanged, why.clone()).mismatch(
                            Cause::PriorParent,
                            *index,
                            prior.path.clone(),
                            why,
                        ));
                    }
                }
                evidence.priors += 1;
                let answer = match tree.compare(prior, shortcut) {
                    Ok(answer) => answer,
                    Err(err) => {
                        stop!(decision(
                            if err.starts_with("git:") {
                                Code::Error
                            } else {
                                Code::Unplannable
                            },
                            err,
                        ));
                    }
                };
                count(evidence, notes, explain, *index, &prior.path, &answer);
                let actual = answer.id.as_str();
                let expected = prior.id.as_str();
                let actual_kind = if actual == "a" {
                    "absent"
                } else if actual == "d" {
                    "dir"
                } else if actual.starts_with("l:") {
                    "link"
                } else {
                    "file"
                };
                let prior_kind = if expected == "a" {
                    "absent"
                } else if expected == "d" {
                    "dir"
                } else if expected.starts_with("l:") {
                    "link"
                } else if expected == "fk"
                    || expected == "xk"
                    || expected.starts_with("f:")
                    || expected.starts_with("x:")
                {
                    "file"
                } else {
                    stop!(decision(
                        Code::Unplannable,
                        format!("invalid prior {}", prior.path)
                    ));
                };
                let exec = |id: &str| id == "xk" || id.starts_with("x:");
                let mismatch = if actual_kind != prior_kind {
                    Some((
                        Cause::PriorKind,
                        format!("prior {prior_kind} now {actual_kind}"),
                    ))
                } else if prior_kind == "link" && actual != expected {
                    Some((Cause::PriorLinkTarget, "prior link target changed".into()))
                } else if prior_kind == "file" && exec(actual) != exec(expected) {
                    Some((Cause::PriorExecBit, "prior exec bit changed".into()))
                } else if prior_kind == "file"
                    && expected != "fk"
                    && expected != "xk"
                    && actual != expected
                {
                    Some((Cause::PriorContent, "prior content changed".into()))
                } else {
                    None
                };
                if let Some((cause, why)) = mismatch {
                    stop!(
                        decision(Code::PriorChanged, format!("{}: {why}", prior.path)).mismatch(
                            cause,
                            *index,
                            prior.path.clone(),
                            why
                        )
                    );
                }
                if expected == "d" {
                    if tree.tree.has_non_utf8_below(&prior.path) {
                        stop!(decision(
                            Code::Unplannable,
                            format!("{} contains a non-UTF-8 entry", prior.path),
                        ));
                    }
                    let prefix = format!("{}/", prior.path);
                    let mut children = tree.tree.below(&prior.path);
                    children.extend(
                        tree.overlay
                            .range(prefix.clone()..)
                            .take_while(|(p, _)| p.starts_with(&prefix))
                            .map(|(p, _)| p.clone()),
                    );
                    children.sort();
                    children.dedup();
                    for child in children {
                        match tree.state(&child) {
                            Ok(State::Absent) => continue,
                            Ok(_) => {}
                            Err(err) => stop!(decision(Code::Unplannable, err)),
                        }
                        if !prior_paths.contains(child.as_str()) {
                            let why = "entry the run never saw".to_string();
                            stop!(decision(Code::PriorChanged, format!("{child}: {why}"))
                                .mismatch(Cause::PriorUnseen, *index, child, why));
                        }
                    }
                }
            }
        }
        for out in &proof.outputs {
            if out.id != "d" && !out.id.starts_with("dl:") {
                tree.erased.insert(out.path.clone());
                tree.remove_descendants(&out.path);
            }
            tree.overlay.insert(out.path.clone(), Some(out.id.clone()));
        }
        for path in &proof.removed {
            tree.erased.insert(path.clone());
            tree.remove_descendants(path);
            tree.overlay.insert(path.clone(), None);
        }
    }
    evidence.assumed_env = assumed_env.into_iter().collect();
    Decision {
        skip: true,
        code: Code::Proved,
        cause: None,
        detail:
            "repository inputs match; outside inputs, environment, network and time are assumed"
                .into(),
        evidence: None,
        mismatches: Vec::new(),
        refusals: Vec::new(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::input::Input;
    use crate::job::{StepHow, StepRecord};
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn git(root: &Path, args: &[&str]) {
        let output = Command::new("git")
            .current_dir(root)
            .env("HOME", root)
            .env("XDG_CONFIG_HOME", root.join(".git/stoop-test-home"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    struct Accept;
    impl RecordCheck for Accept {
        fn check(&self, _: &JobSpec, _: &JobRecord) -> Result<(), (Code, String)> {
            Ok(())
        }
    }
    struct Trusted;
    impl RecordCheck for Trusted {
        fn check(&self, _: &JobSpec, r: &JobRecord) -> Result<(), (Code, String)> {
            if r.attest.as_deref() == Some("trusted") {
                Ok(())
            } else {
                Err((Code::Unattested, "untrusted".into()))
            }
        }
    }
    struct Fixture {
        root: std::path::PathBuf,
        tree: GitTree,
        proofs: Store,
        jobs: JobStore,
        spec: JobSpec,
    }
    impl Fixture {
        fn new() -> Self {
            Self::new_with(&["init", "-q"])
        }
        fn new_with(init: &[&str]) -> Self {
            let root = std::env::temp_dir().join(format!(
                "stoop-plan-test-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(root.join("dir")).unwrap();
            fs::write(root.join("dir/a"), b"tracked").unwrap();
            for args in [
                init,
                &["add", "."][..],
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-qm",
                    "init",
                ][..],
            ] {
                git(&root, args);
            }
            let tree = GitTree::load(&root, "HEAD").unwrap();
            let proofs = Store::new(root.join("store"));
            let jobs = JobStore::new(root.join("store"));
            let spec = JobSpec {
                workflow: "ci".into(),
                path: "ci.yml".into(),
                job: "test".into(),
                leg: None,
                key: Some("job-test".into()),
                runs_on: serde_json::json!("ubuntu-latest"),
                needs: vec![],
                if_text: None,
                steps: vec![],
                blocked: None,
                actions: vec![],
                images: vec![],
            };
            Self {
                root,
                tree,
                proofs,
                jobs,
                spec,
            }
        }
        fn install(&mut self, proofs: Vec<Proof>) {
            let mut records = vec![];
            let listed = Command::new("git")
                .current_dir(&self.root)
                .env("HOME", &self.root)
                .env("XDG_CONFIG_HOME", self.root.join(".git/stoop-test-home"))
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(["ls-tree", "-r", "-t", "-z", "HEAD"])
                .output()
                .unwrap();
            assert!(listed.status.success());
            let mut states: BTreeMap<String, String> = BTreeMap::new();
            for entry in listed.stdout.split(|b| *b == 0).filter(|b| !b.is_empty()) {
                let Some(tab) = entry.iter().position(|b| *b == b'\t') else {
                    continue;
                };
                let Ok(path) = std::str::from_utf8(&entry[tab + 1..]) else {
                    continue;
                };
                let id = match &entry[..6] {
                    b"040000" => "d",
                    b"100755" => "xk",
                    b"100644" => "fk",
                    _ => "l:unknown",
                };
                states.insert(path.into(), id.into());
            }
            for (index, mut proof) in proofs.into_iter().enumerate() {
                if proof.priors.as_ref().is_some_and(Vec::is_empty) {
                    let paths: Vec<String> = proof
                        .outputs
                        .iter()
                        .map(|o| o.path.clone())
                        .chain(proof.removed.iter().cloned())
                        .collect();
                    let mut priors = Vec::new();
                    for path in paths {
                        let id = states.get(&path).cloned().unwrap_or_else(|| "a".into());
                        if id == "d" {
                            let prefix = format!("{path}/");
                            for (child, child_id) in states
                                .range(prefix.clone()..)
                                .take_while(|(p, _)| p.starts_with(&prefix))
                            {
                                priors.push(input(child, child_id));
                            }
                        }
                        priors.push(input(&path, &id));
                    }
                    proof.priors = Some(priors);
                }
                for out in &proof.outputs {
                    if out.id != "d" {
                        let pre = format!("{}/", out.path);
                        states.retain(|p, _| !p.starts_with(&pre));
                    }
                    states.insert(out.path.clone(), out.id.clone());
                }
                for path in &proof.removed {
                    let pre = format!("{path}/");
                    states.retain(|p, _| p != path && !p.starts_with(&pre));
                }
                let key = format!("sh-{index}");
                self.spec.steps.push(StepSpec::Traced {
                    index: index + 1,
                    key: key.clone(),
                    max_age: None,
                    ignore: vec![],
                });
                records.push(StepRecord {
                    key: key.clone(),
                    proof: proof.digest(),
                    how: StepHow::Ran,
                });
                self.proofs.save(&key, proof).unwrap();
            }
            self.jobs
                .save(
                    "job-test",
                    JobRecord {
                        created: 100,
                        started: 100,
                        status: Some(RecordStatus::Passed),
                        failed: None,
                        actions: BTreeMap::new(),
                        commit: None,
                        host: BTreeMap::new(),
                        event_path: Some("/tmp/event.json".into()),
                        run: Some("1/1".into()),
                        steps: records,
                        attest: None,
                        workflow_ref: None,
                        job_workflow_ref: None,
                    },
                )
                .unwrap();
        }
        fn decide(&mut self, vars: BTreeMap<String, String>) -> Decision {
            self.decide_protected(vars, false)
        }
        fn decide_protected(&mut self, vars: BTreeMap<String, String>, enabled: bool) -> Decision {
            decide(
                &self.spec,
                &mut PlanCtx {
                    tree: &mut self.tree,
                    proofs: &self.proofs,
                    jobs: &self.jobs,
                    now: 100,
                    max_age: 50,
                    github_vars: vars,
                    check: &Accept,
                    salt: None,
                    event_path: None,
                    event: None,
                    explain: false,
                    prefilter: Prefilter::On,
                    protected_from_git: enabled,
                },
            )
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
    fn file_id(bytes: &[u8]) -> String {
        format!("f:{}", blake3::hash(bytes).to_hex())
    }
    fn input(path: &str, id: &str) -> Input {
        Input {
            path: path.into(),
            id: id.into(),
            oid: None,
            oid_basis: None,
        }
    }
    fn proof(inputs: Vec<Input>) -> Proof {
        Proof {
            created: 90,
            duration_ms: None,
            argv: vec![],
            cwd: Some(String::new()),
            scope: None,
            shell_identity: None,
            command_identity: None,
            actions_source: None,
            provenance: Some(crate::trace::Provenance {
                os: "linux".into(),
                arch: "x86_64".into(),
                tracer: "overlay-nfs".into(),
                version: MIN_PLANNABLE_OVERLAY_VERSION,
                contract: Some(2),
            }),
            env: BTreeMap::new(),
            inputs,
            collapsed_protected_read: false,
            outputs: vec![],
            removed: vec![],
            ignore: Some(crate::ignore::Ignore::new(&[], None, &[]).patterns()),
            allow_network: Some(false),
            view: None,
            priors: Some(vec![]),
            unplannable: vec![],
            probes: BTreeMap::new(),
            env_excluded: vec![],
            restore: None,
            log: None,
            env_learned: Some(vec![]),
            env_relevance: Some(crate::env_relevance::EnvRelevance {
                hook_floor: Some(BTreeSet::new()),
                hook_enumeration_floor: Some(false),
                ..Default::default()
            }),
        }
    }

    fn overlay_proof(inputs: Vec<Input>) -> Proof {
        let mut p = proof(inputs);
        let provenance = p.provenance.as_mut().unwrap();
        provenance.tracer = "overlay-nfs".into();
        provenance.version = 2;
        provenance.contract = Some(2);
        p.allow_network = Some(true);
        p.view = Some("f".repeat(64));
        p
    }

    #[test]
    fn presence_plan_accepts_same_mode_tree_edits() {
        let mut f = Fixture::new();
        f.install(vec![overlay_proof(vec![input("dir/a", "fp")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        fs::write(f.root.join("dir/a"), b"new contents").unwrap();
        commit_paths(&mut f, &["dir/a"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);

        fs::write(f.root.join("dir/a"), b"").unwrap();
        commit_paths(&mut f, &["dir/a"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);

        // A legacy output-prior kind does not constitute an input proof.
        let mut other = Fixture::new();
        other.install(vec![overlay_proof(vec![input("dir/a", "fk")])]);
        assert_eq!(other.decide(BTreeMap::new()).code, Code::Unplannable);
    }

    #[test]
    fn presence_comparison_checks_tree_content_and_projected_writes() {
        let mut f = Fixture::new();
        let expected = input("dir/a", "fp");
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::new(),
            erased: BTreeSet::new(),
            ignore: None,
        };
        for (projected, matches) in [
            (Some(file_id(b"tracked")), true),
            (Some(file_id(b"changed")), false),
            (None, false),
        ] {
            tree.overlay.insert("dir/a".into(), projected);
            assert_eq!(tree.compare(&expected, false).unwrap().id == "fp", matches);
        }
        fs::write(f.root.join("dir/a"), b"").unwrap();
        commit_paths(&mut f, &["dir/a"]);
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::from([("dir/a".into(), Some(file_id(b"")))]),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert_eq!(tree.compare(&expected, false).unwrap().id, file_id(b""));
    }

    #[test]
    fn presence_comparison_requires_same_mode_and_safe_conversion() {
        use std::os::unix::fs::PermissionsExt;

        let mut f = Fixture::new();
        fs::set_permissions(f.root.join("dir/a"), fs::Permissions::from_mode(0o755)).unwrap();
        commit_paths(&mut f, &["dir/a"]);
        let expected = input("dir/a", "xp");
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::new(),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert_eq!(tree.compare(&expected, false).unwrap().id, "xp");
        assert_ne!(tree.compare(&input("dir/a", "fp"), false).unwrap().id, "fp");
        tree.overlay
            .insert("dir/a".into(), Some(file_id(b"tracked")));
        assert_ne!(tree.compare(&expected, false).unwrap().id, "xp");

        fs::write(f.root.join(".gitattributes"), "dir/a eol=crlf\n").unwrap();
        commit_paths(&mut f, &[".gitattributes"]);
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::new(),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert!(tree.compare(&expected, false).is_err());
    }

    #[test]
    fn overlay_platform_checks_version_contract_and_os() {
        let cases = [
            (2, Some(2), "linux", Code::Proved, ""),
            (3, Some(2), "linux", Code::Proved, ""),
            (
                1,
                Some(2),
                "linux",
                Code::ProofPlatform,
                "recorder too old: re-record",
            ),
            (
                2,
                None,
                "linux",
                Code::ProofPlatform,
                "proof uses an unsupported platform or tracer",
            ),
            (
                2,
                Some(1),
                "linux",
                Code::ProofPlatform,
                "proof uses an unsupported platform or tracer",
            ),
            (
                2,
                Some(2),
                "macos",
                Code::ProofPlatform,
                "proof uses an unsupported platform or tracer",
            ),
        ];
        for (version, contract, os, expected, reason) in cases {
            let mut f = Fixture::new();
            let mut p = overlay_proof(vec![]);
            let provenance = p.provenance.as_mut().unwrap();
            provenance.version = version;
            provenance.contract = contract;
            provenance.os = os.into();
            f.install(vec![p]);
            let result = f.decide(BTreeMap::new());
            assert_eq!(
                result.code, expected,
                "{version} {contract:?} {os}: {}",
                result.detail
            );
            if expected == Code::Proved {
                assert!(result.skip);
                assert_eq!(
                    result.detail,
                    "repository inputs match; outside inputs, environment, network and time are assumed"
                );
            } else {
                assert!(!result.skip);
                assert!(result.detail.contains(reason), "{}", result.detail);
            }
        }
    }

    #[test]
    fn overlay_frontends_and_supported_linux_architectures_are_plannable() {
        for tracer in ["overlay-nfs", "overlay-fuse"] {
            for (arch, label) in [("x86_64", "ubuntu-latest"), ("aarch64", "ubuntu-24.04-arm")] {
                let mut f = Fixture::new();
                f.spec.runs_on = serde_json::json!(label);
                let mut p = overlay_proof(vec![]);
                let provenance = p.provenance.as_mut().unwrap();
                provenance.tracer = tracer.into();
                provenance.arch = arch.into();
                f.install(vec![p]);
                let result = f.decide(BTreeMap::new());
                assert_eq!(
                    result.code,
                    Code::Proved,
                    "{tracer} {arch}: {}",
                    result.detail
                );
            }
        }
    }

    #[test]
    fn old_tracer_provenance_is_not_plannable() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        let provenance = p.provenance.as_mut().unwrap();
        provenance.tracer = "ptrace-seccomp".into();
        provenance.version = 15;
        provenance.contract = None;
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::ProofPlatform);
    }

    #[test]
    fn multiple_overlay_proofs_report_network_and_time_assumptions() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![]), overlay_proof(vec![])]);
        let result = f.decide(BTreeMap::new());
        assert_eq!(result.code, Code::Proved);
        assert_eq!(
            result.detail,
            "repository inputs match; outside inputs, environment, network and time are assumed"
        );
    }

    fn assert_cause(d: &Decision, cause: Cause, step: usize, path: Option<&str>) {
        assert!(!d.skip);
        let at = d.cause.as_ref().expect("missing refusal cause");
        assert_eq!(at.cause, cause);
        assert_eq!(at.step, Some(step));
        assert_eq!(at.path.as_deref(), path);
    }

    #[test]
    fn unknown_input_ids_are_unplannable() {
        for marker in ["future:kind", "socket:absent", "socket:root"] {
            let mut f = Fixture::new();
            let mut p = overlay_proof(vec![]);
            f.install(vec![p.clone()]);
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
            p.inputs.push(input("unknown", marker));
            replace_first(&mut f, p);
            let d = f.decide(BTreeMap::new());
            assert_eq!(d.code, Code::Unplannable);
            assert_cause(&d, Cause::UnsupportedInput, 1, None);
            assert_eq!(
                d.safe_reason(Some(b"salt")),
                "unplannable: unsupported-input, step 1"
            );
        }
    }

    #[test]
    fn overlay_cools_unknown_or_legacy_hook_floors() {
        for field in ["names", "enumeration", "legacy"] {
            let mut f = Fixture::new();
            let mut p = overlay_proof(vec![]);
            f.install(vec![p.clone()]);
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
            let relevance = p.env_relevance.as_mut().unwrap();
            match field {
                "names" => relevance.hook_floor = None,
                "enumeration" => relevance.hook_enumeration_floor = None,
                "legacy" => relevance.hook_floor_legacy = true,
                _ => unreachable!(),
            }
            replace_first(&mut f, p);
            assert_eq!(
                f.decide(BTreeMap::new()).code,
                Code::ProofMissing,
                "{field}"
            );
        }
    }

    #[test]
    fn overlay_ignores_hook_floors_from_other_proofs() {
        let mut f = Fixture::new();
        f.install(vec![overlay_proof(vec![])]);
        let mut historical = proof(vec![]);
        historical.created = 95;
        let relevance = historical.env_relevance.as_mut().unwrap();
        relevance.hook_floor = Some(BTreeSet::from(["GITHUB_HEAD_REF".into()]));
        relevance.hook_enumeration_floor = Some(true);
        relevance.full_environment = true;
        relevance
            .reasons
            .insert("GITHUB_HEAD_REF".into(), "hook".into());
        historical
            .env
            .insert("GITHUB_HEAD_REF".into(), crate::run::ENV_UNSET.into());
        f.proofs.save("sh-0", historical).unwrap();
        let result = f.decide(BTreeMap::new());
        assert!(result.skip, "{}", result.detail);
        assert_eq!(result.code, Code::Proved);
    }

    #[test]
    fn a_proof_that_skipped_files_by_mention_ignore_is_not_plannable() {
        let mut f = Fixture::new();
        let mut p = overlay_proof(vec![]);
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        p.env_relevance.as_mut().unwrap().mention_ignore = vec!["docs".into()];
        replace_first(&mut f, p);
        let result = f.decide(BTreeMap::new());
        assert!(!result.skip);
        assert_eq!(result.code, Code::Unplannable);
        assert!(
            result.detail.contains("--env-mention-ignore"),
            "{}",
            result.detail
        );
    }

    #[test]
    fn overlay_requires_an_explicit_network_option() {
        let mut f = Fixture::new();
        let mut p = overlay_proof(vec![]);
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        p.allow_network = None;
        replace_first(&mut f, p);
        let result = f.decide(BTreeMap::new());
        assert!(!result.skip);
        assert_eq!(result.code, Code::OldProof);
    }

    #[test]
    fn overlay_without_blob_id_reads_blob_and_detects_changes() {
        let mut f = Fixture::new();
        let recorded = input("dir/a", &file_id(b"tracked"));
        assert!(recorded.oid.is_none());
        f.install(vec![overlay_proof(vec![recorded])]);
        let matched = f.decide(BTreeMap::new());
        assert!(matched.skip);
        assert_eq!(matched.code, Code::Proved);
        let evidence = matched.evidence.as_ref().unwrap();
        assert_eq!(evidence.hashed, 1);
        assert_eq!(evidence.declined.get("oid-unavailable"), Some(&1));
        assert!(evidence.blob_reads >= 1);

        fs::write(f.root.join("dir/a"), b"changed").unwrap();
        commit_paths(&mut f, &["dir/a"]);
        let changed = f.decide(BTreeMap::new());
        assert!(!changed.skip);
        assert_eq!(changed.code, Code::InputChanged);
    }

    fn commit_paths(f: &mut Fixture, paths: &[&str]) {
        let mut add = vec!["add", "--"];
        add.extend_from_slice(paths);
        git(&f.root, &add);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "target",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
    }

    #[test]
    fn changed_ignore_rules_prevent_skipping_changed_formerly_ignored_input() {
        let mut f = Fixture::new();
        fs::create_dir(f.root.join("fixtures")).unwrap();
        fs::write(f.root.join("fixtures/data"), "old").unwrap();
        fs::write(f.root.join(".stoopignore"), "fixtures\n").unwrap();
        commit_paths(&mut f, &["fixtures", ".stoopignore"]);
        let mut saved = proof(vec![input("dir/a", &file_id(b"tracked"))]);
        saved.ignore =
            Some(crate::ignore::Ignore::from_text(Some("fixtures\n"), &[], &[]).patterns());
        f.install(vec![saved]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);

        fs::write(f.root.join(".stoopignore"), "# no exclusions\n").unwrap();
        fs::write(f.root.join("fixtures/data"), "changed").unwrap();
        commit_paths(&mut f, &["fixtures", ".stoopignore"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::RulesChanged);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_that_read_a_git_ignored_file_is_held_as_absent_from_git() {
        use crate::overlay::Host;
        let mut f = Fixture::new();
        fs::write(f.root.join(".git/info/exclude"), "dir/b\n").unwrap();
        fs::write(f.root.join("dir/b"), b"untracked").unwrap();
        // The host reports physical paths, and macOS /var is /private/var: use the physical root.
        let root = std::fs::canonicalize(&f.root).unwrap();
        let host =
            crate::overlay::host_unix::UnixHost::new(std::slice::from_ref(&root), []).unwrap();
        let (dir, _) = host
            .lookup(host.root(0), std::ffi::OsStr::new("dir"))
            .unwrap();
        let (file, _) = host.lookup(dir, std::ffi::OsStr::new("b")).unwrap();
        host.read(file, 0, &mut [0u8; 16]).unwrap();
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let recorded = crate::run::assemble(&root, &root, &host.finish(), &ignore).unwrap();
        let held = recorded.inputs.iter().find(|input| input.path == "dir/b");
        assert_eq!(held.map(|input| input.id.as_str()), Some("a"));
        f.install(vec![proof(recorded.inputs)]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        fs::write(f.root.join("dir/b"), b"changed").unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        git(&f.root, &["add", "-f", "dir/b"]);
        commit_paths(&mut f, &["dir/b"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }

    #[test]
    fn a_git_tree_alone_cannot_prove_checkout_specific_protected_inputs() {
        let mut f = Fixture::new();
        let path = ".env.local";
        fs::write(f.root.join(path), b"tracked").unwrap();
        git(&f.root, &["add", "-f", path]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "add",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let id = format!("p{}", file_id(b"tracked"));
        f.install(vec![proof(vec![input(path, &id)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        assert_eq!(f.decide_protected(BTreeMap::new(), true).code, Code::Proved);

        fs::write(f.root.join(path), b"changed").unwrap();
        git(&f.root, &["add", "-f", path]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "change",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let result = f.decide_protected(BTreeMap::new(), true);
        assert_eq!(result.code, Code::InputChanged);
        assert_cause(&result, Cause::InputContent, 1, None);
        assert!(!result.detail.contains(path));
    }

    #[test]
    fn an_installed_packages_protected_directory_needs_no_runner() {
        let installed = "node_modules/sdk/lib/credentials";
        for (path, id, code) in [
            (installed, "pd:0755", Code::Proved),
            // A file, a directory outside an install and a secret directory still need one.
            (installed, "d", Code::Unplannable),
            ("lib/credentials", "pd:0755", Code::Unplannable),
            ("node_modules/sdk/.ssh", "pd:0700", Code::Unplannable),
        ] {
            let mut f = Fixture::new();
            f.install(vec![proof(vec![input(path, id)])]);
            assert_eq!(
                f.decide_protected(BTreeMap::new(), true).code,
                code,
                "{path} {id}"
            );
        }
    }

    #[test]
    fn an_installed_packages_shipped_key_needs_no_runner() {
        let fingerprint = format!("pf:{}", "a".repeat(64));
        for (path, code) in [
            ("node_modules/sdk/certificates/root.pem", Code::Proved),
            // A key outside an install, and a credential file inside one, still need one.
            ("certificates/root.pem", Code::Unplannable),
            ("node_modules/sdk/.npmrc", Code::Unplannable),
        ] {
            let mut f = Fixture::new();
            f.tree.set_installs_bound(true);
            f.install(vec![proof(vec![input(path, &fingerprint)])]);
            assert_eq!(
                f.decide_protected(BTreeMap::new(), true).code,
                code,
                "{path}"
            );
        }
    }

    #[test]
    fn protected_absence_and_untracked_file_stay_sound() {
        let mut f = Fixture::new();
        let path = ".env.local";
        f.install(vec![proof(vec![input(path, "n")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        assert_eq!(f.decide_protected(BTreeMap::new(), true).code, Code::Proved);
        fs::write(f.root.join(path), b"present").unwrap();
        assert_eq!(
            f.decide_protected(BTreeMap::new(), true).code,
            Code::Unplannable
        );
        git(&f.root, &["add", "-f", path]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "add",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let result = f.decide_protected(BTreeMap::new(), true);
        assert_eq!(result.code, Code::InputChanged);
        assert_cause(&result, Cause::InputAppeared, 1, None);

        let mut g = Fixture::new();
        fs::write(g.root.join(path), b"present").unwrap();
        g.install(vec![proof(vec![input(
            path,
            &format!("p{}", file_id(b"present")),
        )])]);
        let result = g.decide(BTreeMap::new());
        assert_eq!(result.code, Code::Unplannable);
        assert!(!result.detail.contains(path));
    }

    #[test]
    fn protected_file_checks_execute_bit_and_salt() {
        use std::os::unix::fs::PermissionsExt;

        let mut f = Fixture::new();
        let path = ".env.local";
        fs::write(f.root.join(path), b"tracked").unwrap();
        fs::set_permissions(f.root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
        git(&f.root, &["add", "-f", path]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "add",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let hash = blake3::hash(b"tracked").to_hex().to_string();
        let id = format!("px:{hash}");
        f.install(vec![proof(vec![input(path, &id)])]);
        assert_eq!(f.decide_protected(BTreeMap::new(), true).code, Code::Proved);

        fs::set_permissions(f.root.join(path), fs::Permissions::from_mode(0o644)).unwrap();
        git(&f.root, &["add", "-f", path]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "mode",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        assert_eq!(
            f.decide_protected(BTreeMap::new(), true).code,
            Code::InputChanged
        );

        let key = blake3::derive_key("stoop protected input v1", b"secret");
        let mut hasher = blake3::Hasher::new_keyed(&key);
        hasher
            .update(path.as_bytes())
            .update(&[0])
            .update(hash.as_bytes());
        let salted = format!("pf:{}", hasher.finalize().to_hex());
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::new(),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert_eq!(
            compare_protected(&mut tree, &input(path, &salted), None, 1, true, false)
                .unwrap()
                .code,
            Code::InputChanged
        );
        assert!(compare_protected(
            &mut tree,
            &input(path, &salted),
            Some(b"secret"),
            1,
            true,
            false
        )
        .is_none());
        assert_eq!(
            compare_protected(
                &mut tree,
                &input(path, &salted),
                Some(b"secret"),
                1,
                true,
                true
            )
            .unwrap()
            .code,
            Code::Unplannable
        );
    }

    #[test]
    fn protected_refusals_identify_the_guard_without_exposing_the_path() {
        let mut f = Fixture::new();
        let mut tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::new(),
            erased: BTreeSet::new(),
            ignore: None,
        };
        let protected = format!("pf:{}", "1".repeat(64));
        for (path, id, enabled, windows, cause) in [
            (
                ".env.local",
                protected.as_str(),
                false,
                false,
                Cause::ProtectedDisabled,
            ),
            (
                "../.env.local",
                protected.as_str(),
                true,
                false,
                Cause::ProtectedInvalidPath,
            ),
            (
                ".env.local",
                protected.as_str(),
                true,
                true,
                Cause::ProtectedWindows,
            ),
            (
                ".env.local",
                "f:legacy",
                true,
                false,
                Cause::ProtectedLegacy,
            ),
            (
                ".env.local",
                protected.as_str(),
                true,
                false,
                Cause::ProtectedUntracked,
            ),
        ] {
            let verdict = compare_protected(&mut tree, &input(path, id), None, 1, enabled, windows)
                .expect("guard must refuse");
            assert_eq!(verdict.code, Code::Unplannable);
            assert_cause(&verdict, cause, 1, None);
            assert!(!verdict.safe_reason(Some(b"salt")).contains(path));
        }
    }

    #[test]
    fn protected_absence_under_gitlink_stays_unplannable() {
        let mut f = Fixture::new();
        let sha = Command::new("git")
            .current_dir(&f.root)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(sha.status.success());
        let sha = String::from_utf8(sha.stdout).unwrap();
        git(
            &f.root,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                "160000",
                sha.trim(),
                "nested",
            ],
        );
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "gitlink",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("nested/.env.local", "n")])]);
        assert_eq!(
            f.decide_protected(BTreeMap::new(), true).code,
            Code::Unplannable
        );
    }

    #[test]
    fn a_protected_write_prior_never_uses_git_absence_or_exposes_the_path() {
        for id in [
            "a".to_owned(),
            "n".to_owned(),
            "d".to_owned(),
            format!("f:{}", "1".repeat(64)),
            format!("pf:{}", "2".repeat(64)),
            format!("px:{}", "3".repeat(64)),
        ] {
            let mut f = Fixture::new();
            let mut p = proof(vec![]);
            p.removed.push(".env.local".into());
            p.priors = Some(vec![input(".env.local", &id)]);
            let pre = needs_checkout(&p, 1).unwrap();
            f.install(vec![p]);
            let result = f.decide(BTreeMap::new());
            assert_eq!(result.code, Code::Unplannable);
            assert_cause(&result, Cause::ProtectedPrior, 1, None);
            assert!(!result.detail.contains(".env.local"));
            assert!(!result.safe_reason(Some(b"salt")).contains(".env.local"));
            assert_eq!(pre.code, result.code);
            assert_eq!(pre.cause, result.cause);
            assert_eq!(
                pre.safe_reason(Some(b"salt")),
                result.safe_reason(Some(b"salt"))
            );
            assert!(!pre.detail.contains(".env.local"));
        }
        let mut both = proof(vec![input(".env.local", &format!("pf:{}", "1".repeat(64)))]);
        both.priors = Some(vec![input(".env.local", "n")]);
        assert_eq!(
            needs_checkout(&both, 1).unwrap().safe_reason(None),
            "unplannable: protected-prior, step 1"
        );
    }

    #[test]
    fn an_input_held_as_absent_from_git_ignores_an_earlier_untracked_output() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.priors = Some(vec![input("dist", "a"), input("dist/x", "a")]);
        first.outputs.push(input("dist", "d"));
        first.outputs.push(input("dist/x", &file_id(b"built")));
        f.install(vec![first, proof(vec![input("dist", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }

    #[test]
    fn an_input_held_as_absent_from_git_counts_a_path_the_tree_holds() {
        let mut f = Fixture::new();
        fs::create_dir_all(f.root.join("src")).unwrap();
        fs::write(f.root.join("src/gen"), b"tracked").unwrap();
        commit_paths(&mut f, &["src/gen"]);
        f.install(vec![proof(vec![input("src/gen", "a")])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::InputChanged);
        assert_cause(&d, Cause::InputAppeared, 1, Some("src/gen"));
    }

    #[test]
    fn a_tracked_name_an_earlier_step_removed_still_reads_as_absent() {
        let mut f = Fixture::new();
        fs::write(f.root.join("old.txt"), b"tracked").unwrap();
        commit_paths(&mut f, &["old.txt"]);
        let mut first = proof(vec![]);
        first.removed.push("old.txt".into());
        f.install(vec![first, proof(vec![input("old.txt", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }

    #[test]
    fn a_nested_repository_name_keeps_the_earlier_step_output() {
        let mut f = Fixture::new();
        let nested = f.root.join("sub");
        fs::create_dir(&nested).unwrap();
        git(&nested, &["init", "-q"]);
        let mut first = proof(vec![]);
        first.priors = Some(vec![input("sub", "a"), input("sub/x", "a")]);
        first.outputs.push(input("sub", "d"));
        first.outputs.push(input("sub/x", &file_id(b"made")));
        f.install(vec![first, proof(vec![input("sub/x", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }

    #[test]
    fn an_untracked_output_prior_proves_until_git_tracks_the_path() {
        let mut f = Fixture::new();
        fs::create_dir(f.root.join("cache")).unwrap();
        fs::write(f.root.join("cache/out"), b"restored").unwrap();
        let mut first = proof(vec![]);
        first.priors = Some(vec![input("cache", "a"), input("cache/out", "a")]);
        first.outputs.push(input("cache", "d"));
        first.outputs.push(input("cache/out", &file_id(b"built")));
        f.install(vec![first]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        commit_paths(&mut f, &["cache/out"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }

    #[test]
    fn a_tracked_output_prior_still_binds_its_bytes() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.priors = Some(vec![input("dir/a", &file_id(b"tracked"))]);
        first.outputs.push(input("dir/a", &file_id(b"built")));
        f.install(vec![first]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        fs::write(f.root.join("dir/a"), b"changed").unwrap();
        commit_paths(&mut f, &["dir/a"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }

    fn fixture_with_ignored_tracked_name() -> Fixture {
        let mut f = Fixture::new();
        fs::write(f.root.join("dir/ign"), b"ignored").unwrap();
        fs::write(f.root.join(".stoopignore"), "ign\n").unwrap();
        commit_paths(&mut f, &["dir", ".stoopignore"]);
        f
    }

    #[test]
    fn tracked_name_excluded_by_stoopignore_is_left_out_of_the_planned_listing() {
        let rules = crate::ignore::Ignore::from_text(Some("ign\n"), &[], &[]);
        let unfiltered = crate::ignore::Ignore::new(&[], None, &[]);
        let mut f = fixture_with_ignored_tracked_name();
        let names = crate::input::TrackedNames::read(&f.root).unwrap();
        let dir = f.root.join("dir");
        let listed = names.listing_id(&f.root, &dir, &rules).unwrap();
        let counted = names.listing_id(&f.root, &dir, &unfiltered).unwrap();
        assert_ne!(
            listed, counted,
            "the rule must exclude dir/ign from the listing"
        );

        // The recorder saved the listing under the committed rule. The planner drops dir/ign too,
        // so its listing matches and the job is skipped.
        let mut saved = proof(vec![input("dir", &listed)]);
        saved.ignore = Some(rules.patterns());
        f.install(vec![saved]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);

        // Control: a listing that still counts dir/ign differs from the planner's, so nothing is skipped.
        let mut f = fixture_with_ignored_tracked_name();
        let mut saved = proof(vec![input("dir", &counted)]);
        saved.ignore = Some(rules.patterns());
        f.install(vec![saved]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }

    #[test]
    fn shell_flags_are_compared_with_the_saved_ignore_set() {
        let mut f = Fixture::new();
        let mut saved = proof(vec![]);
        saved.ignore =
            Some(crate::ignore::Ignore::from_text(None, &["fixtures".into()], &[]).patterns());
        f.install(vec![saved]);
        if let StepSpec::Traced { ignore, .. } = &mut f.spec.steps[0] {
            *ignore = vec!["fixtures/".into(), "fixtures".into()];
        }
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        if let StepSpec::Traced { ignore, .. } = &mut f.spec.steps[0] {
            *ignore = vec!["other".into()];
        }
        assert_eq!(f.decide(BTreeMap::new()).code, Code::RulesChanged);
    }

    #[test]
    fn unsafe_target_ignore_files_refuse_to_plan() {
        use std::os::unix::fs::symlink;

        for kind in ["link", "tree", "large", "invalid", "converted"] {
            let mut f = Fixture::new();
            let path = f.root.join(".stoopignore");
            let mut paths = vec![".stoopignore"];
            match kind {
                "link" => symlink("dir/a", &path).unwrap(),
                "tree" => {
                    fs::create_dir(&path).unwrap();
                    fs::write(path.join("file"), "x").unwrap();
                }
                "large" => {
                    fs::write(&path, vec![b'x'; crate::ignore::FILE_LIMIT as usize + 1]).unwrap()
                }
                "invalid" => fs::write(&path, [0xff]).unwrap(),
                "converted" => {
                    fs::write(&path, "fixtures\n").unwrap();
                    fs::write(f.root.join(".gitattributes"), ".stoopignore ident\n").unwrap();
                    paths.push(".gitattributes");
                }
                _ => unreachable!(),
            }
            commit_paths(&mut f, &paths);
            f.install(vec![proof(vec![])]);
            let result = f.decide(BTreeMap::new());
            assert_eq!(result.code, Code::Unplannable, "{kind}: {}", result.detail);
            assert!(!result.skip, "{kind}");
        }
    }
    #[test]
    fn missing_local_ignore_objects_are_unplannable() {
        for kind in ["blob", "attributes"] {
            let mut f = Fixture::new();
            fs::write(f.root.join(".stoopignore"), "# local policy\n").unwrap();
            fs::write(f.root.join(".gitattributes"), "# local attributes\n").unwrap();
            commit_paths(&mut f, &[".stoopignore", ".gitattributes"]);
            f.install(vec![proof(vec![])]);
            let local = f.decide(BTreeMap::new());
            assert_eq!(local.code, Code::Proved, "{kind}: {}", local.detail);
            f.tree = GitTree::load(&f.root, "HEAD").unwrap();
            let path = if kind == "blob" {
                ".stoopignore"
            } else {
                ".gitattributes"
            };
            let oid = tree_oid(&f.root, path);
            git(&f.root, &["config", "remote.origin.promisor", "true"]);
            drop_loose_blob(&f.root, &oid);

            let result = f.decide(BTreeMap::new());
            assert_eq!(
                result.code,
                Code::Unplannable,
                "{kind}: missing object did not refuse planning: {}",
                result.detail
            );
            assert!(
                !result.skip,
                "{kind}: missing object did not refuse planning"
            );
            assert!(
                result.detail.contains("not available locally"),
                "{kind}: missing object did not refuse planning: {}",
                result.detail
            );
            let prefix = if kind == "blob" {
                "cannot read .stoopignore: object "
            } else {
                "cannot read attributes for .stoopignore: attributes object "
            };
            assert!(
                result.detail.starts_with(prefix),
                "{kind}: {}",
                result.detail
            );
            assert_eq!(
                f.tree.fetched_objects(),
                0,
                "{kind}: fetched a missing object"
            );
            let hex = oid.trim_start_matches("sha1:");
            let (dir, file) = hex.split_at(2);
            assert!(
                !f.root.join(".git/objects").join(dir).join(file).exists(),
                "{kind}: fetched a missing object"
            );
        }
    }

    #[test]
    fn earlier_step_changing_ignore_file_prevents_later_skip() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first
            .outputs
            .push(input(".stoopignore", &file_id(b"fixtures\n")));
        f.install(vec![first, proof(vec![])]);
        let result = f.decide(BTreeMap::new());
        assert_eq!(result.code, Code::Unplannable);
        assert!(result.detail.contains("earlier step changes .stoopignore"));
    }

    #[test]
    fn old_job_record_cannot_plan_with_a_pre_option_proof() {
        let mut fixture = Fixture::new();
        let mut old = proof(vec![]);
        old.allow_network = None;
        old.env_learned = None;
        let old_bytes = serde_json::to_vec(&(
            &old.inputs,
            &old.outputs,
            &old.removed,
            &old.env,
            &old.probes,
            &old.env_excluded,
            &old.ignore,
            &old.priors,
            &old.unplannable,
            &old.cwd,
            &old.scope,
            &old.provenance,
        ))
        .unwrap();
        let old_digest = format!("p-{}", &blake3::hash(&old_bytes).to_hex()[..32]);
        fixture.install(vec![old]);
        let path = fixture.root.join("store/proofs/sh-0.json");
        let mut stored: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        stored["proofs"][0]
            .as_object_mut()
            .unwrap()
            .remove("allow_network");
        fs::write(path, serde_json::to_vec(&stored).unwrap()).unwrap();
        let mut record = fixture.jobs.load("job-test").remove(0);
        record.steps[0].proof = old_digest;
        fixture.jobs.forget("job-test").unwrap();
        fixture.jobs.save("job-test", record).unwrap();
        let decision = fixture.decide(BTreeMap::new());
        assert!(
            !decision.skip,
            "old job record skipped with pre-option proof"
        );
        assert_eq!(decision.code, Code::ProofMissing, "{}", decision.detail);
    }

    #[test]
    fn job_record_naming_a_legacy_proof_is_cold() {
        let mut fixture = Fixture::new();
        let mut old = proof(vec![]);
        old.allow_network = None;
        fixture.install(vec![old]);
        let decision = fixture.decide(BTreeMap::new());
        assert!(
            !decision.skip,
            "legacy proof skipped under a current digest"
        );
        assert_eq!(decision.code, Code::OldProof, "{}", decision.detail);
    }

    #[test]
    fn proof_platform_is_bound_to_declared_or_recorded_job_platform() {
        let cases = [
            (
                "ubuntu-24.04-arm",
                Some(("linux", "x86_64", "overlay-nfs")),
                None,
                Code::ProofPlatform,
            ),
            ("ubuntu-latest", None, None, Code::ProofPlatform),
            (
                "custom-runner",
                Some(("linux", "x86_64", "overlay-nfs")),
                Some(("Linux", "X64")),
                Code::Proved,
            ),
            (
                "custom-runner",
                Some(("linux", "x86_64", "overlay-nfs")),
                Some(("Linux", "ARM64")),
                Code::ProofPlatform,
            ),
            (
                "macos-latest",
                Some(("macos", "aarch64", "unsupported")),
                None,
                Code::ProofPlatform,
            ),
            (
                "custom-runner",
                Some(("linux", "x86_64", "overlay-nfs")),
                None,
                Code::ProofPlatform,
            ),
            (
                "ubuntu-latest",
                Some(("linux", "x86_64", "unknown")),
                None,
                Code::ProofPlatform,
            ),
            (
                "windows-latest",
                Some(("linux", "x86_64", "overlay-nfs")),
                None,
                Code::ProofPlatform,
            ),
            (
                "custom-runner",
                Some(("linux", "x86_64", "overlay-nfs")),
                Some(("Windows", "X64")),
                Code::ProofPlatform,
            ),
            (
                "custom-runner",
                Some(("linux", "riscv64", "overlay-nfs")),
                Some(("Linux", "riscv64")),
                Code::ProofPlatform,
            ),
            (
                "custom-runner",
                Some(("windows", "x86_64", "overlay-nfs")),
                Some(("Windows", "X64")),
                Code::ProofPlatform,
            ),
        ];
        for (label, provenance, host, expected) in cases {
            let mut f = Fixture::new();
            f.spec.runs_on = serde_json::json!(label);
            let mut p = proof(vec![]);
            p.provenance = provenance.map(|(os, arch, tracer)| crate::trace::Provenance {
                os: os.into(),
                arch: arch.into(),
                tracer: tracer.into(),
                version: MIN_PLANNABLE_OVERLAY_VERSION,
                contract: Some(2),
            });
            f.install(vec![p]);
            if let Some((os, arch)) = host {
                let mut record = f.jobs.load("job-test").remove(0);
                record.host.insert("os".into(), os.into());
                record.host.insert("arch".into(), arch.into());
                f.jobs.save("job-test", record).unwrap();
            }
            let result = f.decide(BTreeMap::new());
            assert_eq!(result.code, expected, "{label}: {}", result.detail);
        }
    }

    #[test]
    fn older_recorder_semantics_are_not_plannable() {
        let current = crate::trace::version::OVERLAY_VERSION;
        for (version, expected) in [(current - 1, Code::ProofPlatform), (current, Code::Proved)] {
            let mut f = Fixture::new();
            let mut p = proof(vec![]);
            p.provenance.as_mut().unwrap().version = version;
            f.install(vec![p]);
            let result = f.decide(BTreeMap::new());
            assert_eq!(
                result.code, expected,
                "version {version}: {}",
                result.detail
            );
            if version < current {
                assert!(result.detail.contains("recorder too old: re-record"));
            }
        }
    }
    #[test]
    fn version_14_unix_peer_proofs_are_not_plannable() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        let provenance = p.provenance.as_mut().unwrap();
        provenance.version = 14;
        provenance.tracer = "ptrace-seccomp".into();
        provenance.contract = None;
        f.install(vec![p]);
        let result = f.decide(BTreeMap::new());
        assert_eq!(result.code, Code::ProofPlatform, "{}", result.detail);
        assert!(result.detail.contains("unsupported platform or tracer"));
    }

    #[test]
    fn older_recorder_is_blocked_on_custom_runner_host_fallback() {
        let current = crate::trace::version::OVERLAY_VERSION;
        for (version, expected) in [(current - 1, Code::ProofPlatform), (current, Code::Proved)] {
            let mut f = Fixture::new();
            f.spec.runs_on = serde_json::json!("custom-runner");
            let mut p = proof(vec![]);
            p.provenance.as_mut().unwrap().version = version;
            f.install(vec![p]);
            let mut record = f.jobs.load("job-test").remove(0);
            record.host.insert("os".into(), "Linux".into());
            record.host.insert("arch".into(), "X64".into());
            f.jobs.save("job-test", record).unwrap();
            let result = f.decide(BTreeMap::new());
            assert_eq!(
                result.code, expected,
                "version {version}: {}",
                result.detail
            );
            if version < current {
                assert!(result.detail.contains("recorder too old: re-record"));
            }
        }
    }

    #[test]
    fn recorder_semantics_floor_tracks_the_overlay_version() {
        assert_eq!(
            MIN_PLANNABLE_OVERLAY_VERSION,
            crate::trace::version::OVERLAY_VERSION
        );
    }

    #[test]
    fn older_proof_files_are_missing_even_with_a_matching_digest() {
        let mut f = Fixture::new();
        let p = proof(vec![]);
        f.install(vec![p.clone()]);
        for version in [0, 1, 2, 3] {
            let file = serde_json::json!({"v": version, "key": "sh-0", "proofs": [p]});
            fs::write(
                f.root.join("store/proofs/sh-0.json"),
                serde_json::to_vec(&file).unwrap(),
            )
            .unwrap();
            let result = f.decide(BTreeMap::new());
            assert_eq!(result.code, Code::ProofMissing, "{}", result.detail);
            assert!(result.detail.contains("proof missing"), "{}", result.detail);
        }
    }

    #[test]
    fn proof_without_provenance_and_old_digest_reports_missing_provenance() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.provenance = None;
        f.install(vec![p]);
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[0].proof = "p-old-digest".into();
        f.jobs.save("job-test", record).unwrap();
        let result = f.decide(BTreeMap::new());
        assert_eq!(result.code, Code::ProofPlatform, "{}", result.detail);
        assert!(
            result.detail.contains("proof lacks provenance"),
            "{}",
            result.detail
        );
    }
    #[test]
    fn skips_when_every_input_matches() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn proved_evidence_binds_record_and_proofs_in_step_order() {
        let mut f = Fixture::new();
        let mut proofs = vec![
            proof(vec![input("absent", "a")]),
            proof(vec![input("dir/a", &file_id(b"tracked"))]),
        ];
        if proofs[0].digest() < proofs[1].digest() {
            proofs.swap(0, 1);
        }
        f.install(proofs);
        let record = f.jobs.load("job-test").remove(0);
        let expected: Vec<_> = record.steps.iter().map(|step| step.proof.clone()).collect();
        assert!(
            expected[0] > expected[1],
            "fixture must distinguish step order from sorted order"
        );
        let mut decision = f.decide(BTreeMap::new());
        let evidence = decision.evidence.as_ref().unwrap();
        assert_eq!(
            evidence.record_digest.as_deref(),
            Some(crate::attest::digest("job-test", &record).unwrap().as_str())
        );
        assert_eq!(evidence.proofs, expected);
        decision.skip = false;
        decision.code = Code::InputChanged;
        let json = crate::plan::output::job("test", true, &decision, Some("job-test"));
        assert!(json["legs"][0]["record"].is_null());
    }
    #[test]
    fn names_the_changed_path() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"old"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::InputChanged);
        assert_eq!(d.mismatches[0], (1, "dir/a".into(), "changed".into()));
        assert_cause(&d, Cause::InputContent, 1, Some("dir/a"));

        let plain = "input-changed: input-content, step 1";
        assert_eq!(d.safe_reason(None), plain);
        assert_eq!(d.safe_reason(Some(b"")), plain);
        let key = blake3::derive_key("stoop plan reason path v1", b"one");
        let digest = blake3::keyed_hash(&key, b"dir/a").to_hex();
        let tagged = d.safe_reason(Some(b"one"));
        assert_eq!(tagged, format!("{plain}, path h-{}", &digest[..12]));
        assert_eq!(d.safe_reason(Some(b"one")), tagged);
        assert_ne!(d.safe_reason(Some(b"two")), tagged);
    }

    #[test]
    fn safe_reason_omits_untrusted_detail_and_non_repository_paths() {
        let mut d = decision(Code::ProofMissing, "untrusted detail".into());
        assert_eq!(d.safe_reason(None), "proof-missing");
        assert_eq!(d.safe_reason(Some(b"salt")), "proof-missing");
        d.code = Code::InputChanged;
        for path in [".", "/absolute", "../escape", "bad\npath"] {
            d.cause = Some(CauseAt {
                cause: Cause::InputContent,
                step: None,
                path: Some(path.into()),
            });
            assert_eq!(d.safe_reason(Some(b"salt")), "input-changed: input-content");
        }
    }

    #[test]
    fn overlay_feeds_later_step() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.outputs.push(input("dir/a", &file_id(b"generated")));
        f.install(vec![
            first,
            proof(vec![input("dir/a", &file_id(b"generated"))]),
        ]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Proved);
        assert_eq!(d.evidence.unwrap().overlay, 1);
    }
    #[test]
    fn removed_path_reads_absent() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.removed.push("dir/a".into());
        f.install(vec![first, proof(vec![input("dir/a", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn untracked_recorded_file_runs() {
        let mut f = Fixture::new();
        fs::write(f.root.join("cache"), b"cached").unwrap();
        f.install(vec![proof(vec![input("cache", &file_id(b"cached"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::InputChanged);
        assert_cause(&d, Cause::InputRemoved, 1, Some("cache"));
        assert!(d.detail.contains(".stoopignore"));
    }
    #[test]
    fn expired_runs() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.created = 1;
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
    }
    #[test]
    fn probe_runs() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.probes.insert("do-not-run".into(), "hash".into());
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Probe);
    }
    #[test]
    fn missing_digest_runs() {
        let mut f = Fixture::new();
        let old = proof(vec![input("dir/a", &file_id(b"old"))]);
        f.install(vec![old]);
        f.proofs
            .save("sh-0", proof(vec![input("dir/a", &file_id(b"tracked"))]))
            .unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[0].proof = "p-missing".into();
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::ProofMissing);
    }
    #[test]
    fn old_format_runs() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.ignore = None;
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::OldProof);
    }
    #[test]
    fn github_var_mismatch_runs() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env.insert(
            "GITHUB_REF".into(),
            blake3::hash(b"old").to_hex().to_string(),
        );
        f.install(vec![p]);
        let d = f.decide(BTreeMap::from([("GITHUB_REF".into(), "new".into())]));
        assert_eq!(d.code, Code::EnvChanged);
        assert_cause(&d, Cause::GithubVariable, 1, None);
        assert_eq!(
            d.safe_reason(Some(b"salt")),
            "env-changed: github-variable, step 1"
        );
    }
    #[test]
    fn outside_and_env_are_assumed_and_counted() {
        let mut f = Fixture::new();
        let mut p = proof(vec![input("/outside", "f:any")]);
        p.env.insert("HOME".into(), "hash".into());
        f.install(vec![p]);
        let e = f.decide(BTreeMap::new()).evidence.unwrap();
        assert_eq!(e.assumed_outside, 1);
        assert_eq!(e.assumed_env, vec!["HOME"]);
    }
    #[test]
    fn falls_back_to_older_record() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        let mut r = f.jobs.load("job-test").remove(0);
        r.created = 101;
        r.run = Some("2/1".into());
        r.steps[0].proof = "missing".into();
        f.jobs.save("job-test", r).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn removed_directory_does_not_resurrect_tracked_children() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.removed.push("dir".into());
        let mut second = proof(vec![]);
        second.outputs.push(input("dir", "d"));
        second.outputs.push(input("dir/new", &file_id(b"new")));
        f.install(vec![
            first,
            second,
            proof(vec![
                input("dir/a", "a"),
                input("dir/new", &file_id(b"new")),
            ]),
        ]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn listing_matches_runtime_tracked_names() {
        let mut f = Fixture::new();
        // The step's output is git-ignored, so neither the runtime nor the planner lists it.
        fs::write(f.root.join(".git/info/exclude"), "dir/b\n").unwrap();
        let tracked = |f: &Fixture| {
            crate::input::TrackedNames::read(&f.root)
                .unwrap()
                .listing_id(
                    &f.root,
                    &f.root.join("dir"),
                    &crate::ignore::Ignore::new(&[], None, &[]),
                )
                .unwrap()
        };
        let initial = tracked(&f);
        let mut first = proof(vec![input("dir", &initial)]);
        first.removed.push("dir/a".into());
        first.outputs.push(input("dir/b", &file_id(b"new")));
        fs::remove_file(f.root.join("dir/a")).unwrap();
        fs::write(f.root.join("dir/b"), b"new").unwrap();
        let after = tracked(&f);
        f.install(vec![first, proof(vec![input("dir", &after)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn event_payload_must_match() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input(
            "/tmp/event.json",
            &file_id(b"old"),
        )])]);
        let mut record = f.jobs.load("job-test").remove(0);
        record.event_path = Some("/tmp/event.json".into());
        f.jobs.save("job-test", record).unwrap();
        let d = decide(
            &f.spec,
            &mut PlanCtx {
                tree: &mut f.tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                event: Some(file_id(b"new")),
                explain: false,
                prefilter: Prefilter::On,
                protected_from_git: false,
                check: &Accept,
                salt: None,
                event_path: None,
            },
        );
        assert_eq!(d.code, Code::InputChanged);
        assert_cause(&d, Cause::EventPayload, 1, None);
        assert_eq!(
            d.safe_reason(Some(b"salt")),
            "input-changed: event-payload, step 1"
        );
    }
    #[cfg(unix)]
    #[test]
    fn symlink_ancestor_is_not_assumed_absent() {
        use std::os::unix::fs::symlink;
        let mut f = Fixture::new();
        symlink("dir", f.root.join("link")).unwrap();
        git(&f.root, &["add", "link"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "link",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("link/missing", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[test]
    fn incomplete_step_count_key_and_empty_are_rejected() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        f.spec.steps.push(StepSpec::Traced {
            index: 2,
            key: "sh-1".into(),
            max_age: None,
            ignore: vec![],
        });
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
        f.spec.steps.pop();
        f.spec.steps[0] = StepSpec::Traced {
            index: 1,
            key: "other".into(),
            max_age: None,
            ignore: vec![],
        };
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
        f.spec.steps.clear();
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps.clear();
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
    }
    #[test]
    fn step_max_age_and_future_are_rejected() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        f.spec.steps[0] = StepSpec::Traced {
            index: 1,
            key: "sh-0".into(),
            max_age: Some(5),
            ignore: vec![],
        };
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
        let mut p = proof(vec![input("x", "a")]);
        p.created = 401;
        f.proofs.save("sh-0", p.clone()).unwrap();
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[0].proof = p.digest();
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
    }
    #[test]
    fn git_metadata_runs_and_github_job_is_pinned() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input(".git/config", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        replace_first(&mut f, proof(vec![input("dir/.git/config", "a")]));
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        let mut p = proof(vec![]);
        p.env.insert(
            "GITHUB_JOB".into(),
            blake3::hash(b"plan").to_hex().to_string(),
        );
        p.env.insert(
            "GITHUB_REF".into(),
            blake3::hash(b"main").to_hex().to_string(),
        );
        f.proofs.save("sh-0", p.clone()).unwrap();
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[0].proof = p.digest();
        f.jobs.save("job-test", record).unwrap();
        let vars = BTreeMap::from([
            ("GITHUB_JOB".into(), "plan".into()),
            ("GITHUB_REF".into(), "main".into()),
        ]);
        assert_eq!(f.decide(vars.clone()).code, Code::EnvChanged);
        p.env.insert(
            "GITHUB_JOB".into(),
            blake3::hash(b"test").to_hex().to_string(),
        );
        f.proofs.save("sh-0", p.clone()).unwrap();
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[0].proof = p.digest();
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(vars).code, Code::Proved);
    }
    #[test]
    fn missing_event_path_is_incomplete_and_matching_event_passes() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input(
            "/tmp/event.json",
            &file_id(b"event"),
        )])]);
        let mut record = f.jobs.load("job-test").remove(0);
        record.event_path = None;
        f.jobs.save("job-test", record.clone()).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
        record.event_path = Some("/tmp/event.json".into());
        f.jobs.save("job-test", record).unwrap();
        let d = decide(
            &f.spec,
            &mut PlanCtx {
                tree: &mut f.tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                event: Some(file_id(b"event")),
                explain: false,
                prefilter: Prefilter::On,
                protected_from_git: false,
                check: &Accept,
                salt: None,
                event_path: None,
            },
        );
        assert_eq!(d.code, Code::Proved);
    }
    #[test]
    fn trust_defaults_to_reject_and_older_trusted_record_can_pass() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut record = f.jobs.load("job-test").remove(0);
        record.attest = Some("trusted".into());
        f.jobs.save("job-test", record.clone()).unwrap();
        record.created = 101;
        record.run = Some("2/1".into());
        record.attest = None;
        f.jobs.save("job-test", record).unwrap();
        let mut ctx = PlanCtx {
            tree: &mut f.tree,
            proofs: &f.proofs,
            jobs: &f.jobs,
            now: 100,
            max_age: 50,
            github_vars: BTreeMap::new(),
            event: None,
            explain: false,
            prefilter: Prefilter::On,
            protected_from_git: false,
            check: &super::super::spec::Unverified,
            salt: None,
            event_path: None,
        };
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::Unattested);
        ctx.check = &Trusted;
        assert_eq!(
            decide(&f.spec, &mut ctx).evidence.unwrap().run.as_deref(),
            Some("1/1")
        );
        f.spec.blocked = Some(super::super::spec::Blocker {
            step: None,
            detail: "blocked".into(),
        });
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::Blocked);
    }
    #[test]
    fn removal_discards_prior_overlay_children() {
        let mut f = Fixture::new();
        let mut a = proof(vec![]);
        a.outputs = vec![input("gen", "d"), input("gen/x", &file_id(b"x"))];
        let mut b = proof(vec![]);
        b.removed.push("gen".into());
        b.priors = Some(vec![input("gen", "d"), input("gen/x", "fk")]);
        f.install(vec![a, b, proof(vec![input("gen/x", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn tree_requires_repository_root_and_commit() {
        let f = Fixture::new();
        assert!(GitTree::load(&f.root.join("dir"), "HEAD").is_err());
        assert!(GitTree::load(&f.root, "HEAD:dir").is_err());
    }
    #[test]
    fn partial_clone_listing_does_not_read_blobs() {
        let mut f = Fixture::new();
        git(&f.root, &["config", "remote.origin.promisor", "true"]);
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let id = crate::input::identify(&f.root.join("dir"), true, true).unwrap();
        f.install(vec![proof(vec![input("dir", &id)])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Proved);
        assert_eq!(f.tree.blob_reads(), 0);
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_preserve_listing_bytes() {
        use std::os::unix::ffi::OsStringExt;
        let mut f = Fixture::new();
        let name = std::ffi::OsString::from_vec(vec![b'z', 255]);
        fs::write(f.root.join("dir").join(name), b"x").unwrap();
        git(&f.root, &["add", "dir"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "raw",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let id = crate::input::identify(&f.root.join("dir"), true, true).unwrap();
        f.install(vec![proof(vec![input("dir", &id)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_tracked_names_obey_ignore_rules_in_planned_listings() {
        use std::os::unix::ffi::OsStrExt;
        let mut f = Fixture::new();
        let dir = f.root.join("dir");
        let keep = std::ffi::OsStr::from_bytes(b"keep\xff.txt");
        let excluded = std::ffi::OsStr::from_bytes(b"drop\xff.log");
        fs::write(dir.join(keep), b"kept").unwrap();
        fs::write(dir.join(excluded), b"ignored").unwrap();
        fs::write(f.root.join(".stoopignore"), "*.log\n").unwrap();
        commit_paths(&mut f, &["dir", ".stoopignore"]);
        let rules = crate::ignore::Ignore::from_text(Some("*.log\n"), &[], &[]);
        let mut expected_names = vec![b"a".to_vec(), b"keep\xff.txt".to_vec()];
        let id = format!(
            "dl:{}",
            crate::input::list_hash_of_names(&mut expected_names)
        );
        let mut saved = proof(vec![input("dir", &id)]);
        saved.ignore = Some(rules.patterns());
        f.install(vec![saved]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        fs::write(
            dir.join(std::ffi::OsStr::from_bytes(b"new\xff.txt")),
            b"new",
        )
        .unwrap();
        commit_paths(&mut f, &["dir"]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }

    #[test]
    fn listing_that_names_an_untracked_file_is_refused() {
        let mut f = Fixture::new();
        fs::write(f.root.join("dir/untracked"), b"not in git").unwrap();
        // The identity a recorder gives the listed directory when it counts every name on disk.
        let mut names = vec![b"a".to_vec(), b"untracked".to_vec()];
        let id = format!("dl:{}", crate::input::list_hash_of_names(&mut names));
        f.install(vec![proof(vec![input("dir", &id)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }

    #[test]
    fn newest_failure_is_reported() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"old"))])]);
        let mut newer = f.jobs.load("job-test").remove(0);
        newer.created = 101;
        newer.run = Some("2/1".into());
        newer.steps[0].proof = "missing".into();
        f.jobs.save("job-test", newer).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::ProofMissing);
    }
    #[test]
    fn implicit_overlay_directory_exists() {
        let mut f = Fixture::new();
        let mut virtual_tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::from([("gen/x".into(), Some(file_id(b"x")))]),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert!(matches!(virtual_tree.state("gen"), Ok(State::Dir)));
    }
    #[test]
    fn exact_age_limit_is_enforced() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        f.spec.steps[0] = StepSpec::Traced {
            index: 1,
            key: "sh-0".into(),
            max_age: Some(9),
            ignore: vec![],
        };
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
    }
    #[test]
    fn replaced_directory_cannot_resurrect_children() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.outputs.push(input("dir", &file_id(b"file")));
        let mut second = proof(vec![]);
        second.outputs.push(input("dir", "d"));
        f.install(vec![first, second, proof(vec![input("dir/a", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn malformed_output_path_is_rejected() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.outputs.push(input("../escape", &file_id(b"x")));
        f.install(vec![first]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    fn replace_first(f: &mut Fixture, p: Proof) {
        f.proofs.save("sh-0", p.clone()).unwrap();
        let mut r = f.jobs.load("job-test").remove(0);
        r.steps[0].proof = p.digest();
        f.jobs.save("job-test", r).unwrap();
    }
    #[test]
    fn inplace_rewrite_checks_its_prior() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.outputs.push(input("dir/a", &file_id(b"new")));
        p.priors = Some(vec![input("dir/a", &file_id(b"old"))]);
        f.install(vec![p.clone()]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::PriorChanged);
        assert_eq!(
            d.mismatches[0],
            (1, "dir/a".into(), "prior content changed".into())
        );
        p.priors = Some(vec![input("dir/a", &file_id(b"tracked"))]);
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn exact_input_prior_pair_preserves_prior_diagnostic_in_all_modes() {
        let mut f = Fixture::new();
        let old = input("dir/a", &file_id(b"old"));
        let mut p = proof(vec![]);
        p.outputs.push(input("dir/a", &file_id(b"new")));
        p.priors = Some(vec![old.clone()]);
        f.install(vec![p.clone()]);

        for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
            let original = plan(&f, &f.spec, mode);
            assert_eq!(original.code, Code::PriorChanged);
            p.inputs.push(old.clone());
            replace_first(&mut f, p.clone());
            let duplicate = plan(&f, &f.spec, mode);
            assert_eq!(plan_key(&duplicate), plan_key(&original), "{mode:?}");
            p.inputs.clear();
            replace_first(&mut f, p.clone());
        }
    }

    #[test]
    fn a_different_oid_basis_never_reuses_an_input_answer_for_a_prior() {
        let mut f = Fixture::new();
        let old = input("dir/a", &file_id(b"old"));
        let mut observed = old.clone();
        observed.oid = Some(format!(
            "sha1:{}",
            crate::input::blob_oid(b"tracked", false)
        ));
        observed.oid_basis = Some(clean_basis());
        let mut p = proof(vec![observed]);
        p.outputs.push(input("dir/a", &file_id(b"new")));
        p.priors = Some(vec![old]);
        f.install(vec![p]);

        assert_eq!(plan(&f, &f.spec, Prefilter::On).code, Code::PriorChanged);
        assert_eq!(plan(&f, &f.spec, Prefilter::Off).code, Code::InputChanged);
        assert_eq!(plan(&f, &f.spec, Prefilter::Check).code, Code::Error);
    }

    #[test]
    fn prior_pair_equivalence_corpus_including_an_earlier_overlay() {
        for overlay in [false, true] {
            for expected in [b"tracked".as_slice(), b"old".as_slice()] {
                let f = Fixture::new();
                let initial = if overlay {
                    let mut first = proof(vec![]);
                    first.outputs.push(input("dir/a", &file_id(b"overlay")));
                    first.priors = Some(vec![input("dir/a", &file_id(b"tracked"))]);
                    vec![first]
                } else {
                    vec![]
                };
                let prior = input("dir/a", &file_id(expected));
                let mut step = proof(vec![]);
                step.outputs.push(input("dir/a", &file_id(b"result")));
                step.priors = Some(vec![prior.clone()]);
                let mut original = initial.clone();
                original.push(step.clone());
                let mut duplicate = initial;
                step.inputs.push(prior);
                duplicate.push(step);

                let original_steps = save_record(&f, "job-original", original);
                let duplicate_steps = save_record(&f, "job-duplicate", duplicate);
                let original_spec = JobSpec {
                    key: Some("job-original".into()),
                    steps: original_steps,
                    ..f.spec.clone()
                };
                let duplicate_spec = JobSpec {
                    key: Some("job-duplicate".into()),
                    steps: duplicate_steps,
                    ..f.spec.clone()
                };
                for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
                    let baseline = plan(&f, &original_spec, mode);
                    let with_duplicate = plan(&f, &duplicate_spec, mode);
                    assert_eq!(
                        plan_key(&with_duplicate),
                        plan_key(&baseline),
                        "overlay={overlay}, expected={expected:?}, {mode:?}"
                    );
                    assert!(
                        baseline.skip || !with_duplicate.skip,
                        "a previous miss became a skip"
                    );
                }
            }
        }
    }

    #[test]
    fn recorded_rewrite_proofs_keep_decisions_with_an_exact_prior_input() {
        for (case, original_bytes) in [
            ("sed", b"foo\n".as_slice()),
            ("proc", b"old content".as_slice()),
        ] {
            for with_oid in [false, true] {
                let f = Fixture::new();
                fs::write(f.root.join("config.txt"), original_bytes).unwrap();
                git(&f.root, &["add", "config.txt"]);
                git(
                    &f.root,
                    &[
                        "-c",
                        "user.name=test",
                        "-c",
                        "user.email=test@example.com",
                        "commit",
                        "-qm",
                        "recorded input",
                    ],
                );
                let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("tests/fixtures/recorder")
                    .join(case)
                    .join("proof.json");
                let document: serde_json::Value =
                    serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
                let mut recorded: Proof =
                    serde_json::from_value(document["proofs"][0].clone()).unwrap();
                recorded.allow_network = Some(false);
                recorded.created = 90;
                recorded.provenance = proof(vec![]).provenance;
                // This fixture predates floor markers; exercise the prior-pair logic with
                // the environment evidence a fresh recording would carry.
                recorded.env_relevance = proof(vec![]).env_relevance;
                recorded.env.clear();
                recorded.env_excluded.clear();
                recorded.inputs.retain(|input| input.path != "config.txt");
                let prior = recorded
                    .priors
                    .as_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|prior| prior.path == "config.txt")
                    .unwrap();
                if with_oid {
                    prior.oid = Some(format!(
                        "sha1:{}",
                        crate::input::blob_oid(original_bytes, false)
                    ));
                    prior.oid_basis = Some(clean_basis());
                }
                let prior = prior.clone();
                let original_steps = save_record(&f, "job-recorded", vec![recorded.clone()]);
                recorded.inputs.push(prior);
                let paired_steps = save_record(&f, "job-paired", vec![recorded]);
                let original_spec = JobSpec {
                    key: Some("job-recorded".into()),
                    steps: original_steps,
                    ..f.spec.clone()
                };
                let paired_spec = JobSpec {
                    key: Some("job-paired".into()),
                    steps: paired_steps,
                    ..f.spec.clone()
                };

                for changed in [false, true] {
                    if changed {
                        fs::write(f.root.join("config.txt"), b"changed\n").unwrap();
                        git(&f.root, &["add", "config.txt"]);
                        git(
                            &f.root,
                            &[
                                "-c",
                                "user.name=test",
                                "-c",
                                "user.email=test@example.com",
                                "commit",
                                "-qm",
                                "changed input",
                            ],
                        );
                    }
                    let mut reference = None;
                    for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
                        let baseline = plan(&f, &original_spec, mode);
                        let paired = plan(&f, &paired_spec, mode);
                        assert_eq!(
                            baseline.code,
                            if changed {
                                Code::PriorChanged
                            } else {
                                Code::Proved
                            },
                            "{case}, with_oid={with_oid}, changed={changed}, {mode:?}"
                        );
                        assert_eq!(
                            plan_key(&paired),
                            plan_key(&baseline),
                            "{case}, with_oid={with_oid}, changed={changed}, {mode:?}"
                        );
                        if let Some(reference) = &reference {
                            assert_eq!(&plan_key(&paired), reference, "{case}, {mode:?}");
                        } else {
                            reference = Some(plan_key(&paired));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn mkdir_needs_the_path_absent_and_prior_coverage() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.outputs.push(input("dir", "d"));
        p.priors = Some(vec![input("dir", "a")]);
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
        p.priors = Some(vec![input("dir", "d")]);
        replace_first(&mut f, p.clone());
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::PriorChanged);
        assert_eq!(d.mismatches[0].2, "entry the run never saw");
        assert_cause(&d, Cause::PriorUnseen, 1, Some("dir/a"));
        p.priors = Some(vec![input("dir", "d"), input("dir/a", "fk")]);
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn interim_rules_and_unplannable_reason() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.priors = None;
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        p.outputs.push(input("new", &file_id(b"x")));
        replace_first(&mut f, p.clone());
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        p.priors = Some(vec![]);
        replace_first(&mut f, p.clone());
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        p.unplannable.push("renamed the directory x to y".into());
        replace_first(&mut f, p);
        assert!(f
            .decide(BTreeMap::new())
            .detail
            .contains("renamed the directory"));
    }
    #[test]
    fn mutant_planner_ignores_restore_field_without_reason() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.restore = Some(crate::outputs::Restore {
            v: 1,
            roots: vec!["out".into()],
            manifest: format!("m-{}", "a".repeat(64)),
            entries: 1,
            bytes: 0,
            mac: None,
            content: None,
            derived: false,
        });
        assert!(p.unplannable.is_empty());
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(decision
            .detail
            .contains("its outputs are restored on a skip, which a planned job skip cannot do"));
    }
    #[test]
    fn captured_tool_caches_do_not_keep_a_runner() {
        for (roots, code) in [
            (
                &["apps/a/node_modules/.vite", "node_modules/.vite-temp"][..],
                Code::Proved,
            ),
            (
                &["node_modules/.vite", "apps/a/dist"][..],
                Code::Unplannable,
            ),
            (&["node_modules/.prisma"][..], Code::Unplannable),
            (&[".cache"][..], Code::Unplannable),
        ] {
            let mut f = Fixture::new();
            let mut p = proof(vec![]);
            p.restore = Some(crate::outputs::Restore {
                v: 1,
                roots: roots.iter().map(|root| (*root).to_owned()).collect(),
                manifest: format!("m-{}", "a".repeat(64)),
                entries: 1,
                bytes: 0,
                mac: None,
                content: None,
                derived: false,
            });
            p.unplannable.push(crate::run::RESTORE_UNPLANNABLE.into());
            f.install(vec![p]);
            assert_eq!(f.decide(BTreeMap::new()).code, code, "{roots:?}");
        }
    }

    #[test]
    fn a_tool_cache_the_planner_lacks_does_not_keep_a_runner() {
        let cache = "node_modules/.vite";
        for (reason, code) in [
            (
                "it renamed the directory node_modules/.vite/deps_temp to node_modules/.vite/deps",
                Code::Proved,
            ),
            (
                "it renamed the directory node_modules/.vite/deps to dist",
                Code::Unplannable,
            ),
            (
                "it removed the non-empty directory test/tmp",
                Code::Unplannable,
            ),
        ] {
            let mut f = Fixture::new();
            // The run made the cache under a `node_modules` no planner has.
            let mut p = proof(vec![]);
            p.priors = Some(vec![input(cache, "a")]);
            p.outputs = vec![input(cache, "d")];
            p.unplannable.push(reason.into());
            f.install(vec![p]);
            assert_eq!(f.decide(BTreeMap::new()).code, code, "{reason}");
        }
    }

    #[test]
    fn verified_job_restore_only_skips_when_no_later_consumer() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.restore = Some(crate::outputs::Restore {
            v: 1,
            roots: vec!["out".into()],
            manifest: format!("m-{}", "a".repeat(64)),
            entries: 1,
            bytes: 0,
            mac: None,
            content: None,
            derived: false,
        });
        p.unplannable.push(crate::run::RESTORE_UNPLANNABLE.into());
        f.install(vec![p]);
        let record = f.jobs.load("job-test").remove(0);
        for (safe, code) in [(true, Code::Proved), (false, Code::Unplannable)] {
            let mut ctx = PlanCtx {
                tree: &mut f.tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                check: &Accept,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                salt: None,
                event_path: None,
                event: None,
                explain: false,
                prefilter: Prefilter::On,
                protected_from_git: false,
            };
            let mut evidence = Evidence::new(&record);
            assert_eq!(
                evaluate(
                    &f.spec,
                    &mut ctx,
                    &record,
                    true,
                    &mut evidence,
                    &mut Vec::new(),
                    (true, safe, None)
                )
                .code,
                code
            );
        }
    }

    #[test]
    fn mutant_planner_ignores_the_log_field_without_reason() {
        let log = |object: Option<String>| crate::log::LogRef {
            v: 1,
            created: 1,
            size: u64::from(object.is_some()) * 9,
            bytes: u64::from(object.is_some()) * 20,
            elided: 0,
            object,
        };
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.log = Some(log(Some("a".repeat(64))));
        assert!(p.unplannable.is_empty());
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(decision.detail.contains(crate::log::LOG_UNPLANNABLE));

        // The control: a command that printed nothing has no log object and is still planned.
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.log = Some(log(None));
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn record_status_orders_and_retires() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut r = f.jobs.load("job-test").remove(0);
        r.started = 101;
        r.created = 101;
        r.run = Some("2/1".into());
        r.status = Some(RecordStatus::Failed);
        r.failed = Some("sh-0".into());
        f.jobs.save("job-test", r.clone()).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Stale);
        r.status = Some(RecordStatus::Running);
        f.jobs.save("job-test", r.clone()).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        r.status = None;
        f.jobs.save("job-test", r.clone()).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        r.status = Some(RecordStatus::Passed);
        f.jobs.save("job-test", r).unwrap();
        assert_eq!(
            f.decide(BTreeMap::new()).evidence.unwrap().run.as_deref(),
            Some("2/1")
        );
    }
    #[test]
    fn age_ceiling_and_clock_skew() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.created = 49;
        f.install(vec![p.clone()]);
        for age in [Some(0), Some(500)] {
            f.spec.steps[0] = StepSpec::Traced {
                index: 1,
                key: "sh-0".into(),
                max_age: age,
                ignore: vec![],
            };
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
        }
        p.created = 400;
        replace_first(&mut f, p.clone());
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        p.created = 401;
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Expired);
    }
    #[test]
    fn plan_event_path_and_salted_environment() {
        let mut f = Fixture::new();
        let mut p = proof(vec![input("/tmp/plan-event", &file_id(b"event"))]);
        p.env.insert(
            "GITHUB_REF".into(),
            crate::run::env_hash("GITHUB_REF", "", Some(&b"salt"[..])),
        );
        f.install(vec![p]);
        let mut ctx = PlanCtx {
            tree: &mut f.tree,
            proofs: &f.proofs,
            jobs: &f.jobs,
            check: &Accept,
            now: 100,
            max_age: 50,
            github_vars: BTreeMap::from([("GITHUB_REF".into(), "".into())]),
            salt: Some(b"salt".to_vec()),
            event_path: Some("/tmp/plan-event".into()),
            event: Some(file_id(b"bad")),
            explain: false,
            prefilter: Prefilter::On,
            protected_from_git: false,
        };
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::InputChanged);
        ctx.event = Some(file_id(b"event"));
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::Proved);
        ctx.salt = None;
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::EnvChanged);
    }

    #[test]
    fn fresh_unhooked_recording_plans_a_skip() {
        let mut f = Fixture::new();
        let mut p = proof(vec![input("dir/a", &file_id(b"tracked"))]);
        p.env_relevance = Some(crate::env_relevance::record(
            &f.root,
            &p.inputs,
            &[],
            "",
            &[],
            &[],
            false,
        ));
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Proved);
        assert!(decision.skip);
    }

    #[test]
    fn planner_discards_legacy_hook_observations_before_evaluation() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env_relevance = Some(crate::env_relevance::EnvRelevance {
            reasons: BTreeMap::from([("GITHUB_HEAD_REF".into(), "read through a hook".into())]),
            complete: true,
            write_targets: Some(vec![]),
            hook_floor: Some(BTreeSet::from(["GITHUB_HEAD_REF".into()])),
            hook_enumeration_floor: Some(false),
            ..Default::default()
        });
        f.install(vec![p]);
        for vars in [
            BTreeMap::new(),
            BTreeMap::from([("GITHUB_HEAD_REF".into(), "feature".into())]),
        ] {
            let decision = f.decide(vars);
            assert_eq!(decision.code, Code::ProofMissing);
            assert!(!decision.skip);
        }
    }

    #[test]
    fn planner_distinguishes_forced_unset_from_empty_and_present() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env.insert("GITHUB_HEAD_REF".into(), "u".into());
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        for value in ["", "feature"] {
            let vars = BTreeMap::from([("GITHUB_HEAD_REF".to_string(), value.to_string())]);
            assert_eq!(f.decide(vars).code, Code::EnvChanged);
        }
        p.env.insert(
            "GITHUB_HEAD_REF".into(),
            crate::run::env_hash("GITHUB_HEAD_REF", "", None),
        );
        replace_first(&mut f, p.clone());
        assert_eq!(f.decide(BTreeMap::new()).code, Code::EnvChanged);
        assert_eq!(
            f.decide(BTreeMap::from([("GITHUB_HEAD_REF".into(), "".into())]))
                .code,
            Code::Proved
        );
        p.env.clear();
        p.env.insert("GITHUB_JOB".into(), "u".into());
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::EnvChanged);
    }
    #[cfg(unix)]
    #[test]
    fn exec_bit_is_part_of_the_id() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = Fixture::new();
        let hash = blake3::hash(b"tracked").to_hex().to_string();
        let mut p = proof(vec![input("dir/a", &crate::input::file_id(true, &hash))]);
        f.install(vec![p.clone()]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
        fs::set_permissions(f.root.join("dir/a"), fs::Permissions::from_mode(0o755)).unwrap();
        git(&f.root, &["add", "dir/a"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "mode",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        p.inputs[0].id = crate::input::file_id(false, &hash);
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }
    #[test]
    fn the_planner_never_assumes_a_name_the_recorder_excluded() {
        let mut f = Fixture::new();
        // A name the recorder left out is not an input: the planner neither checks its value nor
        // lists it among the environment it assumes.
        let mut p = proof(vec![]);
        p.env_excluded = vec!["CI_COMMIT_SHA".into()];
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Proved, "{}", decision.detail);
        let assumed = decision.evidence.unwrap().assumed_env;
        assert!(
            !assumed.contains(&"CI_COMMIT_SHA".to_string()),
            "{assumed:?}"
        );
    }
    #[test]
    fn planner_assumes_namespace_marker_gated_exclusion() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env_excluded = vec!["NSC_VM_ID".into()];
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Proved, "{}", decision.detail);
        assert!(decision
            .evidence
            .unwrap()
            .assumed_env
            .contains(&"NSC_VM_ID".into()));
    }

    #[test]
    fn planner_assumes_jenkins_marker_gated_exclusion() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env_excluded = vec!["EXECUTOR_NUMBER".into()];
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Proved, "{}", decision.detail);
        assert!(decision
            .evidence
            .unwrap()
            .assumed_env
            .contains(&"EXECUTOR_NUMBER".into()));
    }

    #[test]
    fn planner_distinguishes_learned_marker_and_legacy_exclusions() {
        let names = vec!["NSC_VM_ID".to_string()];
        let active = BTreeMap::from([("NSC_VM_ID".to_string(), 4)]);
        let learned = crate::volatile::plan(&names, "", &[], &active, &BTreeSet::new());
        let mut p = proof(vec![]);
        p.env_excluded = learned.excluded.into_iter().map(|(name, _)| name).collect();
        p.env_learned = Some(learned.learned);
        let mut f = Fixture::new();
        f.install(vec![p.clone()]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(
            decision.detail.contains("was learned"),
            "{}",
            decision.detail
        );

        let markers = BTreeSet::from(["NAMESPACE_GITHUB_RUNTIME".to_string()]);
        let curated = crate::volatile::plan(&names, "", &[], &active, &markers);
        p.env_excluded = curated.excluded.into_iter().map(|(name, _)| name).collect();
        p.env_learned = Some(curated.learned);
        replace_first(&mut f, p.clone());
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Proved, "{}", decision.detail);
        assert!(decision.evidence.unwrap().assumed_env.contains(&names[0]));

        p.env_learned = None;
        replace_first(&mut f, p);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(
            decision.detail.contains("provider marker"),
            "{}",
            decision.detail
        );
    }

    #[test]
    fn old_marker_exclusion_without_cause_evidence_remains_unplannable() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env_excluded.push("NSC_VM_ID".into());
        p.env_learned = None;
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(
            decision.detail.contains("provider marker"),
            "{}",
            decision.detail
        );
    }

    #[test]
    fn learned_provider_exclusion_is_unplannable_even_with_cause_evidence() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env_excluded.push("NSC_VM_ID".into());
        p.env_learned = Some(vec!["NSC_VM_ID".into()]);
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable);
        assert!(
            decision.detail.contains("was learned"),
            "{}",
            decision.detail
        );
    }

    #[test]
    fn marker_gated_names_are_assumed_whether_excluded_or_counted() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        for group in crate::volatile::GROUPS
            .iter()
            .filter(|group| !group.requires.is_empty())
        {
            let names = group.names.iter().map(|name| (*name).to_string()).chain(
                group
                    .prefixes
                    .iter()
                    .map(|prefix| format!("{prefix}EXAMPLE")),
            );
            for name in names {
                let mut excluded = proof(vec![]);
                excluded.env_excluded.push(name.clone());
                replace_first(&mut f, excluded);
                let excluded_decision = f.decide(BTreeMap::new());

                let mut counted = proof(vec![]);
                counted.env.insert(name.clone(), "recorded-hash".into());
                replace_first(&mut f, counted);
                let counted_decision = f.decide(BTreeMap::new());

                assert_eq!(
                    excluded_decision.code,
                    Code::Proved,
                    "{name}: {}",
                    excluded_decision.detail
                );
                assert_eq!(excluded_decision.code, counted_decision.code, "{name}");
                assert_eq!(excluded_decision.skip, counted_decision.skip, "{name}");
                assert!(
                    excluded_decision
                        .evidence
                        .unwrap()
                        .assumed_env
                        .contains(&name),
                    "{name}"
                );
                assert!(
                    counted_decision
                        .evidence
                        .unwrap()
                        .assumed_env
                        .contains(&name),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn marker_gated_groups_never_cover_verified_names() {
        for group in crate::volatile::GROUPS
            .iter()
            .filter(|group| !group.requires.is_empty())
        {
            for name in crate::gha::context::VERIFIED_VARS
                .iter()
                .copied()
                .chain(["GITHUB_JOB"])
            {
                assert!(!group.names.contains(&name), "{}: {name}", group.why);
                assert!(
                    !group.prefixes.iter().any(|prefix| name.starts_with(prefix)),
                    "{}: {name}",
                    group.why
                );
            }
        }
    }

    #[test]
    fn a_name_both_counted_and_excluded_makes_the_proof_unplannable() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.env.insert("CI_COMMIT_SHA".into(), "abc".into());
        p.env_excluded = vec!["CI_COMMIT_SHA".into()];
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable, "{}", decision.detail);
        assert!(
            decision.detail.contains("both counted and excluded"),
            "{}",
            decision.detail
        );
    }
    #[test]
    fn the_planner_refuses_a_proof_that_excluded_a_learned_name() {
        let mut f = Fixture::new();
        // A learned name is excluded only while its value looks like an identifier. The planner
        // cannot see that value, so it refuses to replay such an exclusion.
        let mut p = proof(vec![]);
        p.env_excluded = vec!["VOLATILE_LEARNED_NAME".into()];
        f.install(vec![p]);
        let decision = f.decide(BTreeMap::new());
        assert_eq!(decision.code, Code::Unplannable, "{}", decision.detail);
        assert!(decision.detail.contains("learned"), "{}", decision.detail);
    }
    #[test]
    fn checkout_conversion_attributes_are_checked_at_commit() {
        for (attribute, blocked) in [
            ("text eol=crlf", true),
            ("ident", true),
            ("filter=lfs", true),
            ("working-tree-encoding=UTF-16", true),
            ("text=auto", false),
            ("eol=lf", false),
        ] {
            let mut f = Fixture::new();
            fs::write(
                f.root.join(".gitattributes"),
                format!("dir/a {attribute}\n"),
            )
            .unwrap();
            git(&f.root, &["add", ".gitattributes"]);
            git(
                &f.root,
                &[
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-qm",
                    "attributes",
                ],
            );
            f.tree = GitTree::load(&f.root, "HEAD").unwrap();
            f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
            let d = f.decide(BTreeMap::new());
            assert_eq!(
                d.code,
                if blocked {
                    Code::Unplannable
                } else {
                    Code::Proved
                },
                "{attribute}: {}",
                d.detail
            );
        }
    }
    #[test]
    fn same_blob_is_read_once_and_missing_blob_is_error() {
        let mut f = Fixture::new();
        fs::write(f.root.join("dir/b"), b"tracked").unwrap();
        git(&f.root, &["add", "dir/b"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "same",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![
            input("dir/a", &file_id(b"tracked")),
            input("dir/b", &file_id(b"tracked")),
        ])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        assert_eq!(f.tree.blob_reads(), 1);
        let Entry::Blob { oid, .. } = f.tree.entry("dir/a").unwrap().clone() else {
            panic!("blob expected")
        };
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        fs::remove_file(f.root.join(".git/objects").join(&oid[..2]).join(&oid[2..])).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Error);
    }
    #[cfg(unix)]
    #[test]
    fn prior_mismatch_words() {
        use std::os::unix::fs::symlink;
        let mut f = Fixture::new();
        symlink("dir/a", f.root.join("link")).unwrap();
        git(&f.root, &["add", "link"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "link",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.outputs.push(input("dir/a", &file_id(b"new")));
        p.priors = Some(vec![input("dir/a", "a")]);
        f.install(vec![p.clone()]);
        for (path, expected, why, cause) in [
            ("dir/a", "a", "prior absent now file", Cause::PriorKind),
            ("missing", "fk", "prior file now absent", Cause::PriorKind),
            ("dir", "fk", "prior file now dir", Cause::PriorKind),
            ("dir/a", "d", "prior dir now file", Cause::PriorKind),
            ("dir/a", "xk", "prior exec bit changed", Cause::PriorExecBit),
            (
                "dir/a",
                "f:wrong",
                "prior content changed",
                Cause::PriorContent,
            ),
            (
                "link",
                "l:other",
                "prior link target changed",
                Cause::PriorLinkTarget,
            ),
        ] {
            p.outputs = vec![input(path, &file_id(b"new"))];
            p.priors = Some(vec![input(path, expected)]);
            replace_first(&mut f, p.clone());
            let d = f.decide(BTreeMap::new());
            assert_eq!(d.code, Code::PriorChanged);
            assert_eq!(d.mismatches[0].2, why);
            assert_cause(&d, cause, 1, Some(path));
        }
    }
    #[test]
    fn status_less_and_running_only_are_incomplete() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut r = f.jobs.load("job-test").remove(0);
        for status in [None, Some(RecordStatus::Running)] {
            r.status = status;
            f.jobs.save("job-test", r.clone()).unwrap();
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
        }
    }
    #[test]
    fn many_name_listing_matches_runtime_without_blob_reads() {
        let mut f = Fixture::new();
        for n in 0..2000 {
            fs::write(f.root.join("dir").join(format!("f{n:04}")), b"data").unwrap();
        }
        git(&f.root, &["add", "dir"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "listing",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let id = crate::input::identify(&f.root.join("dir"), true, true).unwrap();
        f.install(vec![proof(vec![input("dir", &id)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        assert_eq!(f.tree.blob_reads(), 0);
    }
    #[test]
    fn k_m12_output_under_a_file_ancestor() {
        let mut f = Fixture::new();
        fs::write(f.root.join("build"), b"file").unwrap();
        git(&f.root, &["add", "build"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "file",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.outputs.push(input("build/out", &file_id(b"ok")));
        p.priors = Some(vec![input("build/out", "a")]);
        f.install(vec![p, proof(vec![input("build/out", &file_id(b"ok"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::PriorChanged);
        assert!(d.detail.contains("parent of build/out is not a directory"));
        let mut p = proof(vec![]);
        p.outputs.push(input("build/out", &file_id(b"ok")));
        p.priors = Some(vec![input("build/out", "a"), input("build", "fk")]);
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
        let mut virtual_tree = VirtualTree {
            tree: &mut f.tree,
            overlay: BTreeMap::from([("build/out".into(), Some(file_id(b"ok")))]),
            erased: BTreeSet::new(),
            ignore: None,
        };
        assert!(matches!(virtual_tree.state("build/out"), Ok(State::Absent)));
    }
    #[test]
    fn k_n06_order_is_by_start_and_equal_failure_wins() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut passed = f.jobs.load("job-test").remove(0);
        passed.started = 100;
        passed.created = 500;
        f.jobs.save("job-test", passed.clone()).unwrap();
        let mut failed = passed;
        failed.started = 101;
        failed.created = 200;
        failed.run = Some("2/1".into());
        failed.status = Some(RecordStatus::Failed);
        f.jobs.save("job-test", failed.clone()).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Stale);
        failed.started = 100;
        f.jobs.save("job-test", failed).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Stale);
    }
    #[test]
    fn a_passing_run_after_the_failure_proves() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut failed = f.jobs.load("job-test").remove(0);
        failed.started = 90;
        failed.run = Some("2/1".into());
        failed.status = Some(RecordStatus::Failed);
        f.jobs.save("job-test", failed).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn k_n10_missing_plan_payload_mismatches() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("/tmp/event.json", &file_id(b"{}"))])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }
    #[test]
    fn k_n15_interim_refuses_removals() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut p = proof(vec![]);
        p.removed.push("dir/a".into());
        p.priors = None;
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[test]
    fn k_n17_removal_needs_a_prior() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut p = proof(vec![]);
        p.removed.push("dir/a".into());
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[test]
    fn k_n24_removed_dir_with_unnamed_overlay_entry() {
        let mut f = Fixture::new();
        let mut a = proof(vec![]);
        a.outputs.push(input("dir/new", &file_id(b"x")));
        a.priors = Some(vec![input("dir/new", "a")]);
        let mut b = proof(vec![]);
        b.removed = vec!["dir/a".into(), "dir".into()];
        b.priors = Some(vec![input("dir", "d"), input("dir/a", "fk")]);
        f.install(vec![a, b]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }
    #[cfg(unix)]
    #[test]
    fn k_n26_non_utf8_below_removed_dir() {
        use std::os::unix::ffi::OsStringExt;
        let mut f = Fixture::new();
        let oid = Command::new("git")
            .current_dir(&f.root)
            .env("HOME", &f.root)
            .env("XDG_CONFIG_HOME", f.root.join(".git/stoop-test-home"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["hash-object", "-w", "dir/a"])
            .output()
            .unwrap();
        assert!(oid.status.success());
        let mut cache = b"100644,".to_vec();
        cache.extend_from_slice(oid.stdout.trim_ascii());
        cache.extend_from_slice(b",dir/z\xff");
        let output = Command::new("git")
            .current_dir(&f.root)
            .env("HOME", &f.root)
            .env("XDG_CONFIG_HOME", f.root.join(".git/stoop-test-home"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["update-index", "--add", "--cacheinfo"])
            .arg(std::ffi::OsString::from_vec(cache))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "raw",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.removed.push("dir".into());
        p.priors = Some(vec![input("dir", "d"), input("dir/a", "fk")]);
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[cfg(unix)]
    #[test]
    fn k_n30_kind_only_prior_keeps_the_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let mut f = Fixture::new();
        fs::set_permissions(f.root.join("dir/a"), fs::Permissions::from_mode(0o755)).unwrap();
        git(&f.root, &["add", "dir/a"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "mode",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.outputs.push(input("dir/a", &file_id(b"new")));
        p.priors = Some(vec![input("dir/a", "fk")]);
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }
    #[test]
    fn k_g05_large_attributes_file() {
        let mut f = Fixture::new();
        let mut attrs = vec![b'#'; 1024 * 1024 + 1];
        attrs.extend_from_slice(b"\n*.sh text eol=crlf\n");
        fs::write(f.root.join(".gitattributes"), attrs).unwrap();
        fs::write(f.root.join("test.sh"), b"echo ok\n").unwrap();
        git(&f.root, &["add", ".gitattributes", "test.sh"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "attrs",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("test.sh", &file_id(b"echo ok\n"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Unplannable);
        assert!(d.detail.contains("eol=crlf"));
    }
    #[test]
    fn k_m02c_step_age_zero_is_the_ceiling() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        f.spec.steps[0] = StepSpec::Traced {
            index: 1,
            key: "sh-0".into(),
            max_age: Some(0),
            ignore: vec![],
        };
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn k_m23_root_listing_is_what_the_recorder_lists() {
        let mut f = Fixture::new();
        let id = crate::input::TrackedNames::read(&f.root)
            .unwrap()
            .listing_id(
                &f.root,
                &f.root,
                &crate::ignore::Ignore::new(&[], None, &[]),
            )
            .unwrap();
        f.install(vec![proof(vec![input(".", &id)])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn k_m30_unreadable_input_is_unplannable() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", "u")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[test]
    fn parent_deleted_after_recording_cannot_prove() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.outputs.push(input("build/out", &file_id(b"ok")));
        p.priors = Some(vec![input("build/out", "a")]);
        f.install(vec![p, proof(vec![input("build/out", &file_id(b"ok"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::PriorChanged);
        assert_cause(&d, Cause::PriorParent, 1, Some("build/out"));
        assert!(d.detail.contains("parent of build/out is not a directory"));
    }
    #[test]
    fn attributes_use_runner_macro_and_case_sensitive_patterns() {
        let mut f = Fixture::new();
        fs::write(
            f.root.join(".git/info/attributes"),
            b"[attr]winscript text eol=crlf\n",
        )
        .unwrap();
        fs::write(f.root.join(".gitattributes"), b"dir/a winscript\n").unwrap();
        git(&f.root, &["add", ".gitattributes"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "attrs",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Unplannable);
        assert!(d.detail.contains("eol=crlf"));
        fs::write(f.root.join(".git/info/attributes"), b"").unwrap();
        fs::write(
            f.root.join(".gitattributes"),
            b"dir/a text eol=crlf\ndir/A !eol\n",
        )
        .unwrap();
        git(&f.root, &["config", "core.ignorecase", "true"]);
        git(&f.root, &["add", ".gitattributes"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "case",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Unplannable);
        assert!(d.detail.contains("eol=crlf"));
    }
    #[test]
    fn invalid_input_identifiers_and_lossy_keys_are_rejected() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        for (path, id) in [
            ("dir/a", "file"),
            ("dir/\u{fffd}", "a"),
            ("/outside", "unknown"),
        ] {
            replace_first(&mut f, proof(vec![input(path, id)]));
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        }
    }
    #[test]
    fn unverified_detail_reports_matched_inputs() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut ctx = PlanCtx {
            tree: &mut f.tree,
            proofs: &f.proofs,
            jobs: &f.jobs,
            check: &super::super::spec::Unverified,
            now: 100,
            max_age: 50,
            github_vars: BTreeMap::new(),
            salt: None,
            event_path: None,
            event: None,
            explain: false,
            prefilter: Prefilter::On,
            protected_from_git: false,
        };
        let d = decide(&f.spec, &mut ctx);
        assert_eq!(d.code, Code::Unattested);
        assert!(d.detail.contains("the record's inputs matched"));
        ctx.max_age = 0;
        assert_eq!(decide(&f.spec, &mut ctx).code, Code::Error);
    }
    #[test]
    fn ten_thousand_outputs_and_removals_are_linear() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut p = proof(vec![]);
        for i in 0..5000 {
            let out = format!("out-{i:05}");
            let removed = format!("removed-{i:05}");
            p.outputs.push(input(&out, &file_id(b"x")));
            p.removed.push(removed.clone());
            p.priors
                .as_mut()
                .unwrap()
                .extend([input(&out, "a"), input(&removed, "a")]);
        }
        replace_first(&mut f, p);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn git_error_does_not_fall_through_to_older_record() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut newer = f.jobs.load("job-test").remove(0);
        let p = proof(vec![input("dir/a", &file_id(b"tracked"))]);
        f.proofs.save("sh-0", p.clone()).unwrap();
        newer.started = 101;
        newer.created = 101;
        newer.run = Some("2/1".into());
        newer.steps[0].proof = p.digest();
        f.jobs.save("job-test", newer).unwrap();
        let Entry::Blob { oid, .. } = f.tree.entry("dir/a").unwrap().clone() else {
            panic!("missing blob")
        };
        fs::remove_file(f.root.join(".git/objects").join(&oid[..2]).join(&oid[2..])).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Error);
    }
    #[cfg(unix)]
    #[test]
    fn nonregular_attributes_are_unplannable() {
        use std::os::unix::fs::symlink;
        let mut f = Fixture::new();
        symlink("dir/a", f.root.join(".gitattributes")).unwrap();
        git(&f.root, &["add", ".gitattributes"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "attrs",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Unplannable);
        assert!(d.detail.contains("not a regular file"));
    }
    #[test]
    fn k3_n06c_equal_started_failed_lower_run_id() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut passed = f.jobs.load("job-test").remove(0);
        passed.started = 100;
        passed.run = Some("5/1".into());
        f.jobs.save("job-test", passed.clone()).unwrap();
        let mut failed = passed;
        failed.run = Some("3/1".into());
        failed.status = Some(RecordStatus::Failed);
        f.jobs.save("job-test", failed).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Stale);
    }
    #[test]
    fn k3_p04_removed_temp_file_parent() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.removed.push("tmp/scratch".into());
        p.priors = Some(vec![input("tmp/scratch", "a")]);
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }
    #[test]
    fn k3_e02_legacy_record_never_proves() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let mut record = f.jobs.load("job-test").remove(0);
        record.started = 0;
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Incomplete);
    }
    #[test]
    fn k3_i03_lossy_prior_and_output_keys() {
        let mut f = Fixture::new();
        let mut p = proof(vec![]);
        p.outputs.push(input("x\u{fffd}", &file_id(b"x")));
        p.priors = Some(vec![input("x\u{fffd}", "a")]);
        f.install(vec![p]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
    }
    #[test]
    fn k3_o02_invalid_output_id() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        for id in ["u", "a", "fk"] {
            let mut p = proof(vec![]);
            p.outputs.push(input("out", id));
            p.priors = Some(vec![input("out", "a")]);
            replace_first(&mut f, p);
            assert_eq!(f.decide(BTreeMap::new()).code, Code::Unplannable);
        }
    }
    #[test]
    fn k3_pf3_sibling_prefix_in_erased() {
        let mut f = Fixture::new();
        fs::write(f.root.join("a"), b"a").unwrap();
        fs::write(f.root.join("ab"), b"ab").unwrap();
        git(&f.root, &["add", "a", "ab"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "files",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.removed.push("a".into());
        p.priors = Some(vec![input("a", "fk")]);
        f.install(vec![p, proof(vec![input("ab", "a")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
    }
    #[test]
    fn k3_pf6_sibling_prefix_in_present_descendant() {
        let mut f = Fixture::new();
        let mut a = proof(vec![]);
        a.outputs.push(input("ab", &file_id(b"x")));
        a.priors = Some(vec![input("ab", "a")]);
        f.install(vec![a, proof(vec![input("a", "d")])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::InputChanged);
        fs::create_dir(f.root.join("a")).unwrap();
        fs::write(f.root.join("a/.keep"), b"").unwrap();
        git(&f.root, &["add", "a"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "add a",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
        fs::remove_dir_all(f.root.join("a")).unwrap();
        git(&f.root, &["add", "-A", "a"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "remove a",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut p = proof(vec![]);
        p.outputs.push(input("a/out", &file_id(b"o")));
        p.priors = Some(vec![input("a/out", "a")]);
        f.proofs.save("sh-1", p.clone()).unwrap();
        let mut record = f.jobs.load("job-test").remove(0);
        record.steps[1].proof = p.digest();
        f.jobs.save("job-test", record).unwrap();
        assert_eq!(f.decide(BTreeMap::new()).code, Code::PriorChanged);
    }
    #[test]
    fn k3_g15_pf5_removal_next_to_prefix_siblings() {
        let mut f = Fixture::new();
        fs::create_dir_all(f.root.join("D")).unwrap();
        fs::create_dir_all(f.root.join("D-old")).unwrap();
        fs::write(f.root.join("D/a"), b"a").unwrap();
        fs::write(f.root.join("D-old/b"), b"b").unwrap();
        git(&f.root, &["add", "D", "D-old"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "dirs",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut a = proof(vec![]);
        a.outputs.push(input("D2", &file_id(b"x")));
        a.priors = Some(vec![input("D2", "a")]);
        let mut b = proof(vec![]);
        b.removed = vec!["D/a".into(), "D".into()];
        b.priors = Some(vec![input("D", "d"), input("D/a", "fk")]);
        f.install(vec![a, b]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn k3_pf4_overlay_sibling_survives() {
        let mut f = Fixture::new();
        fs::write(f.root.join("a"), b"a").unwrap();
        git(&f.root, &["add", "a"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "file",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let mut a = proof(vec![]);
        a.outputs.push(input("ab", &file_id(b"x")));
        a.priors = Some(vec![input("ab", "a")]);
        let mut b = proof(vec![]);
        b.removed.push("a".into());
        b.priors = Some(vec![input("a", "fk")]);
        f.install(vec![a, b, proof(vec![input("ab", &file_id(b"x"))])]);
        assert_eq!(f.decide(BTreeMap::new()).code, Code::Proved);
    }
    #[test]
    fn global_attributes_macro_is_checked() {
        let mut f = Fixture::new();
        let home = f.root.join(".git/macro-home");
        let attrs = home.join(".config/git/attributes");
        fs::create_dir_all(attrs.parent().unwrap()).unwrap();
        fs::write(&attrs, b"[attr]winscript text eol=crlf\n").unwrap();
        fs::write(f.root.join(".gitattributes"), b"dir/a winscript\n").unwrap();
        git(&f.root, &["add", ".gitattributes"]);
        git(
            &f.root,
            &[
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-qm",
                "attrs",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.tree.set_test_home(home);
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        let d = f.decide(BTreeMap::new());
        assert_eq!(d.code, Code::Unplannable);
        assert!(d.detail.contains("eol=crlf"));
    }
    #[test]
    fn composite_checks_attestation_action_movement_and_signed_age() {
        use crate::attest::tests as a;
        use crate::gha::resolve::{ActionCheck, Resolver};
        use crate::plan::Composite;
        use std::cell::{Cell, RefCell};
        struct Local(RefCell<String>, Cell<usize>);
        impl Resolver for Local {
            fn commit(&self, _: &str, _: &str, _: &str) -> Result<String, String> {
                self.1.set(self.1.get() + 1);
                Ok(self.0.borrow().clone())
            }
            fn action_tree(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: std::time::Instant,
            ) -> Result<std::rc::Rc<crate::gha::actions::Tree>, String> {
                Ok(std::rc::Rc::new(crate::gha::actions::fixture_tree()))
            }
            fn runner_copy(
                &self,
                _: &str,
                _: &str,
                _: &str,
                _: std::time::Instant,
            ) -> Result<crate::gha::actions::Tree, String> {
                Ok(crate::gha::actions::fixture_tree())
            }
        }
        let mut f = Fixture::new();
        let mut p = proof(vec![input("dir/a", &file_id(b"tracked"))]);
        p.created = a::NOW;
        f.install(vec![p.clone()]);
        f.spec.steps.insert(
            0,
            StepSpec::Neutral {
                index: 1,
                what: "actions/checkout@v4".into(),
            },
        );
        f.spec.key = Some(a::JOB.into());
        f.spec.path = a::PATH.into();
        f.spec.actions = vec!["example/tool@v1".into()];
        let mut record = a::record();
        record.steps[0].key = "sh-0".into();
        record.steps[0].proof = p.digest();
        let verifier = a::verifier();
        let resolver = Local(
            RefCell::new("1111111111111111111111111111111111111111".into()),
            Cell::new(0),
        );
        record.actions = crate::gha::actions::capture(&f.spec.actions, &resolver, false).unwrap();
        resolver.1.set(0);
        let evaluate = |f: &mut Fixture, record: &JobRecord, resolver: &Local| {
            f.jobs.save(a::JOB, record.clone()).unwrap();
            let actions = ActionCheck::new(resolver);
            let check = Composite {
                verifier: &verifier,
                actions: &actions,
                proofs: &f.proofs,
                now: a::NOW,
                ceiling: a::CEILING,
            };
            decide(
                &f.spec,
                &mut PlanCtx {
                    tree: &mut f.tree,
                    proofs: &f.proofs,
                    jobs: &f.jobs,
                    check: &check,
                    now: a::NOW,
                    max_age: a::CEILING,
                    github_vars: BTreeMap::new(),
                    salt: None,
                    event_path: None,
                    event: None,
                    explain: false,
                    prefilter: Prefilter::On,
                    protected_from_git: false,
                },
            )
        };
        let d = evaluate(&mut f, &record, &resolver);
        assert_eq!(d.code, Code::Unattested);
        assert!(d.detail.contains("the record's inputs matched"));
        assert_eq!(
            resolver.1.get(),
            0,
            "unattested records must not resolve actions"
        );
        record.attest = Some(a::signed(&record, |_| {}, "test-key-1", a::KEY_1));
        assert_eq!(evaluate(&mut f, &record, &resolver).code, Code::Proved);
        *resolver.0.borrow_mut() = "2222222222222222222222222222222222222222".into();
        let d = evaluate(&mut f, &record, &resolver);
        assert_eq!(d.code, Code::ActionMoved);
        assert!(d.detail.contains("the record's inputs matched"));
        *resolver.0.borrow_mut() = "1111111111111111111111111111111111111111".into();
        assert_eq!(evaluate(&mut f, &record, &resolver).code, Code::Proved);
        if let StepSpec::Traced { max_age, .. } = &mut f.spec.steps[1] {
            *max_age = Some(60);
        }
        record.attest = Some(a::signed(
            &record,
            |claims| {
                claims["iat"] = serde_json::json!(a::NOW - 120);
                claims["nbf"] = serde_json::json!(a::NOW - 120);
            },
            "test-key-1",
            a::KEY_1,
        ));
        assert_eq!(evaluate(&mut f, &record, &resolver).code, Code::Expired);
        if let StepSpec::Traced { max_age, .. } = &mut f.spec.steps[1] {
            *max_age = None;
        }
        record.attest = Some(a::signed(&record, |_| {}, "test-key-1", a::KEY_1));
        let mut newer = record.clone();
        newer.run = Some("124/1".into());
        newer.started = a::NOW * 1000;
        *resolver.0.borrow_mut() = "2222222222222222222222222222222222222222".into();
        newer.actions = crate::gha::actions::capture(&f.spec.actions, &resolver, false).unwrap();
        *resolver.0.borrow_mut() = "1111111111111111111111111111111111111111".into();
        newer.attest = Some(a::signed(
            &newer,
            |claims| claims["run_id"] = serde_json::json!("124"),
            "test-key-1",
            a::KEY_1,
        ));
        f.jobs.save(a::JOB, newer).unwrap();
        let reverted = evaluate(&mut f, &record, &resolver);
        assert_eq!(reverted.code, Code::Proved);
        assert_eq!(reverted.evidence.unwrap().run.as_deref(), Some("123/1"));
        let mut failed = record.clone();
        failed.run = Some("125/1".into());
        failed.started = (a::NOW - 60) * 1000;
        failed.status = Some(RecordStatus::Failed);
        failed.failed = Some("sh-0".into());
        failed.attest = Some(a::signed(
            &failed,
            |claims| claims["run_id"] = serde_json::json!("125"),
            "test-key-1",
            a::KEY_1,
        ));
        f.jobs.save(a::JOB, failed).unwrap();
        record.started = (a::NOW + 1_000_000) * 1000;
        record.attest = Some(a::signed(
            &record,
            |claims| {
                claims["iat"] = serde_json::json!(a::NOW - 1000);
                claims["nbf"] = serde_json::json!(a::NOW - 1000);
            },
            "test-key-1",
            a::KEY_1,
        ));
        assert_eq!(evaluate(&mut f, &record, &resolver).code, Code::Stale);
    }
    fn clean_basis() -> crate::oid_attrs::OidBasis {
        crate::oid_attrs::OidBasis {
            text: "unspecified".into(),
            eol: "unspecified".into(),
            filter: "unspecified".into(),
            ident: "unspecified".into(),
            working_tree_encoding: "unspecified".into(),
            export_subst: "unspecified".into(),
            crlf: "unspecified".into(),
            autocrlf: "unset".into(),
        }
    }
    /// An input the recorder would write for a regular file it read once.
    fn with_oid(path: &str, id: &str, oid: &str) -> Input {
        Input {
            path: path.into(),
            id: id.into(),
            oid: Some(oid.into()),
            oid_basis: Some(clean_basis()),
        }
    }
    fn git_stdout(root: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .current_dir(root)
            .env("HOME", root)
            .env("XDG_CONFIG_HOME", root.join(".git/stoop-test-home"))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end()
            .to_owned()
    }
    /// The `sha1:` blob id git gives `bytes`, as the recorder writes it.
    fn blob_oid_of(root: &Path, bytes: &[u8]) -> String {
        use std::io::Write;
        let mut child = Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(["hash-object", "--no-filters", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        let output = child.wait_with_output().unwrap();
        format!("sha1:{}", String::from_utf8(output.stdout).unwrap().trim())
    }
    /// The `sha1:` blob id of `path` at HEAD, as git's tree names it.
    fn tree_oid(root: &Path, path: &str) -> String {
        let hex = git_stdout(root, &["rev-parse", &format!("HEAD:{path}")]);
        format!("sha1:{hex}")
    }
    fn commit_all(root: &Path, message: &str) {
        git(root, &["add", "-A"]);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                message,
            ],
        );
    }
    /// Delete a loose blob, so that reading it would need a fetch.
    fn drop_loose_blob(root: &Path, oid: &str) {
        let hex = oid.trim_start_matches("sha1:");
        let (dir, file) = hex.split_at(2);
        fs::remove_file(root.join(".git/objects").join(dir).join(file)).unwrap();
    }
    fn outcome(f: &mut Fixture, prefilter: Prefilter) -> Outcome {
        let record = f.jobs.load("job-test").remove(0);
        evaluate_record(
            &f.spec,
            &mut PlanCtx {
                tree: &mut f.tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                check: &Accept,
                salt: None,
                event_path: None,
                event: None,
                explain: false,
                prefilter,
                protected_from_git: false,
            },
            &record,
        )
    }

    #[test]
    fn blob_id_match_proves_without_reading_blobs() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (1, 0, 0)
        );
    }
    #[test]
    fn blob_id_match_needs_no_blob_in_a_blobless_clone() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        drop_loose_blob(&f.root, &oid);
        git(&f.root, &["config", "remote.origin.promisor", "true"]);
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(o.counts.by_oid, 1);
        assert_eq!(f.tree.blob_reads(), 0);
        assert_eq!(f.tree.fetched_objects(), 0);
    }
    #[test]
    fn blob_id_mismatch_is_changed_without_reading_blobs_in_either_mode() {
        let mut f = Fixture::new();
        let old = blob_oid_of(&f.root, b"old");
        f.install(vec![proof(vec![with_oid("dir/a", &file_id(b"old"), &old)])]);
        let on = outcome(&mut f, Prefilter::On);
        assert_eq!(on.decision.code, Code::InputChanged);
        assert_eq!(
            on.decision.mismatches,
            vec![(1, "dir/a".to_string(), "changed".to_string())]
        );
        assert_eq!((on.counts.by_oid, on.counts.blob_reads), (1, 0));
        let off = outcome(&mut f, Prefilter::Off);
        assert_eq!(off.decision.code, Code::InputChanged);
        assert_eq!(off.counts.by_oid, 0);
    }
    #[test]
    fn null_oid_falls_back_to_hashing() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![input("dir/a", &file_id(b"tracked"))])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 1, 1)
        );
        assert_eq!(o.counts.declined.get("oid-unavailable"), Some(&1));
    }
    #[test]
    fn oid_without_basis_and_basis_without_oid_fall_back() {
        for (with_oid_value, with_basis) in [(true, false), (false, true)] {
            let mut f = Fixture::new();
            let oid = tree_oid(&f.root, "dir/a");
            let recorded = Input {
                path: "dir/a".into(),
                id: file_id(b"tracked"),
                oid: with_oid_value.then(|| oid.clone()),
                oid_basis: with_basis.then(clean_basis),
            };
            f.install(vec![proof(vec![recorded])]);
            let o = outcome(&mut f, Prefilter::On);
            assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
            assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 1));
            assert_eq!(o.counts.declined.get("oid-unavailable"), Some(&1));
        }
    }
    #[test]
    fn conversion_at_rev_is_unplannable_before_blob_ids() {
        let mut f = Fixture::new();
        fs::write(f.root.join(".gitattributes"), "dir/a text eol=crlf\n").unwrap();
        commit_all(&f.root, "attributes");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Unplannable, "{}", o.decision.detail);
        assert!(
            o.decision.detail.contains("eol=crlf"),
            "{}",
            o.decision.detail
        );
        assert_eq!(o.counts.by_oid, 0);
    }
    #[test]
    fn recorded_conversion_or_autocrlf_falls_back_to_hashing() {
        type BasisEdit = fn(&mut crate::oid_attrs::OidBasis);
        let cases: [(&str, BasisEdit); 5] = [
            ("eol", |b| b.eol = "crlf".into()),
            ("text", |b| b.text = "set".into()),
            ("filter", |b| b.filter = "lfs".into()),
            ("autocrlf input", |b| b.autocrlf = "input".into()),
            ("autocrlf true", |b| b.autocrlf = "true".into()),
        ];
        for (name, change) in cases {
            let mut f = Fixture::new();
            let oid = tree_oid(&f.root, "dir/a");
            let mut basis = clean_basis();
            change(&mut basis);
            let recorded = Input {
                path: "dir/a".into(),
                id: file_id(b"tracked"),
                oid: Some(oid),
                oid_basis: Some(basis),
            };
            f.install(vec![proof(vec![recorded])]);
            let o = outcome(&mut f, Prefilter::On);
            assert_eq!(
                o.decision.code,
                Code::Proved,
                "{name}: {}",
                o.decision.detail
            );
            assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 1), "{name}");
            assert_eq!(o.counts.declined.get("conversion"), Some(&1), "{name}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn exec_bit_mismatch_with_equal_blob_id_is_changed() {
        use std::os::unix::fs::PermissionsExt;
        let cases = [("dir/a", "x:"), ("dir/run", "f:")];
        for (path, prefix) in cases {
            let mut f = Fixture::new();
            fs::write(f.root.join("dir/run"), b"tracked").unwrap();
            fs::set_permissions(f.root.join("dir/run"), fs::Permissions::from_mode(0o755)).unwrap();
            commit_all(&f.root, "exec");
            f.tree = GitTree::load(&f.root, "HEAD").unwrap();
            let oid = tree_oid(&f.root, path);
            let hash = &file_id(b"tracked")[2..];
            f.install(vec![proof(vec![with_oid(
                path,
                &format!("{prefix}{hash}"),
                &oid,
            )])]);
            let o = outcome(&mut f, Prefilter::On);
            assert_eq!(o.decision.code, Code::InputChanged, "{path}");
            assert_eq!(
                o.decision.mismatches,
                vec![(1, path.to_string(), "changed".to_string())],
                "{path}"
            );
            assert_eq!(
                (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
                (0, 1, 1),
                "{path}"
            );
            assert_eq!(o.counts.declined.get("mode"), Some(&1), "{path}");
        }
    }
    #[cfg(unix)]
    #[test]
    fn symlink_blob_id_is_derived_from_the_recorded_target() {
        let mut f = Fixture::new();
        std::os::unix::fs::symlink("dir/a", f.root.join("link")).unwrap();
        commit_all(&f.root, "link");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("link", "l:dir/a")])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (1, 0, 0)
        );
    }
    #[cfg(unix)]
    #[test]
    fn symlink_with_another_target_is_changed_without_reading() {
        let mut f = Fixture::new();
        std::os::unix::fs::symlink("dir/a", f.root.join("link")).unwrap();
        commit_all(&f.root, "link");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("link", "l:dir/other")])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::InputChanged, "{}", o.decision.detail);
        assert_eq!((o.counts.by_oid, o.counts.blob_reads), (1, 0));
    }
    #[cfg(unix)]
    #[test]
    fn symlink_target_with_replacement_character_reads_the_blob() {
        use std::os::unix::ffi::OsStrExt;
        let mut f = Fixture::new();
        let target = std::ffi::OsStr::from_bytes(b"d\xffr");
        std::os::unix::fs::symlink(target, f.root.join("link")).unwrap();
        commit_all(&f.root, "lossy link");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("link", "l:d\u{fffd}r")])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 1, 1)
        );
        assert_eq!(o.counts.declined.get("oid-unavailable"), Some(&1));
    }
    #[test]
    fn gitlink_entry_is_never_compared_by_blob_id() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        let hex = oid.trim_start_matches("sha1:").to_owned();
        let cacheinfo = format!("160000,{hex},sub");
        git(
            &f.root,
            &["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
        );
        git(
            &f.root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                "gitlink",
            ],
        );
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![with_oid(
            "sub",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::InputChanged, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 0, 0)
        );
    }
    #[test]
    fn sha256_repository_never_uses_blob_ids() {
        let mut f = Fixture::new_with(&["init", "-q", "--object-format=sha256"]);
        let sha1 = format!("sha1:{}", "0123456789abcdef0123456789abcdef01234567");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &sha1,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 1, 1)
        );
        assert_eq!(o.counts.declined.get("object-format"), Some(&1));
    }
    #[test]
    fn missing_entry_and_renamed_path_are_removed_without_reading() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "gone/file",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::InputChanged);
        assert_eq!(
            o.decision.mismatches[0],
            (1, "gone/file".to_string(), "removed".to_string())
        );
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 0, 0)
        );
        let mut g = Fixture::new();
        git(&g.root, &["mv", "dir/a", "dir/b"]);
        commit_all(&g.root, "rename");
        g.tree = GitTree::load(&g.root, "HEAD").unwrap();
        let moved = tree_oid(&g.root, "dir/b");
        g.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &moved,
        )])]);
        let r = outcome(&mut g, Prefilter::On);
        assert_eq!(r.decision.code, Code::InputChanged);
        assert_eq!(r.decision.mismatches[0].2, "removed");
        assert_eq!((r.counts.by_oid, r.counts.blob_reads), (0, 0));
    }
    #[test]
    fn foreign_or_malformed_recorded_oids_fall_back_to_hashing() {
        let hex = "0123456789abcdef0123456789abcdef01234567";
        let cases = [
            ("sha256 tag", format!("sha256:{}", "0".repeat(64))),
            ("uppercase", format!("sha1:{}", hex.to_uppercase())),
            ("truncated", format!("sha1:{}", &hex[..38])),
            ("bare hex", hex.to_owned()),
        ];
        for (name, oid) in cases {
            let mut f = Fixture::new();
            f.install(vec![proof(vec![with_oid(
                "dir/a",
                &file_id(b"tracked"),
                &oid,
            )])]);
            let o = outcome(&mut f, Prefilter::On);
            assert_eq!(
                o.decision.code,
                Code::Proved,
                "{name}: {}",
                o.decision.detail
            );
            assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 1), "{name}");
            assert_eq!(o.counts.declined.get("object-format"), Some(&1), "{name}");
        }
    }
    #[test]
    fn malformed_content_id_is_not_shortcut() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid("dir/a", "f:not-hex", &oid)])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::InputChanged);
        assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 1));
        assert_eq!(o.counts.declined.get("id-malformed"), Some(&1));
    }
    #[test]
    fn prior_blob_ids_are_compared_without_reads() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        let mut p = proof(vec![]);
        p.outputs = vec![input("dir/a", &file_id(b"new"))];
        p.priors = Some(vec![with_oid("dir/a", &file_id(b"tracked"), &oid)]);
        f.install(vec![p]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (
                o.counts.priors,
                o.counts.by_oid,
                o.counts.hashed,
                o.counts.blob_reads
            ),
            (1, 1, 0, 0)
        );
    }
    #[test]
    fn changed_prior_blob_id_is_prior_changed_without_reads() {
        let mut f = Fixture::new();
        let old = blob_oid_of(&f.root, b"old");
        let mut p = proof(vec![]);
        p.outputs = vec![input("dir/a", &file_id(b"new"))];
        p.priors = Some(vec![with_oid("dir/a", &file_id(b"old"), &old)]);
        f.install(vec![p]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::PriorChanged, "{}", o.decision.detail);
        assert!(
            o.decision.detail.contains("prior content changed"),
            "{}",
            o.decision.detail
        );
        assert_eq!((o.counts.by_oid, o.counts.blob_reads), (1, 0));
    }
    #[test]
    fn overlay_paths_ignore_blob_ids() {
        let mut f = Fixture::new();
        let mut first = proof(vec![]);
        first.outputs.push(input("dir/a", &file_id(b"generated")));
        let wrong = blob_oid_of(&f.root, b"other");
        f.install(vec![
            first,
            proof(vec![with_oid("dir/a", &file_id(b"generated"), &wrong)]),
        ]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.overlay, o.counts.by_oid, o.counts.hashed),
            (1, 0, 0)
        );
    }
    #[test]
    fn inconsistent_pair_is_outside_the_domain_and_check_flags_it() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"other"),
            &oid,
        )])]);
        assert_eq!(outcome(&mut f, Prefilter::On).decision.code, Code::Proved);
        assert_eq!(
            outcome(&mut f, Prefilter::Off).decision.code,
            Code::InputChanged
        );
        let check = outcome(&mut f, Prefilter::Check).decision;
        assert_eq!(check.code, Code::Error, "{}", check.detail);
        assert!(check.detail.contains("disagrees"), "{}", check.detail);
    }
    #[test]
    fn check_mode_accepts_a_consistent_record() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::Check);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(o.counts.by_oid, 1);
    }
    #[test]
    fn off_mode_hashes_every_comparison() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::Off);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!(
            (o.counts.by_oid, o.counts.hashed, o.counts.blob_reads),
            (0, 1, 1)
        );
        assert!(o.counts.declined.is_empty());
    }
    #[cfg(unix)]
    #[test]
    fn recorded_file_id_against_a_tree_link_takes_the_existing_path() {
        let mut f = Fixture::new();
        std::os::unix::fs::symlink("dir/a", f.root.join("link")).unwrap();
        commit_all(&f.root, "link");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "link",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::InputChanged, "{}", o.decision.detail);
        assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 0));
    }
    #[cfg(unix)]
    #[test]
    fn sha256_repository_never_derives_link_blob_ids() {
        let mut f = Fixture::new_with(&["init", "-q", "--object-format=sha256"]);
        std::os::unix::fs::symlink("dir/a", f.root.join("link")).unwrap();
        commit_all(&f.root, "link");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![input("link", "l:dir/a")])]);
        let o = outcome(&mut f, Prefilter::On);
        assert_eq!(o.decision.code, Code::Proved, "{}", o.decision.detail);
        assert_eq!((o.counts.by_oid, o.counts.hashed), (0, 1));
        assert_eq!(o.counts.declined.get("object-format"), Some(&1));
    }
    #[test]
    fn explain_notes_name_each_blob_id_match_and_decline() {
        let mut f = Fixture::new();
        f.install(vec![proof(vec![])]);
        let record = f.jobs.load("job-test").remove(0);
        let mut evidence = Evidence::new(&record);
        let mut notes = Vec::new();
        let compared = |id: &str, content, declined| Answer::compared(id.into(), content, declined);
        count(
            &mut evidence,
            &mut notes,
            true,
            2,
            "dir/a",
            &compared("f:x", Content::Oid, None),
        );
        count(
            &mut evidence,
            &mut notes,
            true,
            2,
            "dir/b",
            &compared("f:y", Content::Hashed, Some("mode")),
        );
        count(
            &mut evidence,
            &mut notes,
            true,
            2,
            "dir/c",
            &compared("f:z", Content::Hashed, Some("oid-unavailable")),
        );
        assert_eq!(
            notes,
            vec![
                "step 2: dir/a: matched by blob id".to_string(),
                "step 2: dir/b: blob id not used: mode".to_string(),
            ]
        );
        assert_eq!((evidence.by_oid, evidence.hashed), (1, 2));
        assert_eq!(evidence.declined.get("mode"), Some(&1));
        assert_eq!(evidence.declined.get("oid-unavailable"), Some(&1));
    }
    /// Check compares where the two modes stop, not only their codes. Both refuse this record
    /// with `input-changed`. On trusts the blob id of `dir/a` and reaches `nope`, which is absent.
    /// Off hashes `dir/a` first and finds it changed. Check must report that the modes disagree.
    #[test]
    fn check_refuses_when_the_modes_stop_at_different_inputs() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![
            with_oid("dir/a", &file_id(b"old"), &oid),
            input("nope", &file_id(b"gone")),
        ])]);
        let on = outcome(&mut f, Prefilter::On).decision;
        let off = outcome(&mut f, Prefilter::Off).decision;
        assert_eq!(on.code, Code::InputChanged, "{}", on.detail);
        assert_eq!(off.code, Code::InputChanged, "{}", off.detail);
        assert_eq!(
            on.mismatches,
            vec![(1, "nope".to_string(), "removed".to_string())]
        );
        assert_eq!(
            off.mismatches,
            vec![(1, "dir/a".to_string(), "changed".to_string())]
        );
        let check = outcome(&mut f, Prefilter::Check).decision;
        assert_eq!(check.code, Code::Error, "{}", check.detail);
        assert!(check.detail.contains("disagrees"), "{}", check.detail);
    }
    /// Check also compares the step where each mode stopped. The two refuse with the same detail
    /// and the same path, so only the step tells them apart. Step 1 holds a prior whose blob id
    /// matches the tree but whose content id does not: On trusts it and moves on, and Off hashes
    /// it and stops there. Step 2 names other bytes, where On stops.
    #[test]
    fn check_refuses_when_the_modes_stop_at_different_steps() {
        let mut f = Fixture::new();
        let tree = tree_oid(&f.root, "dir/a");
        let other = blob_oid_of(&f.root, b"other");
        let mut first = proof(vec![]);
        first.priors = Some(vec![with_oid("dir/a", &file_id(b"old"), &tree)]);
        let mut second = proof(vec![]);
        second.priors = Some(vec![with_oid("dir/a", &file_id(b"tracked"), &other)]);
        f.install(vec![first, second]);
        let on = outcome(&mut f, Prefilter::On).decision;
        let off = outcome(&mut f, Prefilter::Off).decision;
        assert_eq!(on.code, Code::PriorChanged, "{}", on.detail);
        assert_eq!(off.code, Code::PriorChanged, "{}", off.detail);
        assert_cause(&on, Cause::PriorContent, 2, Some("dir/a"));
        assert_eq!(on.safe_reason(None), "prior-changed: prior-content, step 2");
        assert_eq!(on.detail, off.detail);
        assert_eq!(
            on.mismatches,
            vec![(2, "dir/a".to_string(), "prior content changed".to_string())]
        );
        assert_eq!(
            off.mismatches,
            vec![(1, "dir/a".to_string(), "prior content changed".to_string())]
        );
        let check = outcome(&mut f, Prefilter::Check).decision;
        assert_eq!(check.code, Code::Error, "{}", check.detail);
        assert!(check.detail.contains("disagrees"), "{}", check.detail);
    }
    /// Counts describe one evaluation. A pass that reads no blob reports none, even when an
    /// earlier pass on the same tree read one.
    #[test]
    fn blob_reads_are_counted_per_pass_on_a_shared_tree() {
        let mut f = Fixture::new();
        let oid = tree_oid(&f.root, "dir/a");
        f.install(vec![proof(vec![with_oid(
            "dir/a",
            &file_id(b"tracked"),
            &oid,
        )])]);
        let off = outcome(&mut f, Prefilter::Off);
        assert_eq!(
            (off.counts.by_oid, off.counts.hashed, off.counts.blob_reads),
            (0, 1, 1)
        );
        let on = outcome(&mut f, Prefilter::On);
        assert_eq!(on.decision.code, Code::Proved, "{}", on.decision.detail);
        assert_eq!(
            (on.counts.by_oid, on.counts.hashed, on.counts.blob_reads),
            (1, 0, 0)
        );
    }
    /// The modes can fail at different inputs. `dir/a` matches its blob by id, so On never reads
    /// it and fails at `dir/c`, whose blob is missing. Off reads `dir/a` first and fails there.
    /// Both return `error` with no mismatch, so only the detail tells them apart.
    #[test]
    fn check_refuses_when_the_modes_fail_at_different_inputs() {
        let mut f = Fixture::new();
        fs::write(f.root.join("dir/c"), b"c").unwrap();
        commit_all(&f.root, "second file");
        let a = tree_oid(&f.root, "dir/a");
        let c = tree_oid(&f.root, "dir/c");
        drop_loose_blob(&f.root, &a);
        drop_loose_blob(&f.root, &c);
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![
            with_oid("dir/a", &file_id(b"tracked"), &a),
            input("dir/c", &file_id(b"c")),
        ])]);
        let on = outcome(&mut f, Prefilter::On).decision;
        let off = outcome(&mut f, Prefilter::Off).decision;
        assert_eq!(on.code, Code::Error, "{}", on.detail);
        assert_eq!(off.code, Code::Error, "{}", off.detail);
        assert!(on.detail.contains("dir/c"), "{}", on.detail);
        assert!(off.detail.contains("dir/a"), "{}", off.detail);
        let check = outcome(&mut f, Prefilter::Check).decision;
        assert_eq!(check.code, Code::Error, "{}", check.detail);
        assert!(check.detail.contains("disagrees"), "{}", check.detail);
    }
    fn commit_index(root: &Path, message: &str) {
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-qm",
                message,
            ],
        );
    }
    #[cfg(unix)]
    /// A xorshift generator, so a corpus run reproduces from its seed.
    struct Rng(u64);
    #[cfg(unix)]
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }
    #[cfg(unix)]
    /// The repository shapes the corpus draws records from.
    #[derive(Clone, Copy, Debug)]
    enum Corpus {
        Plain,
        Links,
        Attributes,
        Gitlink,
    }
    #[cfg(unix)]
    fn corpus_fixture(kind: Corpus) -> Fixture {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let mut f = Fixture::new();
        let root = f.root.clone();
        fs::write(root.join("dir/b"), b"run").unwrap();
        fs::set_permissions(root.join("dir/b"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(root.join("top.txt"), b"top\n").unwrap();
        match kind {
            Corpus::Plain | Corpus::Gitlink => {}
            Corpus::Links => {
                std::os::unix::fs::symlink("dir/a", root.join("link")).unwrap();
                std::os::unix::fs::symlink("dir", root.join("dirlink")).unwrap();
                let lossy = std::ffi::OsStr::from_bytes(b"d\xffr");
                std::os::unix::fs::symlink(lossy, root.join("weird")).unwrap();
            }
            Corpus::Attributes => {
                fs::write(
                    root.join(".gitattributes"),
                    "conv.txt eol=crlf\n*.m conv\n[attr]conv eol=crlf\n",
                )
                .unwrap();
                fs::write(root.join("conv.txt"), b"conv\n").unwrap();
                fs::write(root.join("m1.m"), b"m\n").unwrap();
            }
        }
        if matches!(kind, Corpus::Gitlink) {
            git(&root, &["add", "dir", "top.txt"]);
            let sha = git_stdout(&root, &["rev-parse", "HEAD:dir/a"]);
            let info = format!("160000,{sha},sub");
            git(
                &root,
                &["update-index", "--add", "--cacheinfo", info.as_str()],
            );
            commit_index(&root, "corpus");
        } else {
            commit_all(&root, "corpus");
        }
        f.tree = GitTree::load(&root, "HEAD").unwrap();
        f
    }
    #[cfg(unix)]
    fn corpus_paths(f: &Fixture) -> Vec<String> {
        let mut paths = f.tree.below("");
        paths.extend(
            [
                "missing/x",
                "top.txt/x",
                "dir/a/x",
                "sub/inside",
                "dirlink/a",
                "nope",
                "new/file",
            ]
            .map(str::to_owned),
        );
        paths
    }
    /// The input a recorder would write for the path as it stands at HEAD.
    fn exact_input(f: &Fixture, path: &str) -> Input {
        let plain = |id: String| Input {
            path: path.into(),
            id,
            oid: None,
            oid_basis: None,
        };
        match f.tree.entry(path).cloned() {
            Some(Entry::Blob { oid, exec }) => {
                let bytes = fs::read(f.root.join(path)).unwrap();
                let hash = blake3::hash(&bytes).to_hex().to_string();
                Input {
                    path: path.into(),
                    id: crate::input::file_id(exec, &hash),
                    oid: Some(format!("sha1:{oid}")),
                    oid_basis: Some(clean_basis()),
                }
            }
            Some(Entry::Link { .. }) => {
                let target = fs::read_link(f.root.join(path)).unwrap();
                plain(format!("l:{}", target.to_string_lossy()))
            }
            Some(Entry::Tree | Entry::Gitlink) => plain("d".into()),
            None => plain("a".into()),
        }
    }
    /// Make `input` the record of `bytes` as the recorder would write them.
    fn set_content(input: &mut Input, bytes: &[u8]) {
        let exec = input.id.starts_with("x:");
        input.id = crate::input::file_id(exec, &blake3::hash(bytes).to_hex());
        input.oid = Some(format!("sha1:{}", crate::input::blob_oid(bytes, false)));
        input.oid_basis = Some(clean_basis());
    }
    /// One input drawn from the categories the planner must handle. `exact` keeps it exact.
    #[cfg(unix)]
    fn random_input(rng: &mut Rng, f: &Fixture, paths: &[String], exact: bool) -> Input {
        let path = paths[rng.below(paths.len())].clone();
        let mut input = exact_input(f, &path);
        let content = input.id.starts_with("f:") || input.id.starts_with("x:");
        let category = if exact { 0 } else { rng.below(12) };
        match category {
            1 if content => {
                let mut bytes = fs::read(f.root.join(&path)).unwrap();
                bytes.push(b'!');
                set_content(&mut input, &bytes);
            }
            2 if content => {
                let mut bytes = fs::read(f.root.join(&path)).unwrap();
                if let Some(first) = bytes.first_mut() {
                    *first ^= 1;
                }
                set_content(&mut input, &bytes);
            }
            3 if content => {
                input.id = if input.id.starts_with("x:") {
                    format!("f:{}", &input.id[2..])
                } else {
                    format!("x:{}", &input.id[2..])
                };
            }
            4 => {
                input.oid = None;
                input.oid_basis = None;
            }
            5 => input.oid_basis = None,
            6 => {
                input.oid = input
                    .oid
                    .take()
                    .map(|o| o.trim_start_matches("sha1:").into())
            }
            7 if content => input.id = "f:zz".into(),
            8 => input.id = "a".into(),
            9 => input.id = "d".into(),
            10 => {
                if let Some(id) = crate::input::identify(&f.root.join(&path), true, true) {
                    input.id = id;
                    input.oid = None;
                    input.oid_basis = None;
                }
            }
            11 if input.id.starts_with("l:") => input.id = "l:other".into(),
            _ => {}
        }
        input
    }
    /// Proofs for one record: one to three steps, with outputs and priors on some of them.
    #[cfg(unix)]
    fn random_record(rng: &mut Rng, f: &Fixture, paths: &[String]) -> Vec<Proof> {
        let exact = rng.below(2) == 0;
        let mut proofs = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let count = 5 + rng.below(36);
            let mut inputs = Vec::with_capacity(count);
            for _ in 0..count {
                inputs.push(random_input(rng, f, paths, exact));
            }
            let mut step = proof(inputs);
            let mut priors = Vec::new();
            if rng.below(4) == 0 {
                let out: &str = ["top.txt", "dir/b", "new/file"][rng.below(3)];
                step.outputs.push(Input {
                    path: out.into(),
                    id: file_id(b"generated"),
                    oid: None,
                    oid_basis: None,
                });
                priors.push(exact_input(f, out));
            }
            for _ in 0..rng.below(3) {
                priors.push(random_input(rng, f, paths, exact));
            }
            step.priors = Some(priors);
            proofs.push(step);
        }
        proofs
    }
    /// Save `proofs` as one record of `job`, one uniquely keyed step per proof, and return the
    /// traced steps that plan it.
    fn save_record(f: &Fixture, job: &str, proofs: Vec<Proof>) -> Vec<StepSpec> {
        let mut steps = Vec::new();
        let mut records = Vec::new();
        for (index, proof) in proofs.into_iter().enumerate() {
            let key = format!("{job}-{index}");
            steps.push(StepSpec::Traced {
                index: index + 1,
                key: key.clone(),
                max_age: None,
                ignore: vec![],
            });
            records.push(StepRecord {
                key: key.clone(),
                proof: proof.digest(),
                how: StepHow::Ran,
            });
            f.proofs.save(&key, proof).unwrap();
        }
        f.jobs
            .save(
                job,
                JobRecord {
                    created: 100,
                    started: 100,
                    status: Some(RecordStatus::Passed),
                    failed: None,
                    actions: BTreeMap::new(),
                    commit: None,
                    host: BTreeMap::new(),
                    event_path: Some("/tmp/event.json".into()),
                    run: Some("1/1".into()),
                    steps: records,
                    attest: None,
                    workflow_ref: None,
                    job_workflow_ref: None,
                },
            )
            .unwrap();
        steps
    }
    /// The fields that decide what a plan says. Evidence counters are compared separately.
    fn plan_key(d: &Decision) -> (bool, Code, String, Vec<(usize, String, String)>) {
        (
            d.skip,
            d.code.clone(),
            d.detail.clone(),
            d.mismatches.clone(),
        )
    }
    /// Plan `spec` in `prefilter` mode on a freshly loaded tree.
    fn plan(f: &Fixture, spec: &JobSpec, prefilter: Prefilter) -> Decision {
        let mut tree = GitTree::load(&f.root, "HEAD").unwrap();
        decide(
            spec,
            &mut PlanCtx {
                tree: &mut tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                check: &Accept,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                salt: None,
                event_path: None,
                event: None,
                explain: false,
                prefilter,
                protected_from_git: false,
            },
        )
    }
    /// The equivalence property (spec 3.4) over generated records. Each record plans the same
    /// with blob ids as with hashing, Check agrees with both, and the counters account for every
    /// content comparison once. The seed prints on failure, and `STOOP_EQUIV_CASES` raises the
    /// count. Half the records are exact, so the corpus reaches proved decisions too.
    #[cfg(unix)]
    #[test]
    fn equivalence_corpus() {
        let cases: usize = std::env::var("STOOP_EQUIV_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(400)
            .max(4);
        let seed: u64 = 0x5EED_1234_ABCD_0001;
        let mut rng = Rng(seed);
        let mut proved = 0;
        for kind in [
            Corpus::Plain,
            Corpus::Links,
            Corpus::Attributes,
            Corpus::Gitlink,
        ] {
            let f = corpus_fixture(kind);
            let paths = corpus_paths(&f);
            for case in 0..cases / 4 {
                let job = format!("job-corpus-{}-{case}", format!("{kind:?}").to_lowercase());
                let proofs = random_record(&mut rng, &f, &paths);
                let steps = save_record(&f, &job, proofs);
                let spec = JobSpec {
                    key: Some(job.clone()),
                    steps,
                    ..f.spec.clone()
                };
                let why = format!("seed {seed:#x}, {kind:?}, case {case}");
                let on = plan(&f, &spec, Prefilter::On);
                let off = plan(&f, &spec, Prefilter::Off);
                let check = plan(&f, &spec, Prefilter::Check);
                assert_eq!(plan_key(&on), plan_key(&off), "{why}");
                assert_eq!(plan_key(&check), plan_key(&on), "{why}");
                if let (Some(a), Some(b)) = (&on.evidence, &off.evidence) {
                    proved += 1;
                    assert_eq!(a.hashed + a.by_oid, b.hashed, "{why}");
                    assert_eq!(b.by_oid, 0, "{why}");
                    assert_eq!(
                        (a.steps, a.inputs, a.priors, a.overlay, a.assumed_outside),
                        (b.steps, b.inputs, b.priors, b.overlay, b.assumed_outside),
                        "{why}"
                    );
                    assert_eq!(
                        (&a.assumed_env, &a.record_digest, &a.proofs),
                        (&b.assumed_env, &b.record_digest, &b.proofs),
                        "{why}"
                    );
                }
            }
        }
        assert!(
            proved >= cases / 8,
            "seed {seed:#x}: only {proved} proved records in {cases}"
        );
    }

    /// Compare a newer record with and without its exact prior input, with an older matching
    /// record available. The optional missing blob is encountered first in the newer priors.
    fn compare_two_record_prior_pair(atomic: bool, missing: bool, with_oid: bool) {
        let mut f = Fixture::new();
        fs::write(f.root.join("a"), b"unavailable content\n").unwrap();
        fs::write(f.root.join("config.txt"), b"current\n").unwrap();
        commit_all(&f.root, "two-record tree");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();

        let (mut prior, output, prior_bytes) = if atomic {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/recorder/sed-exec/proof.json");
            let document: serde_json::Value =
                serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            let recorded: Proof = serde_json::from_value(document["proofs"][0].clone()).unwrap();
            let prior = recorded
                .priors
                .as_ref()
                .unwrap()
                .iter()
                .find(|entry| entry.path == "config.txt")
                .unwrap()
                .clone();
            assert_eq!(
                recorded
                    .inputs
                    .iter()
                    .find(|entry| entry.path == "config.txt"),
                Some(&prior)
            );
            let output = recorded
                .outputs
                .iter()
                .find(|entry| entry.path == "config.txt")
                .unwrap()
                .clone();
            (prior, output, b"foo\n".as_slice())
        } else {
            (
                input("config.txt", &file_id(b"old\n")),
                input("config.txt", &file_id(b"new\n")),
                b"old\n".as_slice(),
            )
        };
        if with_oid {
            prior.oid = Some(blob_oid_of(&f.root, prior_bytes));
            prior.oid_basis = Some(clean_basis());
        }

        let older = proof(vec![input("config.txt", &file_id(b"current\n"))]);
        f.install(vec![older]);
        let mut newer_record = f.jobs.load("job-test").remove(0);
        newer_record.started = 101;
        newer_record.run = Some("2/1".into());
        if missing {
            let oid = tree_oid(&f.root, "a");
            drop_loose_blob(&f.root, &oid);
        }
        for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
            assert!(
                plan(&f, &f.spec, mode).skip,
                "the older record alone must prove: atomic={atomic}, {mode:?}"
            );
        }

        let mut newer = proof(vec![]);
        newer.outputs = vec![input("a", &file_id(b"written\n")), output];
        newer.priors = Some(vec![
            input("a", &file_id(b"unavailable content\n")),
            prior.clone(),
        ]);
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record.clone()).unwrap();

        let modes = [Prefilter::On, Prefilter::Off, Prefilter::Check];
        let baseline: Vec<_> = modes.iter().map(|mode| plan(&f, &f.spec, *mode)).collect();
        for (mode, result) in modes.iter().zip(&baseline) {
            assert_eq!(
                result.code,
                if missing { Code::Error } else { Code::Proved },
                "baseline atomic={atomic}, missing={missing}, oid={with_oid}, {mode:?}: {}",
                result.detail
            );
        }

        newer.inputs.push(prior);
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record).unwrap();
        for (mode, original) in modes.iter().zip(&baseline) {
            let promoted = plan(&f, &f.spec, *mode);
            assert_eq!(
                plan_key(&promoted),
                plan_key(original),
                "atomic={atomic}, missing={missing}, oid={with_oid}, {mode:?}"
            );
            assert!(
                original.skip || !promoted.skip,
                "a prior miss became a skip"
            );
        }
    }

    #[test]
    fn promoted_input_cannot_hide_a_fatal_prior_error_with_an_older_record() {
        compare_two_record_prior_pair(false, true, false);
    }

    #[test]
    fn atomic_recorded_input_cannot_hide_a_fatal_prior_error() {
        compare_two_record_prior_pair(true, true, false);
    }

    #[test]
    fn two_record_prior_pair_equivalence_corpus() {
        for atomic in [false, true] {
            for missing in [true, false] {
                for with_oid in [false, true] {
                    compare_two_record_prior_pair(atomic, missing, with_oid);
                }
            }
        }
    }

    #[test]
    fn two_promoted_misses_cannot_hide_an_earlier_fatal_prior() {
        let mut f = Fixture::new();
        for (name, bytes) in [
            ("a", b"missing blob\n".as_slice()),
            ("f", b"current f\n".as_slice()),
            ("g", b"current g\n".as_slice()),
        ] {
            fs::write(f.root.join(name), bytes).unwrap();
        }
        commit_all(&f.root, "two promoted paths");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![
            input("f", &file_id(b"current f\n")),
            input("g", &file_id(b"current g\n")),
        ])]);
        let mut newer_record = f.jobs.load("job-test").remove(0);
        newer_record.started = 101;
        newer_record.run = Some("2/1".into());
        let first = input("f", &file_id(b"old f\n"));
        let second = input("g", &file_id(b"old g\n"));
        let mut newer = proof(vec![]);
        newer.outputs = vec![
            input("a", &file_id(b"new a\n")),
            input("f", &file_id(b"new f\n")),
            input("g", &file_id(b"new g\n")),
        ];
        newer.priors = Some(vec![
            input("a", &file_id(b"missing blob\n")),
            first.clone(),
            second.clone(),
        ]);
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record.clone()).unwrap();
        drop_loose_blob(&f.root, &tree_oid(&f.root, "a"));
        let modes = [Prefilter::On, Prefilter::Off, Prefilter::Check];
        let baseline: Vec<_> = modes.iter().map(|mode| plan(&f, &f.spec, *mode)).collect();
        assert!(baseline.iter().all(|d| !d.skip && d.code == Code::Error));

        newer.inputs = vec![first, second];
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record).unwrap();
        for (mode, expected) in modes.iter().zip(&baseline) {
            let actual = plan(&f, &f.spec, *mode);
            assert_eq!(plan_key(&actual), plan_key(expected), "{mode:?}");
        }
    }

    #[test]
    fn promoted_input_does_not_fetch_before_a_changed_environment() {
        let mut f = Fixture::new();
        fs::write(f.root.join("f"), b"unavailable input\n").unwrap();
        commit_all(&f.root, "missing promoted input");
        f.tree = GitTree::load(&f.root, "HEAD").unwrap();
        f.install(vec![proof(vec![])]);
        let mut newer_record = f.jobs.load("job-test").remove(0);
        newer_record.started = 101;
        newer_record.run = Some("2/1".into());
        let prior = input("f", &file_id(b"old input\n"));
        let mut newer = proof(vec![]);
        newer.outputs = vec![input("f", &file_id(b"new output\n"))];
        newer.priors = Some(vec![prior.clone()]);
        newer.env.insert(
            "GITHUB_REF".into(),
            crate::run::env_hash("GITHUB_REF", "refs/heads/old", None),
        );
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record.clone()).unwrap();
        drop_loose_blob(&f.root, &tree_oid(&f.root, "f"));
        let modes = [Prefilter::On, Prefilter::Off, Prefilter::Check];
        let baseline: Vec<_> = modes.iter().map(|mode| plan(&f, &f.spec, *mode)).collect();
        assert!(baseline.iter().all(|d| d.skip && d.code == Code::Proved));

        newer.inputs.push(prior);
        f.proofs.save("sh-0", newer.clone()).unwrap();
        newer_record.steps[0].proof = newer.digest();
        f.jobs.save("job-test", newer_record).unwrap();
        for (mode, expected) in modes.iter().zip(&baseline) {
            let actual = plan(&f, &f.spec, *mode);
            assert_eq!(plan_key(&actual), plan_key(expected), "{mode:?}");
        }
    }

    fn evaluate_saved_record(f: &Fixture, spec: &JobSpec, mode: Prefilter) -> Decision {
        let record = f.jobs.load(spec.key.as_deref().unwrap()).remove(0);
        let mut tree = GitTree::load(&f.root, "HEAD").unwrap();
        evaluate_record(
            spec,
            &mut PlanCtx {
                tree: &mut tree,
                proofs: &f.proofs,
                jobs: &f.jobs,
                now: 100,
                max_age: 50,
                github_vars: BTreeMap::new(),
                check: &Accept,
                salt: None,
                event_path: None,
                event: None,
                explain: false,
                prefilter: mode,
                protected_from_git: false,
            },
            &record,
        )
        .decision
    }

    fn assert_exact_pair_record_equivalence(
        f: &Fixture,
        label: &str,
        original: Vec<Proof>,
        promoted: Vec<Input>,
    ) {
        let mut paired = original.clone();
        let inputs = &mut paired.last_mut().unwrap().inputs;
        inputs.extend(promoted);
        inputs.sort_by(|a, b| a.path.cmp(&b.path));
        let base_key = format!("job-{label}-base");
        let paired_key = format!("job-{label}-paired");
        let base_spec = JobSpec {
            key: Some(base_key.clone()),
            steps: save_record(f, &base_key, original),
            ..f.spec.clone()
        };
        let paired_spec = JobSpec {
            key: Some(paired_key.clone()),
            steps: save_record(f, &paired_key, paired),
            ..f.spec.clone()
        };
        for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
            let baseline = evaluate_saved_record(f, &base_spec, mode);
            let actual = evaluate_saved_record(f, &paired_spec, mode);
            assert_eq!(plan_key(&actual), plan_key(&baseline), "{label}, {mode:?}");
        }
    }

    #[test]
    fn promoted_prior_exact_record_equivalence_corpus() {
        for (label, count, changed, missing, guard, overlay) in [
            ("single-match", 1, false, "", "", false),
            ("single-change", 1, true, "", "", false),
            ("two-changes", 2, true, "", "", false),
            ("three-changes", 3, true, "", "", false),
            ("unread-missing", 2, true, "a", "", false),
            ("env-missing", 1, true, "f", "env", false),
            ("reason-missing", 1, true, "f", "reason", false),
            ("output-missing", 1, true, "f", "output", false),
            ("overlay", 1, false, "", "", true),
        ] {
            let mut f = Fixture::new();
            for (name, bytes) in [
                ("a", b"unread a\n".as_slice()),
                ("f", b"current f\n".as_slice()),
                ("g", b"current g\n".as_slice()),
                ("h", b"current h\n".as_slice()),
            ] {
                fs::write(f.root.join(name), bytes).unwrap();
            }
            commit_all(&f.root, label);
            f.tree = GitTree::load(&f.root, "HEAD").unwrap();
            let mut earlier = Vec::new();
            if overlay {
                let mut step = proof(vec![]);
                step.outputs = vec![input("f", &file_id(b"overlay\n"))];
                step.priors = Some(vec![input("f", &file_id(b"current f\n"))]);
                earlier.push(step);
            }
            let mut step = proof(vec![input("dir/a", &file_id(b"tracked"))]);
            let mut priors = Vec::new();
            if missing == "a" {
                step.outputs.push(input("a", &file_id(b"written a\n")));
                priors.push(input("a", &file_id(b"unread a\n")));
            }
            let mut pairs = Vec::new();
            for (path, current) in [
                ("f", b"current f\n".as_slice()),
                ("g", b"current g\n".as_slice()),
                ("h", b"current h\n".as_slice()),
            ]
            .into_iter()
            .take(count)
            {
                let before = if overlay {
                    b"overlay\n".as_slice()
                } else if changed {
                    b"old\n".as_slice()
                } else {
                    current
                };
                let prior = input(path, &file_id(before));
                step.outputs.push(input(path, &file_id(b"written\n")));
                priors.push(prior.clone());
                pairs.push(prior);
            }
            step.priors = Some(priors);
            match guard {
                "env" => {
                    step.env.insert(
                        "GITHUB_REF".into(),
                        crate::run::env_hash("GITHUB_REF", "refs/heads/old", None),
                    );
                }
                "reason" => step.unplannable.push("recorded refusal".into()),
                "output" => step.outputs.push(input("../invalid", &file_id(b"bad"))),
                _ => {}
            }
            earlier.push(step);
            if !missing.is_empty() {
                drop_loose_blob(&f.root, &tree_oid(&f.root, missing));
            }
            assert_exact_pair_record_equivalence(&f, label, earlier, pairs);
        }

        for (case, path, contents, executable) in [
            ("chmod", "s.sh", b"echo hi\n".as_slice(), true),
            ("sed", "config.txt", b"foo\n".as_slice(), false),
            ("sed-exec", "config.txt", b"foo\n".as_slice(), false),
            ("proc", "config.txt", b"old content".as_slice(), false),
        ] {
            use std::os::unix::fs::PermissionsExt;
            let f = Fixture::new();
            fs::write(f.root.join(path), contents).unwrap();
            if executable {
                fs::set_permissions(f.root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
            }
            commit_all(&f.root, case);
            let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/recorder")
                .join(case)
                .join("proof.json");
            let document: serde_json::Value =
                serde_json::from_slice(&fs::read(fixture).unwrap()).unwrap();
            let mut recorded: Proof =
                serde_json::from_value(document["proofs"][0].clone()).unwrap();
            recorded.allow_network = Some(false);
            recorded.created = 90;
            recorded.provenance = proof(vec![]).provenance;
            recorded.env.clear();
            recorded.env_excluded.clear();
            let prior = recorded
                .priors
                .as_ref()
                .unwrap()
                .iter()
                .find(|entry| entry.path == path)
                .unwrap()
                .clone();
            assert!(recorded.outputs.iter().any(|entry| entry.path == path));
            recorded.inputs.retain(|entry| entry != &prior);
            assert_exact_pair_record_equivalence(&f, case, vec![recorded], vec![prior]);
        }

        compare_two_record_prior_pair(false, true, false);
        compare_two_record_prior_pair(true, true, true);
        two_promoted_misses_cannot_hide_an_earlier_fatal_prior();
        promoted_input_does_not_fetch_before_a_changed_environment();
    }

    fn assert_nonqualifying_input_is_compared(case: &str) {
        let mut f = Fixture::new();
        let mut observed = input("dir/a", &file_id(b"old"));
        let mut prior = observed.clone();
        match case {
            "id" => prior.id = file_id(b"different"),
            "oid" => prior.oid = Some("sha1:1234".into()),
            "basis" => prior.oid_basis = Some(clean_basis()),
            "malformed" => {
                observed.id = "f:bad".into();
                prior.id = observed.id.clone();
            }
            _ => {}
        }
        let mut p = proof(vec![observed]);
        if case != "no-output" {
            p.outputs.push(input("dir/a", &file_id(b"new")));
        }
        p.priors = if case == "no-priors" {
            None
        } else if case == "duplicate" {
            Some(vec![prior.clone(), prior])
        } else {
            Some(vec![prior])
        };
        p.env.insert(
            "GITHUB_REF".into(),
            crate::run::env_hash("GITHUB_REF", "refs/heads/old", None),
        );
        f.install(vec![p]);
        for mode in [Prefilter::On, Prefilter::Off, Prefilter::Check] {
            let result = plan(&f, &f.spec, mode);
            assert_eq!(
                result.code,
                Code::InputChanged,
                "{case}, {mode:?}: {}",
                result.detail
            );
        }
    }

    #[test]
    fn nonqualifying_inputs_still_compare_before_prior_guards() {
        for case in ["duplicate", "no-output", "malformed"] {
            assert_nonqualifying_input_is_compared(case);
        }
    }

    #[test]
    fn different_id_is_not_an_exact_pair() {
        assert_nonqualifying_input_is_compared("id");
    }

    #[test]
    fn different_oid_is_not_an_exact_pair() {
        assert_nonqualifying_input_is_compared("oid");
    }

    #[test]
    fn different_oid_basis_is_not_an_exact_pair() {
        assert_nonqualifying_input_is_compared("basis");
    }

    #[test]
    fn no_prior_rail_cannot_skip_the_input_comparison() {
        assert_nonqualifying_input_is_compared("no-priors");
    }
}

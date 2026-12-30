//! Capture declared outputs and restore them when a proof permits a skip.

use crate::pathutil::{absolutize, to_key};
use crate::proof::Proof;
use crate::trace::Trace;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Restore {
    pub v: u32,
    pub roots: Vec<String>,
    pub manifest: String,
    pub entries: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// What the outputs are, apart from the proof that recorded them (`o-` and a digest of every
    /// path, kind and content in them). It names the cache entry that holds them; the manifest
    /// digest above still decides whether they are this proof's outputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The roots were chosen by stoop from what the run created, not named by `--restore`. Only
    /// a run that names no roots restores from such a proof.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub derived: bool,
}

#[cfg(unix)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Entry {
    path: String,
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
struct Root {
    root: String,
    ancestors: Vec<String>,
    entries: Vec<Entry>,
}

#[cfg(unix)]
#[derive(Serialize)]
struct Manifest<'a> {
    format: &'static str,
    key: &'a str,
    core: String,
    roots: Vec<Root>,
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
pub struct Prepared {
    root: String,
    first_missing_ancestor: Option<usize>,
}

pub struct Captured {
    pub restore: Restore,
    // Held until the proof has been saved, so pruning cannot remove its objects.
    #[cfg(unix)]
    _lock: std::fs::File,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct Capture<'a> {
    pub root: &'a Path,
    pub proof_store: &'a Path,
    pub outputs: &'a Path,
    pub explicit: bool,
    pub implicit_proof: bool,
    pub key: &'a str,
    pub proof: &'a Proof,
    pub prepared: &'a [Prepared],
    pub trace: &'a Trace,
}

/// Resolve existing symlinks, preserving an absent suffix without creating it.
pub(crate) fn resolve_route(path: &Path) -> std::io::Result<PathBuf> {
    let mut resolved = PathBuf::new();
    let mut missing = false;
    for component in path.components() {
        resolved.push(component.as_os_str());
        if missing || !matches!(component, Component::Normal(_)) {
            continue;
        }
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                resolved = std::fs::canonicalize(&resolved)?;
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                missing = true
            }
            Err(error) => return Err(error),
        }
    }
    Ok(resolved)
}

/// Resolve declarations lexically. No files are opened or created here.
pub fn declarations(
    flags: &[String],
    environment: Option<&OsStr>,
    cwd: &Path,
    root: &Path,
    stores: &[&Path],
) -> Result<Vec<String>, String> {
    let mut values: Vec<&str> = flags.iter().map(String::as_str).collect();
    if let Some(raw) = environment {
        let text = raw
            .to_str()
            .ok_or_else(|| "STOOP_RESTORE is not valid UTF-8".to_owned())?;
        values.extend(text.split('\n').filter(|line| !line.is_empty()));
    }
    let mut roots = Vec::new();
    for value in values {
        let error = |reason: &str| format!("--restore {value}: {reason}");
        if value.len() > 4_096 {
            return Err(error("exceeds 4096 UTF-8 bytes"));
        }
        let path = absolutize(cwd, Path::new(value));
        let rel = path
            .strip_prefix(root)
            .map_err(|_| error("is outside the repository"))?;
        if rel.as_os_str().is_empty() {
            return Err(error("is the repository root"));
        }
        if rel.as_os_str().as_encoded_bytes().len() > 4_096 {
            return Err(error("exceeds 4096 UTF-8 bytes"));
        }
        if rel.components().count() > 255 {
            return Err(error("exceeds 255 path components"));
        }
        if rel
            .components()
            .any(|c| matches!(c, Component::Normal(n) if n.eq_ignore_ascii_case(".git")))
        {
            return Err(error("is inside .git"));
        }
        if stores.iter().any(|store| path.starts_with(store))
            || rel
                .components()
                .any(|c| matches!(c, Component::Normal(n) if n.eq_ignore_ascii_case(".stoop")))
        {
            return Err(error("is inside the stoop store"));
        }
        if stores.iter().any(|store| store.starts_with(&path)) {
            return Err(error("contains the stoop store"));
        }
        if rel == Path::new(".stoopignore") || rel == Path::new(".stoop.toml") {
            return Err(error("is .stoopignore or .stoop.toml"));
        }
        if rel.to_str().is_none() {
            return Err(error("is not valid UTF-8"));
        }
        roots.push(to_key(root, &path));
    }
    roots.sort();
    roots.dedup();
    for name in &roots {
        let mut ancestor = Path::new(name).parent();
        while let Some(path) = ancestor.filter(|path| !path.as_os_str().is_empty()) {
            let other = path.to_str().expect("validated UTF-8 root");
            if roots
                .binary_search_by(|root| root.as_str().cmp(other))
                .is_ok()
            {
                return Err(format!("--restore {name}: overlaps {other}"));
            }
            ancestor = path.parent();
        }
    }
    Ok(roots)
}

/// The most separate outputs stoop picks on its own. A command that scatters files over existing
/// directories is better served by naming what to keep with `--restore`.
pub const MAX_DERIVED_ROOTS: usize = 256;

/// The most bytes in the outputs stoop picks on its own. The GitHub Action saves one bundle of at
/// most 512 MiB to the Actions cache and never saves a larger one, so capturing more costs hashing
/// and copying that nothing can use later: measured, a 974 MiB `target` added 9 s (19%) to a 47 s
/// step. A run that created more is recorded without outputs. Naming roots with `--restore` is
/// not limited here.
pub const MAX_DERIVED_BYTES: u64 = 512 * 1024 * 1024;

/// The roots stoop captures when the command names none: what the run created.
///
/// A directory the run created is one root, however much is under it. A file the run created in
/// a directory that was already there is a root of its own. A path the run only changed is not a
/// root: a fresh checkout holds the old version there, and a restore never replaces what is in
/// place, so such a path stays a proof output that must already match.
///
/// What cannot be a root is left out and the rest are kept: a link, anything that is gone by now,
/// anything in `.git` or `.stoop`, `.stoopignore`, `.stoop.toml`, a path the ignore set names (it
/// lists throwaway output), a path that holds a store or is in one, and a name stoop would spell
/// differently. The roots come back sorted, none inside another.
pub fn derive(
    root: &Path,
    trace: &Trace,
    stores: &[&Path],
    ignore: &crate::ignore::Ignore,
) -> Result<Vec<Prepared>, String> {
    derive_within(root, trace, stores, ignore, MAX_DERIVED_BYTES)
}

/// Whether the roots hold more than `limit` bytes. It reads sizes only, never content, and stops
/// as soon as the total is past the limit, so a huge tree costs the part of it that was walked.
/// Links are not followed. What it cannot read is not counted: capture will refuse it itself.
fn over_budget(root: &Path, names: &[String], limit: u64) -> bool {
    let mut total: u64 = 0;
    let mut pending: Vec<PathBuf> = names.iter().map(|name| root.join(name)).collect();
    while let Some(path) = pending.pop() {
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.is_file() {
            total = total.saturating_add(metadata.len());
            if total > limit {
                return true;
            }
        } else if metadata.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                pending.extend(entries.flatten().map(|entry| entry.path()));
            }
        }
    }
    false
}

fn derive_within(
    root: &Path,
    trace: &Trace,
    stores: &[&Path],
    ignore: &crate::ignore::Ignore,
    limit: u64,
) -> Result<Vec<Prepared>, String> {
    let name_of = |path: &Path| -> Option<String> {
        let text = path.strip_prefix(root).ok()?.to_str()?;
        (!text.is_empty()).then(|| text.replace(std::path::MAIN_SEPARATOR, "/"))
    };
    let mut created = std::collections::BTreeSet::new();
    for key in trace.keys.values() {
        if trace.priors.get(key).is_some_and(|prior| prior == "a") {
            created.insert(key.clone());
        }
    }
    for dir in &trace.created_dirs {
        created.extend(name_of(dir));
    }
    let mut roots = Vec::new();
    'names: for name in &created {
        // Something the run created above it already holds it.
        let mut ancestor = Path::new(name).parent();
        while let Some(parent) = ancestor.filter(|path| !path.as_os_str().is_empty()) {
            if parent
                .to_str()
                .is_some_and(|parent| created.contains(parent))
            {
                continue 'names;
            }
            ancestor = parent.parent();
        }
        let path = Path::new(name);
        let left_out = name.len() > 4_096
            || path.components().count() > 255
            || path.components().any(|part| {
                matches!(part, Component::Normal(part)
                    if part.eq_ignore_ascii_case(".git") || part.eq_ignore_ascii_case(".stoop"))
            })
            || name == ".stoopignore"
            || name == ".stoop.toml"
            || ignore.is_ignored(name);
        if left_out {
            continue;
        }
        let absolute = root.join(name);
        if stores
            .iter()
            .any(|store| absolute.starts_with(store) || store.starts_with(&absolute))
            || to_key(root, &absolute) != *name
        {
            continue;
        }
        match std::fs::symlink_metadata(&absolute) {
            Ok(metadata) if metadata.is_dir() || metadata.is_file() => roots.push(name.clone()),
            _ => {}
        }
    }
    if roots.len() > MAX_DERIVED_ROOTS {
        return Err(format!(
            "the run created {} separate outputs and stoop picks at most {MAX_DERIVED_ROOTS}; name what to keep with --restore",
            roots.len()
        ));
    }
    if over_budget(root, &roots, limit) {
        return Err(format!(
            "the run created more than {} MiB of outputs, the most stoop captures on its own; name what to keep with --restore",
            limit / (1024 * 1024)
        ));
    }
    Ok(roots
        .into_iter()
        .map(|root| Prepared {
            root,
            first_missing_ancestor: None,
        })
        .collect())
}

#[derive(Debug, PartialEq, Eq)]
pub enum PrepareError {
    Usage(String),
    Refusal(String),
}

/// Record absence before launch without following any component of a declared root.
#[cfg(unix)]
pub fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
    unix::prepare(root, roots)
}

#[cfg(not(unix))]
pub fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
    let mut prepared = Vec::with_capacity(roots.len());
    for name in roots {
        let mut path = PathBuf::new();
        let mut first_missing_ancestor = None;
        let mut parts = Path::new(name).components().enumerate().peekable();
        while let Some((index, part)) = parts.next() {
            path.push(part.as_os_str());
            let last = parts.peek().is_none();
            match std::fs::symlink_metadata(root.join(&path)) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(PrepareError::Usage(format!(
                        "--restore {name}: {} is a link",
                        path.display()
                    )));
                }
                Ok(_) if last => {
                    return Err(PrepareError::Refusal(format!(
                        "{name} existed before the run"
                    )))
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    first_missing_ancestor = (!last).then_some(index);
                    break;
                }
                Err(error) => {
                    return Err(PrepareError::Refusal(format!(
                        "{} could not be read: {error}",
                        path.display()
                    )))
                }
            }
        }
        prepared.push(Prepared {
            root: name.clone(),
            first_missing_ancestor,
        });
    }
    Ok(prepared)
}

#[cfg(not(unix))]
pub fn capture(_spec: Capture<'_>) -> Result<Captured, String> {
    Err("could not write the outputs store: capture is unavailable on this platform".into())
}
/// The paths and proof selected for a read-only restore decision.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RestoreRequest<'a> {
    pub root: &'a Path,
    pub proof_store: &'a Path,
    pub outputs: &'a Path,
    pub explicit: bool,
    pub key: &'a str,
    pub proof: &'a Proof,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RestoreError {
    #[cfg_attr(not(unix), allow(dead_code))]
    MissingCas(String),
    Invalid(String),
    #[cfg_attr(not(unix), allow(dead_code))]
    Expired,
}

impl std::fmt::Display for RestoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCas(message) | Self::Invalid(message) => f.write_str(message),
            Self::Expired => f.write_str("restore deadline expired"),
        }
    }
}

impl From<String> for RestoreError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SharedTransferError {
    LocalOnly(String),
    Failed(String),
    Expired,
}

#[cfg(unix)]
impl std::fmt::Display for SharedTransferError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalOnly(message) | Self::Failed(message) => f.write_str(message),
            Self::Expired => f.write_str("shared output transfer deadline expired"),
        }
    }
}

#[cfg(unix)]
impl From<RestoreError> for SharedTransferError {
    fn from(error: RestoreError) -> Self {
        match error {
            RestoreError::Expired => Self::Expired,
            RestoreError::MissingCas(message) | RestoreError::Invalid(message) => {
                Self::Failed(message)
            }
        }
    }
}

#[cfg(unix)]
impl From<String> for SharedTransferError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

#[cfg(unix)]
fn check_deadline(deadline: Option<std::time::Instant>) -> Result<(), RestoreError> {
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        Err(RestoreError::Expired)
    } else {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Restored {
    pub entries: u64,
    pub bytes: u64,
}

pub struct RestorePlan {
    #[cfg(unix)]
    inner: unix::RestorePlan,
}

impl RestorePlan {
    pub fn needs_restore(&self) -> bool {
        #[cfg(unix)]
        return self.inner.needs_restore;
        #[cfg(not(unix))]
        false
    }

    pub fn covers(&self, path: &str) -> bool {
        #[cfg(unix)]
        return self.inner.covers(path);
        #[cfg(not(unix))]
        {
            let _ = path;
            false
        }
    }

    pub fn totals(&self) -> Restored {
        #[cfg(unix)]
        return self.inner.totals;
        #[cfg(not(unix))]
        Restored {
            entries: 0,
            bytes: 0,
        }
    }

    pub fn roots(&self) -> Vec<(&str, usize)> {
        #[cfg(unix)]
        return self
            .inner
            .roots
            .iter()
            .map(|root| (root.root.as_str(), root.entries.len()))
            .collect();
        #[cfg(not(unix))]
        Vec::new()
    }

    pub fn restore(self, deadline: Option<std::time::Instant>) -> Result<Restored, String> {
        #[cfg(unix)]
        return self.inner.restore(deadline);
        #[cfg(not(unix))]
        {
            let _ = deadline;
            Err("restoring outputs is unavailable on this platform".into())
        }
    }
}

pub fn restore_plan(
    request: RestoreRequest<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<RestorePlan, RestoreError> {
    #[cfg(unix)]
    return unix::restore_plan(request, deadline).map(|inner| RestorePlan { inner });
    #[cfg(not(unix))]
    {
        let _ = (request, deadline);
        Err(RestoreError::Invalid(
            "restoring outputs is unavailable on this platform".into(),
        ))
    }
}

const MAX_ENTRIES: u64 = 262_144;
const MAX_BYTES: u64 = 4_294_967_296;
const PACK_MEMBER_LIMIT: u64 = 1024 * 1024;
const PACK_TARGET: u64 = 8 * 1024 * 1024;
#[cfg(unix)]
const MIN_PACK_MEMBERS: usize = 16;
// Every non-final pack holds more than PACK_TARGET - PACK_MEMBER_LIMIT bytes.
const MAX_PACKS: u64 = 1 + MAX_BYTES / (PACK_TARGET - PACK_MEMBER_LIMIT);

/// The verified manifest supplies every object hash and length. A pack is
/// consecutive file bodies, in ascending order of unique content hash.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct OutputPacks {
    limit: u64,
    #[serde(deserialize_with = "read_packs")]
    packs: Vec<OutputPack>,
}

#[derive(Clone, Debug, Serialize)]
struct OutputPack {
    hash: String,
    members: usize,
}

fn read_packs<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<OutputPack>, D::Error> {
    #[derive(Deserialize)]
    struct Descriptor<'a> {
        hash: &'a str,
        members: usize,
    }
    struct Packs;
    impl<'de> serde::de::Visitor<'de> for Packs {
        type Value = Vec<OutputPack>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a bounded list of output packs")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            use serde::de::Error;
            let mut packs = Vec::new();
            let mut remaining = MAX_ENTRIES;
            while let Some(item) = seq.next_element::<Descriptor<'_>>()? {
                if packs.len() as u64 >= MAX_PACKS
                    || item.members == 0
                    || item.members as u64 > remaining
                    || !hash_text(item.hash)
                {
                    return Err(A::Error::custom("invalid shared output pack"));
                }
                remaining -= item.members as u64;
                packs.push(OutputPack {
                    hash: item.hash.to_owned(),
                    members: item.members,
                });
            }
            Ok(packs)
        }
    }
    de.deserialize_seq(Packs)
}

impl OutputPacks {
    pub(crate) fn valid_for(&self, restore: &Restore) -> bool {
        self.limit <= crate::pass::MAX_BLOB_SIZE
            && !self.packs.is_empty()
            && self.packs.iter().map(|p| p.members as u64).sum::<u64>() <= restore.entries
    }
}

#[cfg(unix)]
pub(crate) fn pack_index_budget(restore: &Restore) -> u64 {
    if restore.entries < MIN_PACK_MEMBERS as u64 {
        return 0;
    }
    // JSON field + limit and list delimiters, then a 64-digit digest and
    // at most six digits of member count per group. No output is queued
    // until even the largest possible index fits alongside the proof.
    let groups = 1 + restore.bytes.min(MAX_BYTES) / (PACK_TARGET - PACK_MEMBER_LIMIT);
    64 + 96 * groups
}

fn hash_text(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(unix)]
pub(crate) enum SharedTransfer<'a> {
    Upload,
    Download(Option<&'a OutputPacks>),
}

#[cfg(unix)]
#[derive(Default)]
pub(crate) struct SharedUpload {
    pub required: Vec<String>,
    pub packs: Option<OutputPacks>,
}

/// Transfer the manifest and its objects through the authenticated relay.
#[cfg(unix)]
pub(crate) fn transfer_shared(
    request: RestoreRequest<'_>,
    client: &crate::pass::Client,
    transfer: SharedTransfer<'_>,
    deadline: Option<std::time::Instant>,
) -> Result<SharedUpload, SharedTransferError> {
    unix::transfer_shared(request, client, transfer, deadline)
}

/// Why a fetch from an outputs relay did not leave a restorable bundle in the local store.
#[cfg(unix)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BundleError {
    /// Nothing is stored under the outputs' content digest: never uploaded, evicted or expired.
    Miss,
    /// The relay or the local store failed, so what the storage holds is unknown.
    Unavailable(String),
    /// The relay returned something that does not match the outputs the proof recorded.
    Refused(String),
    Expired,
}

#[cfg(unix)]
impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Miss => f.write_str("the outputs are not in the cache"),
            Self::Unavailable(message) => write!(f, "the outputs relay failed: {message}"),
            Self::Refused(message) => write!(f, "the cached outputs were refused: {message}"),
            Self::Expired => f.write_str("outputs fetch deadline expired"),
        }
    }
}

#[cfg(unix)]
impl From<RestoreError> for BundleError {
    fn from(error: RestoreError) -> Self {
        match error {
            RestoreError::Expired => Self::Expired,
            RestoreError::MissingCas(message) | RestoreError::Invalid(message) => {
                Self::Refused(message)
            }
        }
    }
}

/// Fetch the bundle of the proof's outputs from an outputs relay into the local outputs store.
/// Ok means the proof's manifest, rebuilt from the bundle, and every object it names are in the
/// store, each verified against its digest. It is not a decision to skip: a restore still
/// compares and installs from the store.
#[cfg(unix)]
pub(crate) fn fetch_bundle(
    request: RestoreRequest<'_>,
    relay: &crate::outputs_relay::Client,
    deadline: Option<std::time::Instant>,
) -> Result<(), BundleError> {
    unix::fetch_bundle(request, relay, deadline)
}
/// Counts refer to regular content-addressed files, not directories or temporary files.
#[derive(Default)]
pub struct StoreCounts {
    pub manifests: u64,
    pub objects: u64,
    pub bytes: u64,
}

#[derive(Default)]
pub struct Pruned {
    pub manifests: u64,
    pub objects: u64,
}

pub fn store_counts(
    root: &Path,
    proof_store: &Path,
    outputs: &Path,
    explicit: bool,
) -> Result<StoreCounts, String> {
    #[cfg(unix)]
    return unix::store_counts(root, proof_store, outputs, explicit);
    #[cfg(not(unix))]
    {
        let _ = (root, proof_store, explicit);
        match std::fs::symlink_metadata(outputs) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(StoreCounts::default())
            }
            _ => Err("outputs store upkeep is unavailable on this platform".into()),
        }
    }
}

pub fn prune(
    root: &Path,
    proof_store: &Path,
    outputs: &Path,
    explicit: bool,
    grace: u64,
) -> Result<Pruned, String> {
    #[cfg(unix)]
    return unix::prune(root, proof_store, outputs, explicit, grace);
    #[cfg(not(unix))]
    {
        let _ = (root, proof_store, outputs, explicit, grace);
        Err("outputs store upkeep is unavailable on this platform".into())
    }
}

/// A set of outputs and the objects it names: what a bundle holds. `content` is the digest that
/// names the set by what is in it, so recordings of the same bytes share it. `bytes` counts the
/// objects, not the manifest.
#[derive(Debug, PartialEq, Eq)]
pub struct Bundle {
    pub content: String,
    pub objects: u64,
    pub bytes: u64,
}

/// The bundles the local outputs store can supply for the proofs in the proof store.
pub fn list_bundles(
    root: &Path,
    proof_store: &Path,
    outputs: &Path,
    explicit: bool,
) -> Result<Vec<Bundle>, String> {
    #[cfg(unix)]
    return unix::list_bundles(root, proof_store, outputs, explicit);
    #[cfg(not(unix))]
    {
        let _ = (root, proof_store, outputs, explicit);
        Err("outputs bundles are unavailable on this platform".into())
    }
}

/// Writes the bundle with this content digest into `into`, an empty private directory, in the
/// layout the outputs store itself uses. Every member is verified against its digest on the way.
pub fn export_bundle(
    root: &Path,
    proof_store: &Path,
    outputs: &Path,
    explicit: bool,
    content: &str,
    into: &Path,
) -> Result<Bundle, String> {
    #[cfg(unix)]
    return unix::export_bundle(root, proof_store, outputs, explicit, content, into);
    #[cfg(not(unix))]
    {
        let _ = (root, proof_store, outputs, explicit, content, into);
        Err("outputs bundles are unavailable on this platform".into())
    }
}

/// What `pack_bundles` wrote and what it left out.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PackedBundles {
    pub bundles: usize,
    /// Bytes on disk under the bundle directories, manifests included.
    pub bytes: u64,
    /// Named but not packed: not in the outputs store, damaged, or past the budget.
    pub left_out: usize,
}

/// Writes into `into/bundles/<content>` the bundles `contents` names, smallest first, while the
/// bytes on disk stay within `budget`. The proof store and the outputs store are the ones the
/// proofs were recorded with, so a store that belongs to another proof store is still refused. A
/// bundle that is missing, damaged or over the budget is left out and the rest are still packed.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn pack_bundles(
    root: &Path,
    proof_store: &Path,
    outputs: &Path,
    explicit: bool,
    contents: &std::collections::BTreeSet<String>,
    into: &Path,
    budget: u64,
) -> Result<PackedBundles, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut available = list_bundles(root, proof_store, outputs, explicit)?;
        available.retain(|bundle| contents.contains(&bundle.content));
        available.sort_by(|a, b| {
            a.bytes
                .cmp(&b.bytes)
                .then_with(|| a.content.cmp(&b.content))
        });
        let mut packed = PackedBundles {
            left_out: contents.len().saturating_sub(available.len()),
            ..PackedBundles::default()
        };
        for bundle in available {
            // The listing counts objects only; the manifest comes on top, so the real size is
            // measured once the bundle is written.
            if packed
                .bytes
                .checked_add(bundle.bytes)
                .is_none_or(|total| total > budget)
            {
                packed.left_out += 1;
                continue;
            }
            let directory = into.join("bundles").join(&bundle.content);
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&directory)
                .map_err(|error| format!("cannot write {}: {error}", directory.display()))?;
            let size = export_bundle(
                root,
                proof_store,
                outputs,
                explicit,
                &bundle.content,
                &directory,
            )
            .ok()
            .and_then(|_| tree_bytes(&directory));
            match size {
                Some(size)
                    if packed
                        .bytes
                        .checked_add(size)
                        .is_some_and(|total| total <= budget) =>
                {
                    packed.bundles += 1;
                    packed.bytes += size;
                }
                _ => {
                    let _ = std::fs::remove_dir_all(&directory);
                    packed.left_out += 1;
                }
            }
        }
        Ok(packed)
    }
    #[cfg(not(unix))]
    {
        let _ = (root, proof_store, outputs, explicit, contents, into, budget);
        Err("outputs bundles are unavailable on this platform".into())
    }
}

/// Writes into `into/bundles/<content>` every bundle the selected `proof` names (outputs and log),
/// checking that every named manifest and object exists, matches its digest and fits within
/// `budget`. Any missing, damaged, mismatched or over-budget named bundle fails the call.
#[cfg(unix)]
pub(crate) use unix::{child_dir, new_file, pack_selected_bundles, with_new_directory};

/// The bytes of every file under `path`; links are not followed.
#[cfg(unix)]
fn tree_bytes(path: &Path) -> Option<u64> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_dir() {
        return Some(metadata.len());
    }
    let mut total = 0u64;
    for entry in std::fs::read_dir(path).ok()? {
        total = total.checked_add(tree_bytes(&entry.ok()?.path())?)?;
    }
    Some(total)
}

/// Where a log is kept and read: the stores a capture uses.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct LogStore<'a> {
    pub root: &'a Path,
    pub proof_store: &'a Path,
    pub outputs: &'a Path,
    pub explicit: bool,
    /// Only for writing: the proof store is the repository's own `.stoop`.
    pub implicit_proof: bool,
}

/// A log stored for a proof that is not saved yet.
pub struct StoredLog {
    pub reference: crate::log::LogRef,
    // Held until the proof has been saved, so pruning cannot remove the object.
    #[cfg(unix)]
    _lock: Option<std::fs::File>,
}

/// Why a log could not be read or fetched. Each one means the command runs, and none fails the job.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub enum LogError {
    /// Not there: never stored, evicted or expired.
    Missing(String),
    /// What came back is not the log the proof names, or is damaged.
    Refused(String),
    /// The store or the relay failed, so what they hold is unknown.
    Unavailable(String),
    Expired,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl LogError {
    /// Whether the log was simply not there, so asking the relay for it is worth a try.
    pub fn is_missing(&self) -> bool {
        matches!(self, Self::Missing(_))
    }
}

impl std::fmt::Display for LogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing(message) | Self::Refused(message) | Self::Unavailable(message) => {
                f.write_str(message)
            }
            Self::Expired => f.write_str("log fetch deadline expired"),
        }
    }
}

/// A log encoded and named, not yet in a store. A proof can name it before the object exists,
/// which a run needs: the outputs it captures bind the proof, so the proof has to carry its log
/// first, and the store is locked by the capture until the proof is saved, so the object can only
/// be installed after it.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct PendingLog {
    pub reference: crate::log::LogRef,
    stored: Vec<u8>,
}

/// Encodes a log and names it. A log that is too large to keep is refused here.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn prepare_log(created: u64, body: &crate::log::Body) -> Result<PendingLog, String> {
    let stored = body.encode();
    if stored.len() > crate::log::MAX_STORED {
        return Err("the log is larger than a log can be".into());
    }
    Ok(PendingLog {
        reference: body.reference(created, &stored),
        stored,
    })
}

#[cfg_attr(not(unix), allow(dead_code))]
impl PendingLog {
    /// Installs the object in the outputs store, creating the store when it is not there, and
    /// holds the store until the proof has been saved.
    pub fn store(self, spec: &LogStore<'_>) -> Result<StoredLog, String> {
        #[cfg(unix)]
        return unix::install_log(spec, self);
        #[cfg(not(unix))]
        {
            let _ = spec;
            Err("storing a log is unavailable on this platform".into())
        }
    }
}

/// Stores the log of a run for the proof that is about to be saved.
#[cfg(all(test, unix))]
pub fn store_log(
    spec: &LogStore<'_>,
    created: u64,
    body: &crate::log::Body,
) -> Result<StoredLog, String> {
    prepare_log(created, body)?.store(spec)
}

/// Reads a log from the local outputs store.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn read_log(
    spec: &LogStore<'_>,
    reference: &crate::log::LogRef,
) -> Result<crate::log::Body, LogError> {
    #[cfg(unix)]
    return unix::read_log(spec, reference);
    #[cfg(not(unix))]
    {
        let _ = (spec, reference);
        Err(LogError::Unavailable(
            "reading a log is unavailable on this platform".into(),
        ))
    }
}

/// Transfer a proof's log object through the authenticated pass relay.
#[cfg(unix)]
pub(crate) fn transfer_shared_log(
    spec: &LogStore<'_>,
    reference: &crate::log::LogRef,
    client: &crate::pass::Client,
    upload: bool,
    deadline: Option<std::time::Instant>,
) -> Result<Option<String>, LogError> {
    unix::transfer_shared_log(spec, reference, client, upload, deadline)
}

/// Asks the outputs relay for a log and installs it in the local store.
#[cfg(unix)]
pub(crate) fn fetch_log(
    spec: &LogStore<'_>,
    reference: &crate::log::LogRef,
    relay: &crate::outputs_relay::Client,
    deadline: Option<std::time::Instant>,
) -> Result<(), LogError> {
    unix::fetch_log(spec, reference, relay, deadline)
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    const MAX_MANIFEST: usize = 67_108_864;
    const MAX_PROOF_FILE: usize = 1_073_741_824;
    const MAX_LINK: usize = 4096;

    #[cfg(test)]
    type CapturePublishProbe = Box<dyn FnOnce() -> Result<(), String>>;
    #[cfg(test)]
    type BlobUnlinkProbe = Box<dyn FnMut()>;
    #[cfg(test)]
    type RestoreInstallProbe = Box<dyn FnMut()>;
    #[cfg(test)]
    thread_local! {
        static CAPTURE_PUBLISH_PROBE: std::cell::RefCell<Option<CapturePublishProbe>> =
            const { std::cell::RefCell::new(None) };
        static BLOB_UNLINK_PROBE: std::cell::RefCell<Option<BlobUnlinkProbe>> =
            const { std::cell::RefCell::new(None) };
        static REVERSE_INVENTORY_FOR_TEST: std::cell::Cell<Option<bool>> =
            const { std::cell::Cell::new(None) };
        static RESTORE_INSTALL_PROBE: std::cell::RefCell<Option<RestoreInstallProbe>> =
            const { std::cell::RefCell::new(None) };
    }
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct WalkBudget {
        used: usize,
        limit: usize,
        second: bool,
        first_names: usize,
        second_names: usize,
        refused: bool,
        deadline: Option<std::time::Instant>,
        /// Set for the first walk of a capture, which reads every file before any byte is stored.
        guard: Option<std::sync::Arc<crate::capture_guard::Guard>>,
    }

    impl WalkBudget {
        fn new(limit: usize) -> Self {
            Self {
                used: 0,
                limit,
                second: false,
                first_names: 0,
                second_names: 0,
                deadline: None,
                refused: false,
                guard: None,
            }
        }

        fn charge(&mut self, amount: usize, root: &str) -> Result<(), String> {
            self.used = self.used.saturating_add(amount);
            if self.used > self.limit {
                self.refused = true;
                return Err(format!("{root}'s manifest exceeds 67108864 bytes"));
            }
            Ok(())
        }

        fn entry(&mut self, path: &str, id: &str, root: &str) -> Result<(), String> {
            if !self.second {
                // Reserve the first snapshot, its map key, and the second walk's matching entry.
                let cost = path
                    .len()
                    .saturating_mul(5)
                    .saturating_add(id.len().saturating_mul(2))
                    .saturating_add(std::mem::size_of::<Entry>() * 2 + 128);
                self.charge(cost, root)?;
            }
            Ok(())
        }

        fn queued_name(&mut self, size: usize) -> io::Result<()> {
            check_io_deadline(self.deadline)?;
            let cost = size.saturating_add(std::mem::size_of::<OsString>() * 2);
            let extra = if self.second {
                let old = self.second_names.saturating_sub(self.first_names);
                self.second_names = self.second_names.saturating_add(cost);
                self.second_names
                    .saturating_sub(self.first_names)
                    .saturating_sub(old)
            } else {
                self.first_names = self.first_names.saturating_add(cost);
                cost.saturating_mul(2)
            };
            self.used = self.used.saturating_add(extra);
            if self.used > self.limit {
                self.refused = true;
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "output metadata limit exceeded",
                ));
            }
            Ok(())
        }
    }

    fn store_error(error: impl std::fmt::Display) -> String {
        format!("could not write the outputs store: {error}")
    }

    const MISSING_STORE: &str = "outputs store missing";
    fn store_open_error(error: io::Error, create: bool) -> String {
        if !create && error.kind() == io::ErrorKind::NotFound {
            MISSING_STORE.into()
        } else {
            store_error(error)
        }
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
    }

    fn open_at(parent: &File, name: &OsStr, flags: i32, mode: libc::c_uint) -> io::Result<File> {
        let name = c_name(name)?;
        // SAFETY: parent is an open descriptor and name is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn mkdir_at(parent: &File, name: &OsStr, mode: libc::mode_t) -> io::Result<bool> {
        let name = c_name(name)?;
        // SAFETY: parent is an open descriptor and name is NUL-terminated.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) } == 0 {
            parent.sync_all()?;
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            Ok(false)
        } else {
            Err(error)
        }
    }

    fn dir_at(
        parent: &File,
        name: &OsStr,
        create: bool,
        nofollow: bool,
        display: std::fmt::Arguments<'_>,
    ) -> io::Result<File> {
        let flags =
            libc::O_RDONLY | libc::O_DIRECTORY | if nofollow { libc::O_NOFOLLOW } else { 0 };
        let umask_error = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "umask removed owner permissions; an empty directory was left at {}",
                    display
                ),
            )
        };
        match open_at(parent, name, flags, 0) {
            Ok(file) => Ok(file),
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                let made = mkdir_at(parent, name, 0o700)?;
                let file = match open_at(
                    parent,
                    name,
                    if made {
                        flags | libc::O_NOFOLLOW
                    } else {
                        flags
                    },
                    0,
                ) {
                    Ok(file) => file,
                    Err(error) if made && error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(umask_error());
                    }
                    Err(error) => return Err(error),
                };
                if made {
                    let metadata = file.metadata()?;
                    // SAFETY: geteuid reads the effective user of this process.
                    let owner = unsafe { libc::geteuid() };
                    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "new outputs store directory is not private and owned by the effective user",
                        ));
                    }
                    if metadata.mode() & 0o700 != 0o700 {
                        return Err(umask_error());
                    }
                    file.sync_all()?;
                }
                Ok(file)
            }
            Err(error) => Err(error),
        }
    }

    fn store_owner_mode_safe(uid: u32, mode: u32, expected_uid: u32) -> bool {
        uid == expected_uid && mode & 0o022 == 0
    }

    fn store_metadata_safe(metadata: &fs::Metadata) -> bool {
        // SAFETY: geteuid reads the effective user of this process.
        store_owner_mode_safe(metadata.uid(), metadata.mode(), unsafe { libc::geteuid() })
    }
    fn proof_child_safe(metadata: &fs::Metadata, private_root: bool) -> bool {
        // SAFETY: geteuid reads the effective user of this process.
        metadata.uid() == unsafe { libc::geteuid() }
            && (private_root || metadata.mode() & 0o022 == 0)
    }

    /// The proof root opened without following links, or None when an explicit proof store does
    /// not exist yet.
    fn open_proof_root(proof_store: &Path) -> Result<Option<File>, String> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(proof_store)
        {
            Ok(root) => Ok(Some(root)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(store_error(error)),
        }
    }

    /// Whether the outputs store has no owner file yet, so that capture is creating it.
    fn owner_missing(v1: &File) -> Result<bool, String> {
        match stat_at(v1, OsStr::new("owner")) {
            Ok(_) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(error) => Err(store_error(error)),
        }
    }

    /// Creates and validates `proofs/` under the proof root before a new outputs store publishes
    /// anything. A capture interrupted before its proof is saved then leaves objects that prune
    /// can reclaim. An existing store never gets a new proof directory here: an empty one would
    /// mark nothing, and prune would sweep live outputs.
    fn ensure_new_proof_authority(
        proof_store: &Path,
        proof_root: Option<&File>,
    ) -> Result<(), String> {
        let owned;
        let root = match proof_root {
            Some(root) => root,
            None => {
                let Some(root) = open_proof_root(proof_store)? else {
                    // An explicit proof store that does not exist yet gets its root at the first save.
                    return Ok(());
                };
                owned = root;
                &owned
            }
        };
        if proof_root.is_some() {
            dir_at(
                root,
                OsStr::new("proofs"),
                true,
                true,
                format_args!("{}/proofs", proof_store.display()),
            )
            .map_err(store_error)?;
        } else {
            let name = OsStr::new("proofs");
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
            match open_at(root, name, flags, 0) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    // A store the user shares stays shared; any other stays the user's to write.
                    let shared = root.metadata().map_err(store_error)?.mode() & 0o022 != 0;
                    let mode = if shared { 0o777 } else { 0o755 };
                    let made = mkdir_at(root, name, mode).map_err(store_error)?;
                    let dir = open_at(root, name, flags, 0).map_err(store_error)?;
                    if made {
                        dir.sync_all().map_err(store_error)?;
                    }
                }
                Err(error) => return Err(store_error(error)),
            }
        }
        Ok(())
    }

    fn private_dir(
        parent: &File,
        name: &str,
        display: std::fmt::Arguments<'_>,
    ) -> Result<File, String> {
        let dir = dir_at(parent, OsStr::new(name), true, true, display).map_err(store_error)?;
        let metadata = dir.metadata().map_err(store_error)?;
        if !store_metadata_safe(&metadata) {
            if metadata.mode() & 0o022 != 0 {
                return Err("writable".into());
            }
            return Err(store_error(
                "outputs store directory is not owned by the effective user",
            ));
        }
        Ok(dir)
    }

    fn lock(file: &File, exclusive: bool) -> io::Result<()> {
        // SAFETY: flock only changes the lock on this open file description.
        if unsafe {
            libc::flock(
                file.as_raw_fd(),
                if exclusive {
                    libc::LOCK_EX
                } else {
                    libc::LOCK_SH
                },
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn check_io_deadline(deadline: Option<std::time::Instant>) -> io::Result<()> {
        check_deadline(deadline)
            .map_err(|error| io::Error::new(io::ErrorKind::TimedOut, error.to_string()))
    }

    fn lock_until(
        file: &File,
        exclusive: bool,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<()> {
        let Some(deadline) = deadline else {
            return lock(file, exclusive);
        };
        loop {
            check_io_deadline(Some(deadline))?;
            let operation = if exclusive {
                libc::LOCK_EX
            } else {
                libc::LOCK_SH
            };
            // SAFETY: flock only changes the lock on this open file description.
            if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
                return check_io_deadline(Some(deadline));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            std::thread::sleep(remaining.min(std::time::Duration::from_millis(5)));
        }
    }

    fn private_file(parent: &File, name: &OsStr, flags: i32) -> io::Result<File> {
        let f = open_at(
            parent,
            name,
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file",
            ));
        }
        Ok(f)
    }

    fn store_file(parent: &File, name: &OsStr, flags: i32) -> io::Result<File> {
        let file = private_file(parent, name, flags)?;
        if !store_metadata_safe(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "outputs store file is not owned by the effective user or is writable by other users",
            ));
        }
        Ok(file)
    }

    pub(crate) fn new_file(parent: &File, name: &OsStr) -> io::Result<File> {
        let f = private_file(parent, name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        // SAFETY: f is the newly created regular file.
        if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(f)
    }

    fn remove_at(parent: &File, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: parent and name are valid for this call.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn rename_at(from: &File, name: &OsStr, to: &File, dest: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        let dest = c_name(dest)?;
        // SAFETY: both descriptors and NUL-terminated names are valid.
        if unsafe {
            libc::renameat(
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                dest.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    struct Temp<'a> {
        dir: &'a File,
        name: OsString,
        file: File,
        installed: bool,
    }
    impl Drop for Temp<'_> {
        fn drop(&mut self) {
            if !self.installed {
                let _ = remove_at(self.dir, &self.name);
            }
        }
    }
    fn temp(dir: &File) -> io::Result<Temp<'_>> {
        loop {
            let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let name = OsString::from(format!("{}-{n}", std::process::id()));
            match new_file(dir, &name) {
                Ok(file) => {
                    return Ok(Temp {
                        dir,
                        name,
                        file,
                        installed: false,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    struct Store {
        objects: File,
        manifests: File,
        tmp: File,
        lock: File,
        path: PathBuf,
    }
    impl Store {
        /// Opens or creates the store. `proof_root` is the proof root the caller already opened and
        /// validated, or None. A new store creates its proof directory under that descriptor.
        fn open(
            root: &Path,
            proof_store: &Path,
            outputs: &Path,
            explicit: bool,
            proof_root: Option<&File>,
        ) -> Result<Self, String> {
            Self::open_mode(root, proof_store, outputs, explicit, true, proof_root, None)
        }

        fn open_existing(
            root: &Path,
            proof_store: &Path,
            outputs: &Path,
            explicit: bool,
        ) -> Result<Self, String> {
            Self::open_mode(root, proof_store, outputs, explicit, false, None, None)
        }

        fn open_mode(
            root: &Path,
            proof_store: &Path,
            outputs: &Path,
            explicit: bool,
            create: bool,
            proof_root: Option<&File>,
            deadline: Option<std::time::Instant>,
        ) -> Result<Self, String> {
            let mut dir = File::open("/").map_err(store_error)?;
            let mut current = PathBuf::from("/");
            for component in outputs.components() {
                check_io_deadline(deadline).map_err(store_error)?;
                let Component::Normal(name) = component else {
                    continue;
                };
                current.push(name);
                dir = match dir_at(
                    &dir,
                    name,
                    create,
                    true,
                    format_args!("{}", current.display()),
                ) {
                    Ok(next) => next,
                    Err(_error)
                        if !explicit
                            && current.starts_with(root)
                            && current != root
                            && stat_at(&dir, name)
                                .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFLNK) =>
                    {
                        return Err(format!(
                            "the outputs store {} is reached through a link inside the repository",
                            outputs.display()
                        ));
                    }
                    Err(error) => return Err(store_open_error(error, create)),
                };
                if !create
                    && !explicit
                    && current.starts_with(root)
                    && current == proof_store
                    && !store_metadata_safe(&dir.metadata().map_err(store_error)?)
                {
                    return Err(store_error(
                        "outputs store directory is not owned by the effective user or is writable by other users",
                    ));
                }
            }
            let writable = || {
                format!(
                    "the outputs store {} is writable by other users",
                    outputs.display()
                )
            };
            let metadata = dir.metadata().map_err(store_error)?;
            if metadata.mode() & 0o022 != 0 {
                return Err(writable());
            }
            if !store_metadata_safe(&metadata) {
                return Err(store_error(
                    "the outputs store is not owned by the effective user",
                ));
            }
            let sub = |parent: &File, name: &str, display: std::fmt::Arguments<'_>| {
                let result = if create {
                    private_dir(parent, name, display)
                } else {
                    let dir = dir_at(parent, OsStr::new(name), false, true, display)
                        .map_err(|error| store_open_error(error, false))?;
                    if !store_metadata_safe(&dir.metadata().map_err(store_error)?) {
                        return Err(writable());
                    }
                    Ok(dir)
                };
                result.map_err(|error| {
                    if error == "writable" {
                        writable()
                    } else {
                        error
                    }
                })
            };
            let v1 = sub(&dir, "v1", format_args!("{}/v1", outputs.display()))?;
            let objects = sub(
                &v1,
                "objects",
                format_args!("{}/v1/objects", outputs.display()),
            )?;
            let manifests = sub(
                &v1,
                "manifests",
                format_args!("{}/v1/manifests", outputs.display()),
            )?;
            let tmp = sub(&v1, "tmp", format_args!("{}/v1/tmp", outputs.display()))?;
            let lock_file = if create {
                match new_file(&v1, OsStr::new("lock")) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        store_file(&v1, OsStr::new("lock"), libc::O_RDWR).map_err(store_error)?
                    }
                    Err(error) => return Err(store_error(error)),
                }
            } else {
                store_file(&v1, OsStr::new("lock"), libc::O_RDONLY)
                    .map_err(|error| store_open_error(error, false))?
            };
            lock_until(&lock_file, create, deadline).map_err(store_error)?;
            // A store with no owner file is being created. Its proof directory must exist before any
            // object or manifest is published, and the exclusive lock keeps two creators apart.
            if create && owner_missing(&v1)? {
                ensure_new_proof_authority(proof_store, proof_root)?;
            }
            let new_owner = if create {
                match new_file(&v1, OsStr::new("owner")) {
                    Ok(mut file) => {
                        file.write_all(proof_store.as_os_str().as_bytes())
                            .map_err(store_error)?;
                        file.sync_all().map_err(store_error)?;
                        v1.sync_all().map_err(store_error)?;
                        true
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
                    Err(error) => return Err(store_error(error)),
                }
            } else {
                false
            };
            if !new_owner {
                let mut file = store_file(&v1, OsStr::new("owner"), libc::O_RDONLY)
                    .map_err(|error| store_open_error(error, create))?;
                let mut bytes = Vec::new();
                Read::by_ref(&mut file)
                    .take(1_048_577)
                    .read_to_end(&mut bytes)
                    .map_err(store_error)?;
                if bytes != proof_store.as_os_str().as_bytes() {
                    return Err("the outputs store belongs to another proof store".into());
                }
            }
            if create {
                lock_until(&lock_file, false, deadline).map_err(store_error)?;
            }
            Ok(Self {
                objects,
                manifests,
                tmp,
                lock: lock_file,
                path: outputs.to_path_buf(),
            })
        }

        fn install(&self, mut temp: Temp<'_>, hash: &str, manifest: bool) -> Result<(), String> {
            temp.file.sync_all().map_err(store_error)?;
            let parent = if manifest {
                &self.manifests
            } else {
                &self.objects
            };
            let kind = if manifest { "manifests" } else { "objects" };
            let shard = private_dir(
                parent,
                &hash[..2],
                format_args!("{}/v1/{kind}/{}", self.path.display(), &hash[..2]),
            )
            .map_err(|error| {
                if error == "writable" {
                    format!(
                        "the outputs store {} is writable by other users",
                        self.path.display()
                    )
                } else {
                    error
                }
            })?;
            let name = if manifest {
                format!("{}.json", &hash[2..])
            } else {
                hash[2..].to_owned()
            };
            match store_file(&shard, OsStr::new(&name), libc::O_RDONLY) {
                Ok(mut existing) => {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update_reader(&mut existing).map_err(store_error)?;
                    if hasher.finalize().to_hex().as_str() == hash {
                        // SAFETY: existing is the open regular file whose timestamps are updated.
                        if unsafe { libc::futimens(existing.as_raw_fd(), std::ptr::null()) } != 0 {
                            return Err(store_error(io::Error::last_os_error()));
                        }
                        return Ok(());
                    }
                    // A stored object whose bytes no longer match its name is replaced below by
                    // the temporary file, which holds bytes just hashed to `hash`. One bad object
                    // then cannot leave every later proof recorded without outputs, and readers
                    // still verify each object they restore.
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(store_error(error)),
            }
            rename_at(&self.tmp, &temp.name, &shard, OsStr::new(&name)).map_err(store_error)?;
            temp.installed = true;
            shard.sync_all().map_err(store_error)?;
            #[cfg(test)]
            if let Some(probe) = CAPTURE_PUBLISH_PROBE.with(|probe| probe.borrow_mut().take()) {
                probe()?;
            }
            Ok(())
        }
    }

    fn names(dir: &File, remaining: usize, budget: &mut WalkBudget) -> io::Result<Vec<OsString>> {
        // SAFETY: dup returns an independent descriptor owned by fdopendir.
        let duplicate = unsafe { libc::dup(dir.as_raw_fd()) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: duplicate is a valid directory descriptor.
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            // SAFETY: fdopendir failed, so duplicate is still owned here.
            unsafe {
                libc::close(duplicate);
            }
            return Err(io::Error::last_os_error());
        }
        let mut result = Vec::new();
        loop {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let errno = unsafe { libc::__errno_location() };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let errno = unsafe { libc::__error() };
            // SAFETY: errno is the current thread's errno and stream is an open directory stream.
            let entry = unsafe {
                *errno = 0;
                libc::readdir(stream)
            };
            if entry.is_null() {
                // SAFETY: errno is valid on this thread.
                let error = unsafe { *errno };
                // SAFETY: stream is open and owned here.
                unsafe {
                    libc::closedir(stream);
                }
                if error != 0 {
                    return Err(io::Error::from_raw_os_error(error));
                }
                break;
            }
            // SAFETY: d_name is NUL-terminated by readdir and remains valid until the next call.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes != b"." && bytes != b".." {
                if result.len() == remaining {
                    // SAFETY: stream is open and owned here.
                    unsafe {
                        libc::closedir(stream);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "too many entries",
                    ));
                }
                if let Err(error) = budget.queued_name(bytes.len()) {
                    // SAFETY: stream is open and owned here.
                    unsafe {
                        libc::closedir(stream);
                    }
                    return Err(error);
                }
                result.push(OsString::from_vec(bytes.to_vec()));
            }
        }
        result.sort();
        Ok(result)
    }

    fn stat_at(parent: &File, name: &OsStr) -> io::Result<libc::stat> {
        let name = c_name(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: pointers are valid and fstatat initializes stat on success.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded.
        Ok(unsafe { stat.assume_init() })
    }

    pub(super) fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
        let root_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|error| {
                PrepareError::Refusal(format!("{} could not be read: {error}", root.display()))
            })?;
        let mut prepared = Vec::with_capacity(roots.len());
        let mut first_refusal = None;
        for name in roots {
            let mut parent = root_fd
                .try_clone()
                .map_err(|error| PrepareError::Refusal(error.to_string()))?;
            let mut parts = Path::new(name).components().enumerate().peekable();
            let mut prefix = PathBuf::new();
            let mut first_missing_ancestor = None;
            let mut refusal = None;
            while let Some((index, part)) = parts.next() {
                prefix.push(part.as_os_str());
                let last = parts.peek().is_none();
                match stat_at(&parent, part.as_os_str()) {
                    Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFLNK => {
                        return Err(PrepareError::Usage(format!(
                            "--restore {name}: {} is a link",
                            prefix.display()
                        )));
                    }
                    Ok(_) if last => {
                        refusal = Some(format!("{name} existed before the run"));
                        break;
                    }
                    Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFDIR => {
                        match dir_at(
                            &parent,
                            part.as_os_str(),
                            false,
                            true,
                            format_args!("{}", prefix.display()),
                        ) {
                            Ok(next) => parent = next,
                            Err(error) => {
                                if stat_at(&parent, part.as_os_str())
                                    .is_ok_and(|now| now.st_mode & libc::S_IFMT == libc::S_IFLNK)
                                {
                                    return Err(PrepareError::Usage(format!(
                                        "--restore {name}: {} is a link",
                                        prefix.display()
                                    )));
                                }
                                refusal = Some(format!(
                                    "{} could not be read: {error}",
                                    prefix.display()
                                ));
                                break;
                            }
                        }
                    }
                    Ok(_) => {
                        refusal = Some(format!("the run did not create {name}"));
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        first_missing_ancestor = (!last).then_some(index);
                        break;
                    }
                    Err(error) => {
                        refusal = Some(format!("{} could not be read: {error}", prefix.display()));
                        break;
                    }
                }
            }
            if first_refusal.is_none() {
                first_refusal = refusal;
            }
            prepared.push(Prepared {
                root: name.clone(),
                first_missing_ancestor,
            });
        }
        match first_refusal {
            Some(reason) => Err(PrepareError::Refusal(reason)),
            None => Ok(prepared),
        }
    }

    fn read_link(parent: &File, name: &OsStr) -> io::Result<Vec<u8>> {
        let name = c_name(name)?;
        let mut bytes = vec![0; MAX_LINK + 1];
        // SAFETY: the output buffer and NUL-terminated name are valid.
        let n = unsafe {
            libc::readlinkat(
                parent.as_raw_fd(),
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        bytes.truncate(n as usize);
        Ok(bytes)
    }

    fn output_error(path: &str, error: io::Error) -> String {
        if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidData
        ) || error.raw_os_error() == Some(libc::ELOOP)
        {
            format!("{path} changed while stoop stored it")
        } else {
            format!("{path} could not be read: {error}")
        }
    }

    fn link_id(parent: &File, name: &OsStr, path: &str, root: &str) -> Result<String, String> {
        let target = read_link(parent, name).map_err(|error| output_error(path, error))?;
        let invalid = || format!("{path} is a link that leaves {root}");
        if target.len() > MAX_LINK {
            return Err(invalid());
        }
        let target = std::str::from_utf8(&target).map_err(|_| invalid())?;
        if target.is_empty() || Path::new(target).is_absolute() {
            return Err(invalid());
        }
        Ok(format!("l:{target}"))
    }

    /// The refusal for a path the secret guard stopped. It names the path and the rule, never a value.
    fn secret_refusal(path: &str, reason: &str) -> String {
        format!(
            "{path} was not captured because {reason}; a path that matches by accident can be allowed with STOOP_CAPTURE_ALLOW"
        )
    }

    struct Walk<'a> {
        root: &'a str,
        root_made_dir: bool,
        root_written: bool,
        expected: Option<&'a BTreeMap<String, Entry>>,
        store: Option<&'a Store>,
        entries: Vec<Entry>,
        count: &'a mut u64,
        bytes: &'a mut u64,
        budget: &'a mut WalkBudget,
        buffer: &'a mut [u8],
    }
    struct WalkFrame {
        dir: File,
        path: String,
        children: std::vec::IntoIter<OsString>,
        depth: usize,
    }
    impl Walk<'_> {
        fn visit(&mut self, parent: &File, name: &OsStr, path: String) -> Result<(), String> {
            let Some((dir, children, path)) = self.visit_one(parent, name, path, 0)? else {
                return Ok(());
            };
            let mut stack = vec![WalkFrame {
                dir,
                path,
                children: children.into_iter(),
                depth: 0,
            }];
            while let Some(frame) = stack.last_mut() {
                let Some(child) = frame.children.next() else {
                    stack.pop();
                    continue;
                };
                let path = format!("{}/{}", frame.path, child.to_string_lossy());
                let depth = frame.depth + 1;
                if let Some((dir, children, path)) =
                    self.visit_one(&frame.dir, &child, path, depth)?
                {
                    stack.push(WalkFrame {
                        dir,
                        path,
                        children: children.into_iter(),
                        depth,
                    });
                }
            }
            Ok(())
        }

        fn visit_one(
            &mut self,
            parent: &File,
            name: &OsStr,
            path: String,
            depth: usize,
        ) -> Result<Option<(File, Vec<OsString>, String)>, String> {
            check_deadline(self.budget.deadline).map_err(|error| error.to_string())?;
            if name.to_str().is_none() {
                return Err(format!("{} is not valid UTF-8", path));
            }
            if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".stoop") {
                return Err(format!("{path} is a reserved name"));
            }
            *self.count += 1;
            if *self.count > MAX_ENTRIES {
                return Err(format!("{} holds more than 262144 entries", self.root));
            }
            let changed = || format!("{path} changed while stoop stored it");
            let stat = stat_at(parent, name).map_err(|error| {
                if path == self.root
                    && matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
                {
                    format!("the run did not create {}", self.root)
                } else {
                    output_error(&path, error)
                }
            })?;
            let kind = stat.st_mode & libc::S_IFMT;
            if kind == libc::S_IFDIR && depth > 255 {
                return Err(format!("{} exceeds 255 directory levels", self.root));
            }
            let guard = self.budget.guard.clone().filter(|_| !self.budget.second);
            if let Some(reason) = guard
                .as_ref()
                .and_then(|guard| guard.path_refusal(&path, kind == libc::S_IFDIR))
            {
                return Err(secret_refusal(&path, &reason));
            }
            if path == self.root {
                if kind == libc::S_IFLNK {
                    return Err(format!("{} is a symbolic link", self.root));
                }
                if if kind == libc::S_IFDIR {
                    !self.root_made_dir
                } else {
                    !self.root_written
                } {
                    return Err(format!("the run did not create {}", self.root));
                }
            }
            let entry = if kind == libc::S_IFDIR {
                Entry {
                    path: path.clone(),
                    id: "d".into(),
                    size: None,
                }
            } else if kind == libc::S_IFLNK {
                Entry {
                    path: path.clone(),
                    id: link_id(parent, name, &path, self.root)?,
                    size: None,
                }
            } else if kind == libc::S_IFREG {
                let file = private_file(parent, name, libc::O_RDONLY)
                    .map_err(|error| output_error(&path, error))?;
                let meta = file
                    .metadata()
                    .map_err(|error| output_error(&path, error))?;
                if meta.dev() as u128 != stat.st_dev as u128
                    || meta.ino() as u128 != stat.st_ino as u128
                {
                    return Err(changed());
                }
                let size = meta.len();
                *self.bytes = self
                    .bytes
                    .checked_add(size)
                    .ok_or("outputs exceed 4294967296 bytes")?;
                if *self.bytes > MAX_BYTES {
                    return Err("outputs exceed 4294967296 bytes".into());
                }
                let mut source = file;
                let mut scanner = guard.as_ref().and_then(|guard| guard.scanner(&path));
                let mut hasher = blake3::Hasher::new();
                let mut temp = self
                    .store
                    .map(|s| temp(&s.tmp))
                    .transpose()
                    .map_err(store_error)?;
                let mut read = 0u64;
                loop {
                    check_deadline(self.budget.deadline).map_err(|error| error.to_string())?;
                    let n = source
                        .read(self.buffer)
                        .map_err(|error| output_error(&path, error))?;
                    if n == 0 {
                        break;
                    }
                    read += n as u64;
                    if read > size {
                        return Err(changed());
                    }
                    if let Some(reason) = scanner
                        .as_mut()
                        .and_then(|scanner| scanner.feed(&self.buffer[..n]))
                    {
                        return Err(secret_refusal(&path, &reason));
                    }
                    hasher.update(&self.buffer[..n]);
                    if let Some(temp) = &mut temp {
                        temp.file
                            .write_all(&self.buffer[..n])
                            .map_err(store_error)?;
                    }
                }
                if read != size {
                    return Err(changed());
                }
                let hash = hasher.finalize().to_hex().to_string();
                let id = crate::input::file_id(meta.mode() & 0o111 != 0, &hash);
                let entry = Entry {
                    path: path.clone(),
                    id,
                    size: Some(size),
                };
                if self
                    .expected
                    .is_some_and(|map| map.get(&path) != Some(&entry))
                {
                    return Err(changed());
                }
                if let (Some(store), Some(temp)) = (self.store, temp) {
                    store.install(temp, &hash, false)?;
                }
                entry
            } else {
                return Err(format!("{path} is a special file"));
            };
            if self
                .expected
                .is_some_and(|map| map.get(&path) != Some(&entry))
            {
                return Err(changed());
            }
            self.budget.entry(&entry.path, &entry.id, self.root)?;
            self.entries.push(entry);
            if kind == libc::S_IFDIR {
                let dir = dir_at(parent, name, false, true, format_args!("{path}"))
                    .map_err(|error| output_error(&path, error))?;
                let meta = dir.metadata().map_err(|error| output_error(&path, error))?;
                if meta.dev() as u128 != stat.st_dev as u128
                    || meta.ino() as u128 != stat.st_ino as u128
                {
                    return Err(changed());
                }
                let children = names(&dir, (MAX_ENTRIES - *self.count) as usize, self.budget)
                    .map_err(|error| {
                        if error.kind() == io::ErrorKind::FileTooLarge {
                            format!("{} holds more than 262144 entries", self.root)
                        } else if error.kind() == io::ErrorKind::OutOfMemory {
                            format!("{}'s manifest exceeds 67108864 bytes", self.root)
                        } else {
                            output_error(&path, error)
                        }
                    })?;
                return Ok(Some((dir, children, path)));
            }
            Ok(None)
        }
    }

    fn walk_budget(
        root: &Path,
        prepared: &[Prepared],
        trace: &Trace,
        expected: Option<&BTreeMap<String, Entry>>,
        store: Option<&Store>,
        budget: &mut WalkBudget,
    ) -> Result<Vec<Root>, String> {
        let root_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(store_error)?;
        let mut count = 0;
        let mut bytes = 0;
        if !budget.second {
            let root = prepared.first().map_or("", |item| item.root.as_str());
            budget.charge(64 * 1024, root)?;
            budget.charge(
                prepared
                    .len()
                    .saturating_mul(std::mem::size_of::<Root>() * 2),
                root,
            )?;
        }
        let mut buffer = vec![0u8; 64 * 1024];
        let mut result = Vec::with_capacity(prepared.len());
        for item in prepared {
            if !budget.second {
                budget.charge(item.root.len().saturating_mul(2), &item.root)?;
            }
            let physical = root.join(&item.root);
            let mut ancestors = Vec::new();
            if let Some(first_missing) = item.first_missing_ancestor {
                let mut prefix = PathBuf::new();
                let mut physical_prefix = root.to_path_buf();
                for (index, component) in Path::new(&item.root)
                    .parent()
                    .into_iter()
                    .flat_map(Path::components)
                    .enumerate()
                {
                    prefix.push(component.as_os_str());
                    physical_prefix.push(component.as_os_str());
                    if index >= first_missing && trace.created_dirs.contains(&physical_prefix) {
                        let name = prefix.to_str().expect("validated root is UTF-8");
                        if !budget.second {
                            budget.charge(
                                name.len()
                                    .saturating_mul(2)
                                    .saturating_add(std::mem::size_of::<String>() * 2),
                                &item.root,
                            )?;
                        }
                        ancestors.push(name.to_owned());
                    }
                }
            }
            let written = trace.keys.values().any(|key| key == &item.root)
                || trace.written.contains(&physical);
            // A directory the run built beside its name and renamed into place, as cargo does for
            // target, was never made at that name. Its name was found absent and is written now.
            let made_dir = trace
                .created_dirs
                .iter()
                .any(|dir| physical.starts_with(dir))
                || (written
                    && trace
                        .priors
                        .get(&item.root)
                        .is_some_and(|prior| prior == "a"));
            if !made_dir && !written {
                return Err(format!("the run did not create {}", item.root));
            }
            let mut parent = root_fd.try_clone().map_err(store_error)?;
            let path = Path::new(&item.root);
            if let Some(ancestors) = path.parent() {
                let mut prefix = PathBuf::new();
                for part in ancestors.components() {
                    prefix.push(part.as_os_str());
                    parent = match dir_at(
                        &parent,
                        part.as_os_str(),
                        false,
                        true,
                        format_args!("{}", prefix.display()),
                    ) {
                        Ok(dir) => dir,
                        Err(error) => {
                            if fs::symlink_metadata(root.join(&prefix))
                                .is_ok_and(|m| m.file_type().is_symlink())
                            {
                                return Err(format!("{} is a link", prefix.display()));
                            }
                            if error.kind() != io::ErrorKind::NotFound
                                && error.kind() != io::ErrorKind::NotADirectory
                            {
                                return Err(output_error(&prefix.to_string_lossy(), error));
                            }
                            return Err(format!("the run did not create {}", item.root));
                        }
                    };
                }
            }
            let name = path.file_name().expect("validated root has a name");
            let mut walker = Walk {
                root: &item.root,
                root_made_dir: made_dir,
                root_written: written,
                expected,
                store,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget,
                buffer: &mut buffer,
            };
            walker.visit(&parent, name, item.root.clone())?;
            walker.entries.sort_by(|a, b| a.path.cmp(&b.path));
            // The first walk charged each retained ancestor before allocating it.
            result.push(Root {
                root: item.root.clone(),
                ancestors,
                entries: walker.entries,
            });
        }
        for output in &result {
            validate_root_links(output, MAX_MANIFEST.saturating_sub(budget.used), None)?;
        }
        if let Some(expected) = expected {
            let actual: BTreeSet<&str> = result
                .iter()
                .flat_map(|r| r.entries.iter().map(|e| e.path.as_str()))
                .collect();
            if let Some(path) = expected.keys().find(|path| !actual.contains(path.as_str())) {
                return Err(format!("{path} changed while stoop stored it"));
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    fn walk(
        root: &Path,
        prepared: &[Prepared],
        trace: &Trace,
        expected: Option<&BTreeMap<String, Entry>>,
        store: Option<&Store>,
    ) -> Result<Vec<Root>, String> {
        walk_budget(
            root,
            prepared,
            trace,
            expected,
            store,
            &mut WalkBudget::new(MAX_MANIFEST),
        )
    }

    struct ManifestWriter<W> {
        output: W,
        hash: blake3::Hasher,
        written: usize,
        limit: usize,
    }
    impl<W: Write> Write for ManifestWriter<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.written) {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "manifest too large",
                ));
            }
            self.output.write_all(bytes)?;
            self.hash.update(bytes);
            self.written += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.output.flush()
        }
    }

    fn write_manifest<W: Write>(
        output: W,
        manifest: &Manifest<'_>,
        root: &str,
        limit: usize,
    ) -> Result<String, String> {
        let mut writer = ManifestWriter {
            output,
            hash: blake3::Hasher::new(),
            written: 0,
            limit,
        };
        serde_json::to_writer(&mut writer, manifest).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                format!("{root}'s manifest exceeds 67108864 bytes")
            } else {
                store_error(error)
            }
        })?;
        Ok(writer.hash.finalize().to_hex().to_string())
    }

    fn capture_routes(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        implicit_proof: bool,
        prepared: &[Prepared],
    ) -> Result<(PathBuf, Option<File>), String> {
        let proof_now = resolve_route(proof_store).map_err(store_error)?;
        if proof_now != proof_store {
            return Err(store_error("the proof store route changed during the run"));
        }
        let output_now = if !explicit && outputs.starts_with(root) {
            outputs.to_path_buf()
        } else {
            resolve_route(outputs).map_err(store_error)?
        };
        for item in prepared {
            let declared = root.join(&item.root);
            for store in [&proof_now, &output_now] {
                if declared.starts_with(store) {
                    return Err(format!("{} is inside the stoop store", item.root));
                }
                if store.starts_with(&declared) {
                    return Err(format!("{} contains the stoop store", item.root));
                }
            }
        }
        let mut proof_root = None;
        if implicit_proof {
            let repository = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(root)
                .map_err(store_error)?;
            if proof_store != root.join(".stoop") {
                if !explicit
                    && outputs.starts_with(root)
                    && stat_at(&repository, OsStr::new(".stoop"))
                        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFLNK)
                {
                    return Err(format!(
                        "the outputs store {} is reached through a link inside the repository",
                        outputs.display()
                    ));
                }
                return Err(store_error(
                    "the implicit proof store route is not a directory inside the repository",
                ));
            }
            let proof_dir = dir_at(
                &repository,
                OsStr::new(".stoop"),
                true,
                true,
                format_args!("{}", proof_store.display()),
            )
            .map_err(store_error)?;
            if !store_metadata_safe(&proof_dir.metadata().map_err(store_error)?) {
                return Err(store_error(
                    "the implicit proof store is not owned by the effective user or is writable by other users",
                ));
            }
            proof_root = Some(proof_dir);
        }
        Ok((output_now, proof_root))
    }

    pub(super) fn capture_impl(spec: Capture<'_>) -> Result<Captured, String> {
        capture_with_limit(spec, MAX_MANIFEST)
    }

    fn capture_with_limit(spec: Capture<'_>, limit: usize) -> Result<Captured, String> {
        let Capture {
            root,
            proof_store,
            outputs,
            explicit,
            implicit_proof,
            key,
            proof,
            prepared,
            trace,
        } = spec;
        let (resolved_outputs, proof_root) = capture_routes(
            root,
            proof_store,
            outputs,
            explicit,
            implicit_proof,
            prepared,
        )?;
        // Snapshot every declared entry, including ignored ones. The latter are not proof outputs.
        let mut budget = WalkBudget::new(limit);
        budget.guard = Some(std::sync::Arc::new(
            crate::capture_guard::Guard::from_process_env()?,
        ));
        let snapshot = walk_budget(root, prepared, trace, None, None, &mut budget)?;
        let expected: BTreeMap<String, Entry> = snapshot
            .into_iter()
            .flat_map(|r| r.entries)
            .map(|entry| (entry.path.clone(), entry))
            .collect();
        for output in &proof.outputs {
            if prepared
                .iter()
                .any(|r| Path::new(&output.path).starts_with(&r.root))
                && expected
                    .get(&output.path)
                    .is_none_or(|entry| entry.id != output.id)
            {
                return Err(format!("{} changed while stoop stored it", output.path));
            }
        }
        let store = Store::open(
            root,
            proof_store,
            &resolved_outputs,
            explicit,
            proof_root.as_ref(),
        )?;
        budget.second = true;
        let roots = walk_budget(
            root,
            prepared,
            trace,
            Some(&expected),
            Some(&store),
            &mut budget,
        )?;
        let entries = roots.iter().map(|r| r.entries.len() as u64).sum();
        let bytes = roots
            .iter()
            .flat_map(|r| &r.entries)
            .filter_map(|e| e.size)
            .sum();
        let content = content_key(&roots)?;
        let mut file = temp(&store.tmp).map_err(store_error)?;
        let manifest = Manifest {
            format: "stoop.outputs/1",
            key,
            core: proof.core(),
            roots,
        };
        let hash = write_manifest(
            &mut file.file,
            &manifest,
            &prepared.last().expect("roots exist").root,
            MAX_MANIFEST,
        )?;
        store.install(file, &hash, true)?;
        Ok(Captured {
            restore: Restore {
                v: 1,
                roots: prepared.iter().map(|r| r.root.clone()).collect(),
                manifest: format!("m-{hash}"),
                entries,
                bytes,
                mac: None,
                content: Some(content),
                derived: false,
            },
            _lock: store.lock,
        })
    }

    struct LoadedManifest {
        format: String,
        key: String,
        core: String,
        roots: Vec<Root>,
    }

    #[derive(Default)]
    struct ParseBudget {
        used: std::cell::Cell<usize>,
        pending: std::cell::Cell<usize>,
        scratch: std::cell::Cell<usize>,
        entries: std::cell::Cell<u64>,
    }
    impl ParseBudget {
        fn limit_error() -> io::Error {
            io::Error::new(io::ErrorKind::OutOfMemory, "manifest memory limit")
        }
        fn total(&self) -> usize {
            self.used
                .get()
                .saturating_add(self.scratch.get().max(self.pending.get().saturating_mul(2)))
                .saturating_add(self.pending.get())
        }
        fn charge(&self, amount: usize) -> io::Result<()> {
            self.used.set(self.used.get().saturating_add(amount));
            if self.total() > MAX_MANIFEST {
                return Err(Self::limit_error());
            }
            Ok(())
        }
        fn consumed(&self, amount: usize) -> io::Result<()> {
            self.pending.set(self.pending.get().saturating_add(amount));
            if self.total() > MAX_MANIFEST {
                return Err(Self::limit_error());
            }
            Ok(())
        }
        fn retain(&self, amount: usize) -> io::Result<()> {
            self.scratch
                .set(self.scratch.get().max(self.pending.get().saturating_mul(2)));
            self.pending.set(0);
            self.charge(amount)
        }
    }

    struct ManifestReader<'a> {
        source: io::BufReader<File>,
        hash: blake3::Hasher,
        budget: &'a ParseBudget,
        deadline: Option<std::time::Instant>,
        read_bytes: usize,
    }
    impl Read for ManifestReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let remaining = MAX_MANIFEST.saturating_sub(self.budget.total()) / 3;
            if remaining == 0 && !buf.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "manifest memory limit",
                ));
            }
            let length = buf.len().min(remaining);
            let count = self.source.read(&mut buf[..length])?;
            let previous = self.read_bytes;
            self.read_bytes = self.read_bytes.saturating_add(count);
            if self.read_bytes / 4096 != previous / 4096 || count == 0 {
                check_io_deadline(self.deadline)?;
            }
            self.budget.consumed(count)?;
            self.hash.update(&buf[..count]);
            Ok(count)
        }
    }

    struct ManifestSeed<'a>(&'a ParseBudget);
    struct RootsSeed<'a>(&'a ParseBudget);
    struct RootSeed<'a>(&'a ParseBudget);
    struct EntriesSeed<'a>(&'a ParseBudget);
    struct AncestorsSeed<'a>(&'a ParseBudget);

    impl<'de> serde::de::DeserializeSeed<'de> for ManifestSeed<'_> {
        type Value = LoadedManifest;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            struct Visitor<'a>(&'a ParseBudget);
            impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
                type Value = LoadedManifest;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an outputs manifest")
                }
                fn visit_map<M: serde::de::MapAccess<'de>>(
                    self,
                    mut map: M,
                ) -> Result<Self::Value, M::Error> {
                    use serde::de::Error;
                    let (mut format, mut key, mut core, mut roots) = (None, None, None, None);
                    while let Some(field) = map.next_key::<String>()? {
                        match field.as_str() {
                            "format" if format.is_none() => {
                                let value: String = map.next_value()?;
                                self.0.retain(value.capacity()).map_err(M::Error::custom)?;
                                format = Some(value);
                            }
                            "key" if key.is_none() => {
                                let value: String = map.next_value()?;
                                self.0.retain(value.capacity()).map_err(M::Error::custom)?;
                                key = Some(value);
                            }
                            "core" if core.is_none() => {
                                let value: String = map.next_value()?;
                                self.0.retain(value.capacity()).map_err(M::Error::custom)?;
                                core = Some(value);
                            }
                            "roots" if roots.is_none() => {
                                roots = Some(map.next_value_seed(RootsSeed(self.0))?)
                            }
                            _ => {
                                return Err(M::Error::custom("unknown or duplicate manifest field"))
                            }
                        }
                    }
                    Ok(LoadedManifest {
                        format: format.ok_or_else(|| M::Error::missing_field("format"))?,
                        key: key.ok_or_else(|| M::Error::missing_field("key"))?,
                        core: core.ok_or_else(|| M::Error::missing_field("core"))?,
                        roots: roots.ok_or_else(|| M::Error::missing_field("roots"))?,
                    })
                }
            }
            de.deserialize_map(Visitor(self.0))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for RootsSeed<'_> {
        type Value = Vec<Root>;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            struct Visitor<'a>(&'a ParseBudget);
            impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
                type Value = Vec<Root>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("bounded output roots")
                }
                fn visit_seq<S: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: S,
                ) -> Result<Self::Value, S::Error> {
                    use serde::de::Error;
                    let mut roots = Vec::new();
                    loop {
                        self.0
                            .charge(
                                std::mem::size_of::<Root>() * 2
                                    + std::mem::size_of::<Entry>() * 2
                                    + std::mem::size_of::<String>() * 2,
                            )
                            .map_err(S::Error::custom)?;
                        let Some(root) = seq.next_element_seed(RootSeed(self.0))? else {
                            break;
                        };
                        if roots.len() as u64 == MAX_ENTRIES {
                            return Err(S::Error::custom("too many roots"));
                        }
                        roots.push(root);
                    }
                    Ok(roots)
                }
            }
            de.deserialize_seq(Visitor(self.0))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for RootSeed<'_> {
        type Value = Root;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            struct Visitor<'a>(&'a ParseBudget);
            impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
                type Value = Root;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an output root")
                }
                fn visit_map<M: serde::de::MapAccess<'de>>(
                    self,
                    mut map: M,
                ) -> Result<Self::Value, M::Error> {
                    use serde::de::Error;
                    let (mut root, mut ancestors, mut entries) = (None, None, None);
                    while let Some(field) = map.next_key::<String>()? {
                        match field.as_str() {
                            "root" if root.is_none() => {
                                let value: String = map.next_value()?;
                                self.0.retain(value.capacity()).map_err(M::Error::custom)?;
                                root = Some(value);
                            }
                            "ancestors" if ancestors.is_none() => {
                                ancestors = Some(map.next_value_seed(AncestorsSeed(self.0))?)
                            }
                            "entries" if entries.is_none() => {
                                entries = Some(map.next_value_seed(EntriesSeed(self.0))?)
                            }
                            _ => return Err(M::Error::custom("unknown or duplicate root field")),
                        }
                    }
                    Ok(Root {
                        root: root.ok_or_else(|| M::Error::missing_field("root"))?,
                        ancestors: ancestors.ok_or_else(|| M::Error::missing_field("ancestors"))?,
                        entries: entries.ok_or_else(|| M::Error::missing_field("entries"))?,
                    })
                }
            }
            de.deserialize_map(Visitor(self.0))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for EntriesSeed<'_> {
        type Value = Vec<Entry>;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            struct Visitor<'a>(&'a ParseBudget);
            impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
                type Value = Vec<Entry>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("bounded output entries")
                }
                fn visit_seq<S: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: S,
                ) -> Result<Self::Value, S::Error> {
                    use serde::de::Error;
                    let mut entries = Vec::new();
                    loop {
                        self.0
                            .charge(std::mem::size_of::<Entry>() * 2)
                            .map_err(S::Error::custom)?;
                        let Some(entry) = seq.next_element::<Entry>()? else {
                            break;
                        };
                        self.0
                            .retain(entry.path.capacity().saturating_add(entry.id.capacity()))
                            .map_err(S::Error::custom)?;
                        let count = self.0.entries.get() + 1;
                        if count > MAX_ENTRIES {
                            return Err(S::Error::custom("too many entries"));
                        }
                        self.0.entries.set(count);
                        entries.push(entry);
                    }
                    Ok(entries)
                }
            }
            de.deserialize_seq(Visitor(self.0))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for AncestorsSeed<'_> {
        type Value = Vec<String>;
        fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
            struct Visitor<'a>(&'a ParseBudget);
            impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
                type Value = Vec<String>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("bounded output ancestors")
                }
                fn visit_seq<S: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: S,
                ) -> Result<Self::Value, S::Error> {
                    use serde::de::Error;
                    let mut ancestors = Vec::new();
                    loop {
                        self.0
                            .charge(std::mem::size_of::<String>() * 2)
                            .map_err(S::Error::custom)?;
                        let Some(ancestor) = seq.next_element::<String>()? else {
                            break;
                        };
                        self.0
                            .retain(ancestor.capacity())
                            .map_err(S::Error::custom)?;
                        if ancestors.len() == 255 {
                            return Err(S::Error::custom("too many ancestors"));
                        }
                        ancestors.push(ancestor);
                    }
                    Ok(ancestors)
                }
            }
            de.deserialize_seq(Visitor(self.0))
        }
    }

    fn safe_relative_path(path: &str) -> bool {
        !path.is_empty()
            && !path.as_bytes().contains(&0)
            && path.split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && !part.eq_ignore_ascii_case(".git")
                    && !part.eq_ignore_ascii_case(".stoop")
            })
    }

    fn exact_entry<'a>(root: &'a Root, path: &str) -> Option<&'a Entry> {
        root.entries
            .binary_search_by(|candidate| candidate.path.as_str().cmp(path))
            .ok()
            .map(|index| &root.entries[index])
    }

    fn validate_root_links(
        root: &Root,
        available: usize,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), String> {
        for entry in &root.entries {
            check_deadline(deadline).map_err(|error| error.to_string())?;
            let Some(target) = entry.id.strip_prefix("l:") else {
                continue;
            };
            let invalid = || format!("{} is a link that leaves {}", entry.path, root.root);
            let parent = entry.path.rsplit_once('/').map_or("", |(parent, _)| parent);
            let relative = if parent == root.root {
                ""
            } else {
                parent
                    .strip_prefix(&root.root)
                    .and_then(|p| p.strip_prefix('/'))
                    .ok_or_else(invalid)?
            };
            let initial_cost = root
                .root
                .len()
                .saturating_add(relative.len())
                .saturating_mul(2)
                .saturating_add(
                    relative
                        .split('/')
                        .count()
                        .saturating_mul(2 * std::mem::size_of::<usize>()),
                )
                .saturating_add(1024);
            if initial_cost > available {
                return Err(format!("{}'s manifest exceeds 67108864 bytes", root.root));
            }
            let mut resolved = root.root.clone();
            let mut positions: Vec<(usize, bool)> = Vec::new();
            for part in relative.split('/').filter(|part| !part.is_empty()) {
                let position = resolved.len();
                resolved.push('/');
                resolved.push_str(part);
                let directory = exact_entry(root, &resolved).is_some_and(|entry| entry.id == "d");
                positions.push((position, directory));
            }
            let mut frames = vec![target.split('/')];
            let mut hops = 0;
            while let Some(frame) = frames.last_mut() {
                check_deadline(deadline).map_err(|error| error.to_string())?;
                let Some(part) = frame.next() else {
                    frames.pop();
                    continue;
                };
                match part {
                    "" | "." => continue,
                    ".." => {
                        let (previous, directory) = positions.pop().ok_or_else(invalid)?;
                        if !directory {
                            return Err(format!(
                                "{} is a link whose target backs out of a name that is not a directory in {}",
                                entry.path, root.root
                            ));
                        }
                        resolved.truncate(previous);
                        continue;
                    }
                    _ if part.eq_ignore_ascii_case(".git")
                        || part.eq_ignore_ascii_case(".stoop") =>
                    {
                        return Err(format!("{} is a reserved name", entry.path));
                    }
                    _ => {}
                }
                let cost = resolved
                    .len()
                    .saturating_add(part.len())
                    .saturating_add(1)
                    .saturating_mul(2)
                    .saturating_add(
                        (positions.len() + 1).saturating_mul(2 * std::mem::size_of::<usize>()),
                    )
                    .saturating_add(
                        (frames.len() + 1)
                            .saturating_mul(2 * std::mem::size_of::<std::str::Split<'_, char>>()),
                    )
                    .saturating_add(1024);
                if cost > available {
                    return Err(format!("{}'s manifest exceeds 67108864 bytes", root.root));
                }
                let position = resolved.len();
                resolved.push('/');
                resolved.push_str(part);
                let found = exact_entry(root, &resolved);
                if let Some(next) = found.and_then(|entry| entry.id.strip_prefix("l:")) {
                    hops += 1;
                    if hops > 40 || next.is_empty() || Path::new(next).is_absolute() {
                        return Err(invalid());
                    }
                    resolved.truncate(position);
                    frames.push(next.split('/'));
                } else {
                    positions.push((position, found.is_some_and(|entry| entry.id == "d")));
                }
            }
        }
        Ok(())
    }

    fn validate_manifest(
        manifest: &LoadedManifest,
        restore: &Restore,
        proof: &Proof,
        key: &str,
        available: usize,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), &'static str> {
        if manifest.key != key || manifest.core != proof.core() {
            return Err("belongs to another proof");
        }
        if restore.v != 1
            || manifest.format != "stoop.outputs/1"
            || manifest.roots.len() != restore.roots.len()
            || manifest
                .roots
                .iter()
                .zip(&restore.roots)
                .any(|(a, b)| a.root != *b)
        {
            return Err("is damaged");
        }
        let mut count = 0u64;
        let mut bytes = 0u64;
        for root in &manifest.roots {
            check_deadline(deadline).map_err(|_| "deadline expired")?;
            if !safe_relative_path(&root.root)
                || root
                    .entries
                    .first()
                    .is_none_or(|entry| entry.path != root.root || entry.id.starts_with("l:"))
            {
                return Err("is damaged");
            }
            let mut last_ancestor: Option<&str> = None;
            for ancestor in &root.ancestors {
                if !safe_relative_path(ancestor)
                    || !Path::new(&root.root).starts_with(ancestor)
                    || ancestor == &root.root
                    || last_ancestor.is_some_and(|previous| previous >= ancestor.as_str())
                {
                    return Err("is damaged");
                }
                last_ancestor = Some(ancestor);
            }
            let mut previous: Option<&str> = None;
            for entry in &root.entries {
                check_deadline(deadline).map_err(|_| "deadline expired")?;
                if !safe_relative_path(&entry.path)
                    || !Path::new(&entry.path).starts_with(&root.root)
                    || previous.is_some_and(|path| path >= entry.path.as_str())
                {
                    return Err("is damaged");
                }
                if entry.id == "d"
                    && Path::new(&entry.path)
                        .strip_prefix(&root.root)
                        .map_or(true, |relative| relative.components().count() > 255)
                {
                    return Err("is damaged");
                }
                previous = Some(&entry.path);
                if entry.path != root.root {
                    let Some(parent) = Path::new(&entry.path).parent().and_then(Path::to_str)
                    else {
                        return Err("is damaged");
                    };
                    let parent_entry = root
                        .entries
                        .binary_search_by(|candidate| candidate.path.as_str().cmp(parent))
                        .ok()
                        .map(|index| &root.entries[index]);
                    if !parent_entry.is_some_and(|parent| parent.id == "d") {
                        return Err("is damaged");
                    }
                }
                if entry.id == "d" {
                    if entry.size.is_some() {
                        return Err("is damaged");
                    }
                } else if let Some(hash) = entry
                    .id
                    .strip_prefix("f:")
                    .or_else(|| entry.id.strip_prefix("x:"))
                {
                    if !hash_text(hash) {
                        return Err("is damaged");
                    }
                    bytes = bytes
                        .checked_add(entry.size.ok_or("is damaged")?)
                        .ok_or("is damaged")?;
                    if bytes > MAX_BYTES {
                        return Err("is damaged");
                    }
                } else if let Some(target) = entry.id.strip_prefix("l:") {
                    if entry.size.is_some()
                        || target.is_empty()
                        || target.len() > MAX_LINK
                        || target.as_bytes().contains(&0)
                        || Path::new(target).is_absolute()
                    {
                        return Err("is damaged");
                    }
                } else {
                    return Err("is damaged");
                }
                count += 1;
                if count > MAX_ENTRIES {
                    return Err("is damaged");
                }
            }
            validate_root_links(root, available, deadline).map_err(|_| "is damaged")?;
        }
        if count != restore.entries || bytes != restore.bytes {
            return Err("is damaged");
        }
        Ok(())
    }

    fn store_member(parent: &File, hash: &str, manifest: bool) -> io::Result<File> {
        let shard = dir_at(
            parent,
            OsStr::new(&hash[..2]),
            false,
            true,
            format_args!("store shard"),
        )?;
        if !store_metadata_safe(&shard.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe outputs store shard",
            ));
        }
        let name = if manifest {
            format!("{}.json", &hash[2..])
        } else {
            hash[2..].to_owned()
        };
        store_file(&shard, OsStr::new(&name), libc::O_RDONLY)
    }

    fn validate_restore_header(
        proof: &Proof,
        deadline: Option<std::time::Instant>,
    ) -> Result<&Restore, RestoreError> {
        check_deadline(deadline)?;
        let restore = proof
            .restore
            .as_ref()
            .ok_or_else(|| RestoreError::Invalid("no restore manifest".into()))?;
        let root = restore.roots.first().map_or("<output>", String::as_str);
        let damaged = || {
            RestoreError::Invalid(format!(
                "cannot restore {root}: manifest {} is damaged",
                restore.manifest
            ))
        };
        if restore.v != 1
            || restore.roots.is_empty()
            || restore.entries < restore.roots.len() as u64
            || restore.entries > MAX_ENTRIES
            || restore.bytes > MAX_BYTES
            || !restore.manifest.strip_prefix("m-").is_some_and(hash_text)
            || restore
                .content
                .as_deref()
                .is_some_and(|content| !content.strip_prefix("o-").is_some_and(hash_text))
        {
            return Err(damaged());
        }
        let mut previous: Option<&str> = None;
        for name in &restore.roots {
            check_deadline(deadline)?;
            if !safe_relative_path(name)
                || name.len() > 4096
                || Path::new(name).components().count() > 255
                || name == ".stoopignore"
                || name == ".stoop.toml"
                || previous.is_some_and(|prior| prior >= name.as_str())
            {
                return Err(damaged());
            }
            previous = Some(name);
            let mut ancestor = Path::new(name).parent();
            while let Some(parent) = ancestor.filter(|path| !path.as_os_str().is_empty()) {
                if restore
                    .roots
                    .binary_search_by(|root| root.as_str().cmp(parent.to_str().unwrap_or("")))
                    .is_ok()
                {
                    return Err(damaged());
                }
                ancestor = parent.parent();
            }
        }
        Ok(restore)
    }

    fn load_manifest(
        store: &Store,
        proof: &Proof,
        key: &str,
        budget: &ParseBudget,
        deadline: Option<std::time::Instant>,
    ) -> Result<LoadedManifest, RestoreError> {
        use serde::de::DeserializeSeed;
        check_deadline(deadline)?;
        let restore = validate_restore_header(proof, deadline)?;
        let root = restore.roots.first().map_or("<output>", String::as_str);
        let damaged = || {
            RestoreError::Invalid(format!(
                "cannot restore {root}: manifest {} is damaged",
                restore.manifest
            ))
        };
        let hash = restore
            .manifest
            .strip_prefix("m-")
            .expect("validated manifest");
        let file = store_member(&store.manifests, hash, true).map_err(|error| {
            if check_deadline(deadline).is_err() {
                RestoreError::Expired
            } else if error.kind() == io::ErrorKind::NotFound {
                RestoreError::MissingCas(format!(
                    "cannot restore {root}: manifest {} is not in the outputs store",
                    restore.manifest
                ))
            } else {
                RestoreError::Invalid(format!(
                    "cannot restore {root}: could not read the outputs store: {error}"
                ))
            }
        })?;
        if file.metadata().map_err(|_| damaged())?.len() > MAX_MANIFEST as u64 {
            return Err(damaged());
        }
        budget.charge(16 * 1024).map_err(|_| damaged())?;
        let mut reader = ManifestReader {
            source: io::BufReader::new(file),
            hash: blake3::Hasher::new(),
            budget,
            deadline,
            read_bytes: 0,
        };
        let manifest = {
            let mut decoder = serde_json::Deserializer::from_reader(&mut reader);
            let classify = |error: serde_json::Error| match error.io_error_kind() {
                Some(io::ErrorKind::TimedOut) if check_deadline(deadline).is_err() => {
                    RestoreError::Expired
                }
                Some(io::ErrorKind::OutOfMemory) | None => damaged(),
                Some(_) => RestoreError::Invalid(format!(
                    "cannot restore {root}: could not read the outputs store: {error}"
                )),
            };
            let value = ManifestSeed(budget)
                .deserialize(&mut decoder)
                .map_err(classify)?;
            decoder.end().map_err(classify)?;
            value
        };
        budget.retain(0).map_err(|_| damaged())?;
        if reader.hash.finalize().to_hex().as_str() != hash {
            return Err(damaged());
        }
        let valid = validate_manifest(
            &manifest,
            restore,
            proof,
            key,
            MAX_MANIFEST.saturating_sub(budget.total()),
            deadline,
        );
        check_deadline(deadline)?;
        valid.map_err(|reason| {
            RestoreError::Invalid(format!(
                "cannot restore {root}: manifest {} {reason}",
                restore.manifest
            ))
        })?;
        Ok(manifest)
    }
    struct Member {
        hash: String,
        size: u64,
        modified: std::time::SystemTime,
    }

    /// Opens every shard and file without following links, applying capture's owner and mode checks.
    fn members(parent: &File, manifest: bool) -> Result<Vec<Member>, String> {
        let mut result = Vec::new();
        let mut budget = WalkBudget::new(MAX_MANIFEST);
        for shard_name in names(parent, usize::MAX, &mut budget).map_err(store_error)? {
            let Some(shard_text) = shard_name.to_str() else {
                continue;
            };
            if shard_text.len() != 2
                || !shard_text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                continue;
            }
            let shard = dir_at(
                parent,
                &shard_name,
                false,
                true,
                format_args!("store shard"),
            )
            .map_err(store_error)?;
            if !store_metadata_safe(&shard.metadata().map_err(store_error)?) {
                return Err(store_error("unsafe outputs store shard"));
            }
            for name in names(&shard, usize::MAX, &mut budget).map_err(store_error)? {
                let Some(text) = name.to_str() else {
                    continue;
                };
                let suffix = if manifest {
                    text.strip_suffix(".json")
                } else {
                    Some(text)
                };
                let Some(suffix) = suffix else { continue };
                if suffix.len() != 62 {
                    continue;
                }
                let hash = format!("{shard_text}{suffix}");
                if !hash_text(&hash) {
                    continue;
                }
                let file = store_file(&shard, &name, libc::O_RDONLY).map_err(store_error)?;
                let metadata = file.metadata().map_err(store_error)?;
                result.push(Member {
                    hash,
                    size: metadata.len(),
                    modified: metadata.modified().map_err(store_error)?,
                });
            }
        }
        // `names` sorts both shard names and the names within each shard.
        #[cfg(test)]
        REVERSE_INVENTORY_FOR_TEST.with(|probe| {
            if probe.get() == Some(manifest) {
                result.reverse();
            }
        });
        if result.windows(2).any(|pair| pair[0].hash > pair[1].hash) {
            return Err(store_error("outputs store inventory is not sorted"));
        }
        Ok(result)
    }

    fn existing_store(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
    ) -> Result<Option<Store>, String> {
        match Store::open_existing(root, proof_store, outputs, explicit) {
            Ok(store) => Ok(Some(store)),
            Err(error) if error == MISSING_STORE => match fs::symlink_metadata(outputs) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                _ => Err(store_error("outputs store is incomplete")),
            },
            Err(error) => Err(error),
        }
    }

    pub(super) fn store_counts(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
    ) -> Result<StoreCounts, String> {
        let Some(store) = existing_store(root, proof_store, outputs, explicit)? else {
            return Ok(StoreCounts::default());
        };
        let manifests = members(&store.manifests, true)?;
        let objects = members(&store.objects, false)?;
        let bytes = objects.iter().try_fold(0u64, |total, member| {
            total
                .checked_add(member.size)
                .ok_or_else(|| store_error("object byte count overflow"))
        })?;
        Ok(StoreCounts {
            manifests: manifests.len() as u64,
            objects: objects.len() as u64,
            bytes,
        })
    }

    fn protected_by_grace(modified: std::time::SystemTime, grace: u64) -> bool {
        grace != 0
            && modified
                .elapsed()
                .map_or(true, |age| age < std::time::Duration::from_secs(grace))
    }

    /// Marks the member a reference names, when the store holds it. A reference to an absent
    /// member costs nothing: the member is already gone, and restore reports it as missing. The
    /// marks cannot outgrow the member lists, which `members` already bounds by name bytes.
    fn mark<'a>(inventory: &'a [Member], marks: &mut BTreeSet<&'a str>, hash: &str) {
        if let Ok(index) = inventory.binary_search_by(|member| member.hash.as_str().cmp(hash)) {
            marks.insert(inventory[index].hash.as_str());
        }
    }

    /// Marks what the proofs in `proof_store` keep alive: the manifests they name (against the
    /// manifest inventory) and the log objects they name (against the object inventory). A
    /// reference to something the store no longer holds marks nothing.
    fn proof_marks<'a>(
        proof_store: &Path,
        proof_limit: usize,
        manifests: &'a [Member],
        objects: &'a [Member],
        marks: &mut BTreeSet<&'a str>,
        logs: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(proof_store)
            .map_err(|error| format!("could not read proofs: {error}"))?;
        let root_metadata = root.metadata().map_err(store_error)?;
        if !store_metadata_safe(&root_metadata) {
            return Err("could not read proofs: proof store is not owned by the effective user or is writable by other users".into());
        }
        let private_root = root_metadata.mode() & 0o077 == 0;
        let dir = dir_at(
            &root,
            OsStr::new("proofs"),
            false,
            true,
            format_args!("proofs"),
        )
        .map_err(|error| format!("could not read proofs: {error}"))?;
        if !proof_child_safe(&dir.metadata().map_err(store_error)?, private_root) {
            return Err("could not read proofs: proof directory is not owned by the effective user or is writable by other users".into());
        }
        let mut names_budget = WalkBudget::new(MAX_MANIFEST);
        for name in names(&dir, usize::MAX, &mut names_budget)
            .map_err(|error| format!("could not read proofs: {error}"))?
        {
            if !name.as_bytes().ends_with(b".json") {
                continue;
            }
            let filename = name
                .to_str()
                .ok_or("could not read proofs: invalid proof filename")?;
            let mut file = private_file(&dir, &name, libc::O_RDONLY)
                .map_err(|error| format!("could not read proofs: {error}"))?;
            let metadata = file.metadata().map_err(store_error)?;
            if !proof_child_safe(&metadata, private_root) {
                return Err("could not read proofs: proof file is not owned by the effective user or is writable by other users".into());
            }
            let size = metadata.len();
            if size > proof_limit as u64 {
                return Err("could not read proofs: proof file exceeds the size limit".into());
            }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(proof_limit.saturating_add(1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|error| format!("could not read proofs: {error}"))?;
            if bytes.len() > proof_limit {
                return Err("could not read proofs: proof file exceeds the size limit".into());
            }
            crate::proof::Store::visit_output_references(&bytes, filename, |reference| {
                match reference {
                    crate::proof::OutputReference::Manifest(hash) => mark(manifests, marks, hash),
                    crate::proof::OutputReference::Log(object) => mark(objects, logs, object),
                }
                Ok(())
            })
            .map_err(|error| format!("could not read proofs: {error}"))?;
        }
        Ok(())
    }

    /// Reads one manifest file under the parse budget and returns it with the digest of its bytes.
    /// The format must be the one this version writes. Whether the digest is the right one is for
    /// the caller to say.
    fn parse_manifest_file(file: File) -> Result<(LoadedManifest, String), String> {
        use serde::de::DeserializeSeed;
        if file.metadata().map_err(store_error)?.len() > MAX_MANIFEST as u64 {
            return Err(store_error("manifest exceeds the size limit"));
        }
        let budget = ParseBudget::default();
        budget.charge(16 * 1024).map_err(store_error)?;
        let mut reader = ManifestReader {
            source: io::BufReader::new(file),
            hash: blake3::Hasher::new(),
            budget: &budget,
            deadline: None,
            read_bytes: 0,
        };
        let manifest = {
            let mut decoder = serde_json::Deserializer::from_reader(&mut reader);
            let manifest = ManifestSeed(&budget)
                .deserialize(&mut decoder)
                .map_err(store_error)?;
            decoder.end().map_err(store_error)?;
            manifest
        };
        if manifest.format != "stoop.outputs/1" {
            return Err(store_error("damaged outputs manifest"));
        }
        Ok((manifest, reader.hash.finalize().to_hex().to_string()))
    }

    /// The objects a set of outputs names, each once. An entry this version does not write is damage.
    fn named_objects(roots: &[Root]) -> Result<BTreeSet<String>, String> {
        let mut objects = BTreeSet::new();
        for entry in roots.iter().flat_map(|root| &root.entries) {
            if let Some(hash) = entry
                .id
                .strip_prefix("f:")
                .or_else(|| entry.id.strip_prefix("x:"))
            {
                if !hash_text(hash) {
                    return Err(store_error("invalid object reference"));
                }
                objects.insert(hash.to_owned());
            } else if entry.id != "d" && !entry.id.starts_with("l:") {
                return Err(store_error("invalid output entry"));
            }
        }
        Ok(objects)
    }

    /// Names a set of outputs by what is in it, not by the proof that recorded it: the same paths
    /// holding the same bytes make the same name, whoever recorded them and whenever. A cache
    /// entry holding these outputs is named by it, so a rebuild that changes no output costs no
    /// new entry.
    fn content_key(roots: &[Root]) -> Result<String, String> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"stoop.outputs.content/1\0");
        serde_json::to_writer(&mut hasher, roots).map_err(store_error)?;
        Ok(format!("o-{}", hasher.finalize().to_hex()))
    }

    /// The objects a stored manifest names, each once. The manifest's own bytes must hash to its
    /// name and be in the format this version writes; anything else is a damaged manifest.
    fn manifest_objects(store: &Store, hash: &str) -> Result<BTreeSet<String>, String> {
        let file = store_member(&store.manifests, hash, true).map_err(store_error)?;
        let (manifest, digest) = parse_manifest_file(file)?;
        if digest != hash {
            return Err(store_error("damaged outputs manifest"));
        }
        named_objects(&manifest.roots)
    }

    /// Parse every manifest that will remain, including unmarked manifests protected by grace.
    fn referenced_objects<'a>(
        store: &Store,
        hash: &str,
        inventory: &'a [Member],
        objects: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        for object in manifest_objects(store, hash)? {
            mark(inventory, objects, &object);
        }
        Ok(())
    }

    /// A stored manifest's content key and the objects it names. The manifest's own bytes must
    /// hash to its name: a damaged manifest is an error.
    fn stored_content(store: &Store, hash: &str) -> Result<(String, BTreeSet<String>), String> {
        let file = store_member(&store.manifests, hash, true).map_err(store_error)?;
        let (manifest, digest) = parse_manifest_file(file)?;
        if digest != hash {
            return Err(store_error("damaged outputs manifest"));
        }
        Ok((
            content_key(&manifest.roots)?,
            named_objects(&manifest.roots)?,
        ))
    }

    /// The sets of outputs a stored proof names whose manifest and every object the store still
    /// holds: what a bundle can be made of. A manifest that is damaged or incomplete is left out,
    /// because a bundle of it could never restore. Manifests that record the same outputs, the
    /// same paths holding the same bytes as a rebuild makes, are one bundle.
    pub(super) fn list_bundles(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
    ) -> Result<Vec<Bundle>, String> {
        let Some(store) = existing_store(root, proof_store, outputs, explicit)? else {
            return Ok(Vec::new());
        };
        let manifests = members(&store.manifests, true)?;
        let objects = members(&store.objects, false)?;
        if manifests.is_empty() && objects.is_empty() {
            return Ok(Vec::new());
        }
        let mut marked = BTreeSet::new();
        let mut logs = BTreeSet::new();
        proof_marks(
            proof_store,
            MAX_PROOF_FILE,
            &manifests,
            &objects,
            &mut marked,
            &mut logs,
        )?;
        let mut bundles: BTreeMap<String, Bundle> = BTreeMap::new();
        for manifest in &manifests {
            if !marked.contains(manifest.hash.as_str()) {
                continue;
            }
            let Ok((content, named)) = stored_content(&store, &manifest.hash) else {
                continue;
            };
            if bundles.contains_key(&content) {
                continue;
            }
            let mut bytes = 0u64;
            let mut complete = true;
            for object in &named {
                match objects.binary_search_by(|member| member.hash.as_str().cmp(object)) {
                    Ok(index) => bytes = bytes.saturating_add(objects[index].size),
                    Err(_) => {
                        complete = false;
                        break;
                    }
                }
            }
            if complete {
                let digest = content.strip_prefix("o-").unwrap_or(&content).to_owned();
                bundles.insert(
                    content,
                    Bundle {
                        content: digest,
                        objects: named.len() as u64,
                        bytes,
                    },
                );
            }
        }
        // A log is a bundle of one object, named apart from every set of outputs.
        for object in logs {
            let Ok(index) = objects.binary_search_by(|member| member.hash.as_str().cmp(object))
            else {
                continue;
            };
            let content = crate::log::object_content(object);
            bundles.insert(
                format!("l-{content}"),
                Bundle {
                    content,
                    objects: 1,
                    bytes: objects[index].size,
                },
            );
        }
        Ok(bundles.into_values().collect())
    }

    /// Copies one store member into `into`, in the store's own layout, hashing as it goes.
    fn copy_out(
        store: &Store,
        into: &Path,
        hash: &str,
        manifest: bool,
        limit: u64,
    ) -> Result<u64, String> {
        use std::os::unix::fs::DirBuilderExt;
        let what = if manifest { "manifest" } else { "object" };
        let parent = if manifest {
            &store.manifests
        } else {
            &store.objects
        };
        let mut input = store_member(parent, hash, manifest)
            .map_err(|error| format!("the outputs store has no readable {what} {hash}: {error}"))?;
        let name = if manifest {
            format!("{}.json", &hash[2..])
        } else {
            hash[2..].to_owned()
        };
        let shard = into
            .join(if manifest { "manifests" } else { "objects" })
            .join(&hash[..2]);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&shard)
            .map_err(store_error)?;
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(shard.join(name))
            .map_err(store_error)?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            let count = input.read(&mut buffer).map_err(store_error)?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > limit {
                return Err(format!("the {what} {hash} exceeds its size limit"));
            }
            hasher.update(&buffer[..count]);
            output.write_all(&buffer[..count]).map_err(store_error)?;
        }
        if hasher.finalize().to_hex().as_str() != hash {
            return Err(format!("the {what} {hash} does not match its digest"));
        }
        Ok(total)
    }

    /// Copies the outputs with this content digest into `into`, which must be an empty private
    /// directory the caller owns: one manifest that records them and every object it names, in
    /// the outputs store's own layout. Each member is hashed on the way, so a damaged store file
    /// is refused here and never published under a name it does not have. Whoever fetches the
    /// bundle rebuilds the manifest for their own proof, so which recording's manifest travels
    /// does not matter. On an error `into` may hold part of the bundle; the caller removes it.
    pub(super) fn export_bundle(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        content: &str,
        into: &Path,
    ) -> Result<Bundle, String> {
        if !hash_text(content) {
            return Err("not a content digest".into());
        }
        let Some(store) = existing_store(root, proof_store, outputs, explicit)? else {
            return Err("there is no outputs store".into());
        };
        let wanted = format!("o-{content}");
        // A set of outputs (its manifest and objects), or else a log (one object).
        let mut found: Option<(Option<String>, BTreeSet<String>)> = None;
        for manifest in members(&store.manifests, true)? {
            if let Ok((key, named)) = stored_content(&store, &manifest.hash) {
                if key == wanted {
                    found = Some((Some(manifest.hash), named));
                    break;
                }
            }
        }
        if found.is_none() {
            let manifests = members(&store.manifests, true)?;
            let objects = members(&store.objects, false)?;
            let mut marked = BTreeSet::new();
            let mut logs = BTreeSet::new();
            proof_marks(
                proof_store,
                MAX_PROOF_FILE,
                &manifests,
                &objects,
                &mut marked,
                &mut logs,
            )?;
            let log = logs
                .into_iter()
                .find(|object| crate::log::object_content(object) == content)
                .map(str::to_owned);
            if let Some(object) = log {
                found = Some((None, BTreeSet::from([object])));
            }
        }
        let Some((manifest, named)) = found else {
            return Err("the outputs store holds no outputs with that content digest".into());
        };
        let destination = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(into)
            .map_err(|error| format!("cannot use {}: {error}", into.display()))?;
        let metadata = destination.metadata().map_err(store_error)?;
        // SAFETY: geteuid reads the effective user of this process.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(format!(
                "{} is not a private directory owned by this user",
                into.display()
            ));
        }
        if fs::read_dir(into)
            .map_err(|error| format!("cannot use {}: {error}", into.display()))?
            .next()
            .is_some()
        {
            return Err(format!("{} is not empty", into.display()));
        }
        let mut bytes = 0u64;
        let limit = if manifest.is_some() {
            MAX_PROOF_FILE as u64
        } else {
            crate::log::MAX_STORED as u64
        };
        for object in &named {
            let size = copy_out(&store, into, object, false, limit)?;
            bytes = bytes
                .checked_add(size)
                .filter(|total| *total <= MAX_BYTES)
                .ok_or("the bundle exceeds the 4 GiB limit")?;
        }
        if let Some(manifest) = &manifest {
            copy_out(&store, into, manifest, true, MAX_MANIFEST as u64)?;
        }
        Ok(Bundle {
            content: content.to_owned(),
            objects: named.len() as u64,
            bytes,
        })
    }

    pub(crate) fn pack_selected_bundles(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        (key, proof): (&str, &Proof),
        into: &Path,
        budget: u64,
    ) -> Result<PackedBundles, String> {
        use std::os::unix::fs::DirBuilderExt;

        if let Some(log) = &proof.log {
            log.validate()?;
        }
        if proof.restore.is_some() {
            validate_restore_header(proof, None).map_err(|error| error.to_string())?;
        }
        let restore_bundle = match &proof.restore {
            Some(restore) => {
                let Some(content) = restore
                    .content
                    .as_deref()
                    .and_then(|value| value.strip_prefix("o-"))
                else {
                    return Err("the selected proof's outputs have no bundle digest".into());
                };
                let manifest_hash = restore
                    .manifest
                    .strip_prefix("m-")
                    .expect("validated restore manifest");
                Some((content.to_owned(), manifest_hash.to_owned(), restore))
            }
            None => None,
        };
        let log_bundle = proof.log.as_ref().and_then(|reference| {
            reference.object.as_deref().map(|object| {
                (
                    crate::log::object_content(object),
                    object.to_owned(),
                    reference,
                )
            })
        });
        if restore_bundle.is_none() && log_bundle.is_none() {
            return Ok(PackedBundles::default());
        }
        let Some(proof_root) = open_proof_root(proof_store)? else {
            return Err("the proof store does not exist".into());
        };
        let proof_root_meta = proof_root.metadata().map_err(store_error)?;
        if !store_metadata_safe(&proof_root_meta) {
            return Err(
                "could not read proofs: proof store is not owned by the effective user or is writable by other users"
                    .into(),
            );
        }
        let Some(store) = existing_store(root, proof_store, outputs, explicit)? else {
            return Err("the outputs store is missing a named bundle".into());
        };
        let into_root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(into)
            .map_err(|error| format!("cannot use {}: {error}", into.display()))?;
        if !store_metadata_safe(&into_root.metadata().map_err(store_error)?) {
            return Err(format!("{} is unsafe", into.display()));
        }
        let _bundles_root = dir_at(
            &into_root,
            OsStr::new("bundles"),
            true,
            true,
            format_args!("{}/bundles", into.display()),
        )
        .map_err(|error| format!("cannot write {}/bundles: {error}", into.display()))?;

        let mut packed = PackedBundles::default();
        if let Some((content, manifest_hash, restore)) = restore_bundle {
            let file = store_member(&store.manifests, &manifest_hash, true)
                .map_err(|error| format!("missing named outputs manifest: {error}"))?;
            let (manifest, digest) = parse_manifest_file(file)?;
            if digest != manifest_hash {
                return Err("damaged named outputs manifest".into());
            }
            validate_manifest(&manifest, restore, proof, key, MAX_MANIFEST, None)
                .map_err(|reason| format!("named outputs manifest {reason}"))?;
            if content_key(&manifest.roots)? != format!("o-{content}") {
                return Err("named outputs manifest does not match its content digest".into());
            }
            let named = named_objects(&manifest.roots)?;
            let directory = into.join("bundles").join(&content);
            if fs::symlink_metadata(&directory).is_ok() {
                return Err(format!("{} already exists", directory.display()));
            }
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|error| format!("cannot write {}: {error}", directory.display()))?;
            let result = (|| -> Result<u64, String> {
                let mut obj_total = 0u64;
                for object in &named {
                    let size = copy_out(&store, &directory, object, false, MAX_PROOF_FILE as u64)?;
                    obj_total = obj_total
                        .checked_add(size)
                        .filter(|total| *total <= MAX_BYTES)
                        .ok_or_else(|| "the bundle exceeds the 4 GiB limit".to_owned())?;
                    if packed
                        .bytes
                        .checked_add(obj_total)
                        .is_none_or(|total| total > budget)
                    {
                        return Err("named outputs bundle exceeds --max-bytes budget".into());
                    }
                }
                copy_out(
                    &store,
                    &directory,
                    &manifest_hash,
                    true,
                    MAX_MANIFEST as u64,
                )?;
                let size = tree_bytes(&directory)
                    .ok_or_else(|| "cannot measure packed bundle".to_owned())?;
                if packed
                    .bytes
                    .checked_add(size)
                    .is_none_or(|total| total > budget)
                {
                    return Err("named outputs bundle exceeds --max-bytes budget".into());
                }
                Ok(size)
            })();
            match result {
                Ok(size) => {
                    packed.bundles += 1;
                    packed.bytes += size;
                }
                Err(error) => {
                    let _ = fs::remove_dir_all(&directory);
                    return Err(error);
                }
            }
        }
        if let Some((log_content, object_hash, reference)) = log_bundle {
            if packed
                .bytes
                .checked_add(reference.size)
                .is_none_or(|total| total > budget)
            {
                return Err("named log bundle exceeds --max-bytes budget".into());
            }
            let directory = into.join("bundles").join(&log_content);
            if fs::symlink_metadata(&directory).is_ok() {
                return Err(format!("{} already exists", directory.display()));
            }
            let file = store_member(&store.objects, &object_hash, false)
                .map_err(|error| format!("missing named log object: {error}"))?;
            let meta = file.metadata().map_err(store_error)?;
            if meta.len() > crate::log::MAX_STORED as u64 {
                return Err("the stored log is larger than a log can be".into());
            }
            let mut stored = Vec::new();
            Read::by_ref(&mut &file)
                .take(crate::log::MAX_STORED as u64 + 1)
                .read_to_end(&mut stored)
                .map_err(store_error)?;
            if stored.len() > crate::log::MAX_STORED {
                return Err("the stored log is larger than a log can be".into());
            }
            if stored.len() as u64 != reference.size {
                return Err("named log object size does not match the proof".into());
            }
            if blake3::hash(&stored).to_hex().as_str() != object_hash {
                return Err("the stored log does not match its digest".into());
            }
            crate::log::Body::decode(&stored, reference)?;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|error| format!("cannot write {}: {error}", directory.display()))?;
            let result = (|| -> Result<u64, String> {
                let shard = directory.join("objects").join(&object_hash[..2]);
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&shard)
                    .map_err(store_error)?;
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(shard.join(&object_hash[2..]))
                    .map_err(store_error)?;
                output.write_all(&stored).map_err(store_error)?;
                let size = tree_bytes(&directory)
                    .ok_or_else(|| "cannot measure packed log bundle".to_owned())?;
                if packed
                    .bytes
                    .checked_add(size)
                    .is_none_or(|total| total > budget)
                {
                    return Err("named log bundle exceeds --max-bytes budget".into());
                }
                Ok(size)
            })();
            match result {
                Ok(size) => {
                    packed.bundles += 1;
                    packed.bytes += size;
                }
                Err(error) => {
                    let _ = fs::remove_dir_all(&directory);
                    return Err(error);
                }
            }
        }
        Ok(packed)
    }

    /// Stores a log as one object, named by the digest of its stored bytes, and returns what the
    /// proof records. The store's lock stays held, as a capture's does, until the proof is saved.
    pub(super) fn install_log(
        spec: &LogStore<'_>,
        pending: PendingLog,
    ) -> Result<StoredLog, String> {
        let PendingLog { reference, stored } = pending;
        let Some(object) = reference.object.clone() else {
            return Ok(StoredLog {
                reference,
                _lock: None,
            });
        };
        let (outputs, proof_root) = capture_routes(
            spec.root,
            spec.proof_store,
            spec.outputs,
            spec.explicit,
            spec.implicit_proof,
            &[],
        )?;
        // A store that exists is opened shared. The capture that came first in this run still
        // holds its shared lock until the proof is saved, and creating the store needs the
        // exclusive lock, which that lock would block for ever.
        let store = match Store::open_existing(spec.root, spec.proof_store, &outputs, spec.explicit)
        {
            Ok(store) => store,
            Err(error) if error == MISSING_STORE => Store::open(
                spec.root,
                spec.proof_store,
                &outputs,
                spec.explicit,
                proof_root.as_ref(),
            )?,
            Err(error) => return Err(error),
        };
        let mut file = temp(&store.tmp).map_err(store_error)?;
        file.file.write_all(&stored).map_err(store_error)?;
        store.install(file, &object, false)?;
        Ok(StoredLog {
            reference,
            _lock: Some(store.lock),
        })
    }

    /// Reads a log from the local outputs store, checking it against its digest and the proof.
    pub(super) fn read_log(
        spec: &LogStore<'_>,
        reference: &crate::log::LogRef,
    ) -> Result<crate::log::Body, LogError> {
        reference.validate().map_err(LogError::Refused)?;
        let Some(object) = reference.object.as_deref() else {
            return Ok(crate::log::Body::default());
        };
        let unavailable = |error: String| {
            LogError::Unavailable(format!("the outputs store is unavailable: {error}"))
        };
        let store = match existing_store(spec.root, spec.proof_store, spec.outputs, spec.explicit) {
            Ok(Some(store)) => store,
            Ok(None) => {
                return Err(LogError::Missing(
                    "the log is not in the outputs store".into(),
                ))
            }
            Err(error) => return Err(unavailable(error)),
        };
        let file = match store_member(&store.objects, object, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(LogError::Missing(
                    "the log is not in the outputs store".into(),
                ))
            }
            Err(error) => return Err(unavailable(error.to_string())),
        };
        let mut stored = Vec::new();
        Read::by_ref(&mut &file)
            .take(crate::log::MAX_STORED as u64 + 1)
            .read_to_end(&mut stored)
            .map_err(|error| unavailable(error.to_string()))?;
        if stored.len() > crate::log::MAX_STORED {
            return Err(LogError::Refused(
                "the stored log is larger than a log can be".into(),
            ));
        }
        if blake3::hash(&stored).to_hex().as_str() != object {
            return Err(LogError::Refused(
                "the stored log does not match its digest".into(),
            ));
        }
        crate::log::Body::decode(&stored, reference).map_err(LogError::Refused)
    }

    pub(super) fn transfer_shared_log(
        spec: &LogStore<'_>,
        reference: &crate::log::LogRef,
        client: &crate::pass::Client,
        upload: bool,
        deadline: Option<std::time::Instant>,
    ) -> Result<Option<String>, LogError> {
        reference.validate().map_err(LogError::Refused)?;
        let Some(object) = reference.object.as_deref() else {
            return Ok(None);
        };
        if upload {
            read_log(spec, reference)?;
        }
        let store = Store::open_mode(
            spec.root,
            spec.proof_store,
            spec.outputs,
            spec.explicit,
            !upload,
            None,
            deadline,
        )
        .map_err(LogError::Unavailable)?;
        transfer_member(&store, client, object, false, upload, deadline).map_err(|error| {
            if check_deadline(deadline).is_err() {
                LogError::Expired
            } else {
                LogError::Unavailable(error.to_string())
            }
        })?;
        drop(store);
        read_log(spec, reference)?;
        Ok(Some(object.to_owned()))
    }

    /// Asks the outputs relay for a log and installs it in the local store, verified against its
    /// digest. Nothing here decides a skip: `read_log` still checks the object and its contents.
    pub(super) fn fetch_log(
        spec: &LogStore<'_>,
        reference: &crate::log::LogRef,
        relay: &crate::outputs_relay::Client,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), LogError> {
        use crate::outputs_relay::FetchError;
        let expired = || check_deadline(deadline).is_err();
        if expired() {
            return Err(LogError::Expired);
        }
        reference.validate().map_err(LogError::Refused)?;
        let (Some(object), Some(content)) = (reference.object.as_deref(), reference.content())
        else {
            return Ok(());
        };
        let open = || {
            Store::open_mode(
                spec.root,
                spec.proof_store,
                spec.outputs,
                spec.explicit,
                true,
                None,
                deadline,
            )
            .map_err(|error| {
                if expired() {
                    LogError::Expired
                } else {
                    LogError::Unavailable(format!("the outputs store is unavailable: {error}"))
                }
            })
        };
        // The store exists before anything is fetched, and stays unlocked while the log is in flight.
        drop(open()?);
        let staging = BundleStaging::new(&relay.incoming()).map_err(|error| {
            LogError::Unavailable(format!(
                "the outputs relay failed: cannot stage a log: {error}"
            ))
        })?;
        relay
            .fetch(&content, &staging.path, deadline)
            .map_err(|error| match error {
                FetchError::Miss => LogError::Missing("the log is not in the cache".into()),
                FetchError::Unavailable(message) => {
                    LogError::Unavailable(format!("the outputs relay failed: {message}"))
                }
                FetchError::Refused(message) => {
                    LogError::Refused(format!("the cached log was refused: {message}"))
                }
                FetchError::Expired => LogError::Expired,
            })?;
        let store = open()?;
        copy_member(
            &store,
            &staging.path,
            object,
            false,
            crate::log::MAX_STORED as u64,
            deadline,
        )
        .map_err(|error| match error {
            BundleError::Expired => LogError::Expired,
            BundleError::Miss => LogError::Missing("the log is not in the cache".into()),
            BundleError::Refused(message) => {
                LogError::Refused(format!("the cached log was refused: {message}"))
            }
            BundleError::Unavailable(message) => {
                LogError::Unavailable(format!("the outputs relay failed: {message}"))
            }
        })
    }

    fn remove_member(parent: &File, hash: &str, manifest: bool) -> Result<(), String> {
        let shard = dir_at(
            parent,
            OsStr::new(&hash[..2]),
            false,
            true,
            format_args!("store shard"),
        )
        .map_err(store_error)?;
        if !store_metadata_safe(&shard.metadata().map_err(store_error)?) {
            return Err(store_error("unsafe outputs store shard"));
        }
        let name = if manifest {
            format!("{}.json", &hash[2..])
        } else {
            hash[2..].to_owned()
        };
        let _file = store_file(&shard, OsStr::new(&name), libc::O_RDONLY).map_err(store_error)?;
        remove_at(&shard, OsStr::new(&name)).map_err(store_error)
    }

    pub(super) fn prune(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        grace: u64,
    ) -> Result<Pruned, String> {
        prune_with_limits(
            root,
            proof_store,
            outputs,
            explicit,
            grace,
            MAX_PROOF_FILE,
            || {},
        )
    }

    fn prune_with_limits(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        grace: u64,
        proof_limit: usize,
        before_object_sweep: impl FnOnce(),
    ) -> Result<Pruned, String> {
        let Some(store) = existing_store(root, proof_store, outputs, explicit)? else {
            return Ok(Pruned::default());
        };
        lock(&store.lock, true).map_err(store_error)?;
        let manifests = members(&store.manifests, true)?;
        let candidates = members(&store.objects, false)?;
        if manifests.is_empty() && candidates.is_empty() {
            return Ok(Pruned::default());
        }
        let mut marked = BTreeSet::new();
        // The objects to keep: those a kept manifest names, and those that hold a log a proof names.
        let mut objects = BTreeSet::new();
        // A later import can name removed outputs; restore then refuses and the command runs.
        proof_marks(
            proof_store,
            proof_limit,
            &manifests,
            &candidates,
            &mut marked,
            &mut objects,
        )?;
        let mut dead = Vec::new();
        for manifest in &manifests {
            if marked.contains(manifest.hash.as_str())
                || protected_by_grace(manifest.modified, grace)
            {
                referenced_objects(&store, &manifest.hash, &candidates, &mut objects)?;
            } else {
                dead.push(manifest.hash.as_str());
            }
        }
        // Do not delete anything until all proof files and remaining manifests have been read.
        let mut result = Pruned::default();
        for hash in dead {
            remove_member(&store.manifests, hash, true)?;
            result.manifests += 1;
        }
        before_object_sweep();
        for object in &candidates {
            if !objects.contains(object.hash.as_str())
                && !protected_by_grace(object.modified, grace)
            {
                #[cfg(test)]
                BLOB_UNLINK_PROBE.with(|probe| {
                    if let Some(probe) = probe.borrow_mut().as_deref_mut() {
                        probe();
                    }
                });
                remove_member(&store.objects, &object.hash, false)?;
                result.objects += 1;
            }
        }
        Ok(result)
    }

    enum RootState {
        Absent,
        Exact,
        Differs(String),
        TooLarge,
    }

    fn root_state(
        repository: &File,
        root: &Root,
        budget: &mut WalkBudget,
        count: &mut u64,
        bytes: &mut u64,
        buffer: &mut [u8],
    ) -> RootState {
        let mut parent = match repository.try_clone() {
            Ok(parent) => parent,
            Err(_) => return RootState::Differs(format!("{} changed", root.root)),
        };
        let mut parts = Path::new(&root.root).components().peekable();
        while let Some(part) = parts.next() {
            let name = part.as_os_str();
            let stat = match stat_at(&parent, name) {
                Ok(stat) => stat,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return RootState::Absent,
                Err(_) => return RootState::Differs(format!("{} changed", root.root)),
            };
            if parts.peek().is_some() {
                if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
                    return RootState::Differs(format!("{} changed", root.root));
                }
                match dir_at(&parent, name, false, true, format_args!("{}", root.root)) {
                    Ok(next) => parent = next,
                    Err(_) => return RootState::Differs(format!("{} changed", root.root)),
                }
            } else {
                if stat.st_mode & libc::S_IFMT == libc::S_IFLNK {
                    return RootState::Differs(format!("{} changed", root.root));
                }
                let mut walk = Walk {
                    root: &root.root,
                    root_made_dir: true,
                    root_written: true,
                    expected: None,
                    store: None,
                    entries: Vec::new(),
                    count,
                    bytes,
                    budget,
                    buffer,
                };
                // Only the budget's own refusal means too large; any other walk error is a change.
                if walk.visit(&parent, name, root.root.clone()).is_err() {
                    if walk.budget.refused {
                        return RootState::TooLarge;
                    }
                    return RootState::Differs(format!("{} changed", root.root));
                }
                walk.entries.sort_by(|a, b| a.path.cmp(&b.path));
                let (mut actual, mut recorded) = (
                    walk.entries.iter().peekable(),
                    root.entries.iter().peekable(),
                );
                loop {
                    match (actual.peek(), recorded.peek()) {
                        (None, None) => return RootState::Exact,
                        (None, Some(expected)) => {
                            return RootState::Differs(format!("{} missing", expected.path))
                        }
                        (Some(found), None) => {
                            return RootState::Differs(format!("{} appeared", found.path))
                        }
                        (Some(found), Some(expected)) if found.path < expected.path => {
                            return RootState::Differs(format!("{} appeared", found.path));
                        }
                        (Some(found), Some(expected)) if found.path > expected.path => {
                            return RootState::Differs(format!("{} missing", expected.path));
                        }
                        (Some(found), Some(expected))
                            if found.id != expected.id || found.size != expected.size =>
                        {
                            return RootState::Differs(format!("{} changed", found.path));
                        }
                        _ => {
                            actual.next();
                            recorded.next();
                        }
                    }
                }
            }
        }
        RootState::Differs(format!("{} changed", root.root))
    }

    fn validate_routes_before_fetch(
        repository: &File,
        restore: &Restore,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), RestoreError> {
        let mut absent = None;
        let mut present = None;
        for root in &restore.roots {
            check_deadline(deadline)?;
            let invalid =
                || RestoreError::Invalid(format!("output {root} differs: {root} changed"));
            let mut parent = repository.try_clone().map_err(|_| invalid())?;
            let mut parts = Path::new(root).components().peekable();
            while let Some(part) = parts.next() {
                check_deadline(deadline)?;
                let name = part.as_os_str();
                let stat = match stat_at(&parent, name) {
                    Ok(stat) => stat,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        absent.get_or_insert(root.as_str());
                        break;
                    }
                    Err(_) => return Err(invalid()),
                };
                let kind = stat.st_mode & libc::S_IFMT;
                if parts.peek().is_some() {
                    if kind != libc::S_IFDIR {
                        return Err(invalid());
                    }
                    parent = dir_at(&parent, name, false, true, format_args!("{root}"))
                        .map_err(|_| invalid())?;
                } else {
                    if kind != libc::S_IFDIR && kind != libc::S_IFREG {
                        return Err(invalid());
                    }
                    present.get_or_insert(root.as_str());
                }
            }
        }
        check_deadline(deadline)?;
        if let (Some(present), Some(absent)) = (present, absent) {
            return Err(RestoreError::Invalid(format!(
                "outputs are partly in place: {present} is present and {absent} is absent"
            )));
        }
        Ok(())
    }

    pub(super) struct RestorePlan {
        repository: File,
        store: Store,
        pub(super) roots: Vec<Root>,
        pub(super) needs_restore: bool,
        pub(super) totals: Restored,
    }
    impl RestorePlan {
        pub(super) fn covers(&self, path: &str) -> bool {
            self.roots.iter().any(|root| {
                Path::new(path).starts_with(&root.root)
                    || root.ancestors.iter().any(|ancestor| ancestor == path)
            })
        }
    }

    pub(super) fn transfer_shared(
        request: RestoreRequest<'_>,
        client: &crate::pass::Client,
        transfer: SharedTransfer<'_>,
        deadline: Option<std::time::Instant>,
    ) -> Result<SharedUpload, SharedTransferError> {
        check_deadline(deadline)?;
        let upload = matches!(transfer, SharedTransfer::Upload);
        let RestoreRequest {
            root,
            proof_store,
            outputs,
            explicit,
            key,
            proof,
        } = request;
        let restore = validate_restore_header(proof, deadline)?;
        let hash = restore
            .manifest
            .strip_prefix("m-")
            .expect("validated manifest");
        let store = Store::open_mode(
            root,
            proof_store,
            outputs,
            explicit,
            !upload,
            None,
            deadline,
        )
        .map_err(|error| {
            if check_deadline(deadline).is_err() {
                SharedTransferError::Expired
            } else {
                SharedTransferError::Failed(error)
            }
        })?;
        check_deadline(deadline)?;
        if !upload {
            transfer_member(&store, client, hash, true, false, deadline)?;
        }
        // Validate all output sizes before starting any upload.
        let manifest = load_manifest(&store, proof, key, &ParseBudget::default(), deadline)?;
        if manifest
            .roots
            .iter()
            .flat_map(|root| &root.entries)
            .any(|entry| {
                entry
                    .size
                    .is_some_and(|size| size > crate::pass::MAX_BLOB_SIZE)
            })
        {
            let message = "output object exceeds 64 MiB and is not shared yet".into();
            return Err(if upload {
                SharedTransferError::LocalOnly(message)
            } else {
                SharedTransferError::Failed(message)
            });
        }
        if !upload {
            match restore_plan(
                RestoreRequest {
                    root,
                    proof_store,
                    outputs,
                    explicit,
                    key,
                    proof,
                },
                deadline,
            ) {
                Ok(plan) => {
                    drop(plan);
                    return Ok(SharedUpload::default());
                }
                Err(RestoreError::MissingCas(_)) => {}
                Err(error) => return Err(error.into()),
            }
        }
        let mut objects = BTreeMap::new();
        for entry in manifest.roots.iter().flat_map(|root| &root.entries) {
            check_deadline(deadline)?;
            if let Some(size) = entry.size {
                // The manifest validator requires f: or x: plus a digest for sized entries.
                let id = &entry.id[2..];
                if objects.insert(id, size).is_some_and(|prior| prior != size) {
                    return Err("inconsistent output object sizes".to_owned().into());
                }
            }
        }
        let mut result = SharedUpload::default();
        if upload {
            transfer_member(&store, client, hash, true, true, deadline)?;
            result.required.push(hash.to_owned());
        }

        // Keep the per-object wire format for small trees and older recordings.
        // Large files stay independently addressable and deduplicated.
        let limit = match transfer {
            SharedTransfer::Upload
                if objects
                    .values()
                    .filter(|&&n| n <= PACK_MEMBER_LIMIT)
                    .take(MIN_PACK_MEMBERS)
                    .count()
                    == MIN_PACK_MEMBERS =>
            {
                Some(PACK_MEMBER_LIMIT)
            }
            SharedTransfer::Download(Some(index)) => Some(index.limit),
            _ => None,
        };
        let mut members = Vec::new();
        if let Some(limit) = limit {
            for (&id, &size) in &objects {
                check_deadline(deadline)?;
                if size <= limit {
                    members.push((id, size as usize));
                }
            }
        }
        match transfer {
            SharedTransfer::Upload if !members.is_empty() => {
                let packs = upload_packs(&store, client, &members, deadline)?;
                result.required.extend(packs.iter().map(|p| p.hash.clone()));
                result.packs = Some(OutputPacks {
                    limit: PACK_MEMBER_LIMIT,
                    packs,
                });
            }
            SharedTransfer::Download(Some(index)) => {
                download_packs(&store, client, &members, &index.packs, deadline)?;
            }
            _ => {}
        }
        for (id, size) in objects {
            if limit.is_some_and(|max| size <= max) || (upload && id == hash) {
                continue;
            }
            transfer_member(&store, client, id, false, upload, deadline)?;
            if upload {
                result.required.push(id.to_owned());
            }
        }
        check_deadline(deadline)?;
        Ok(result)
    }

    type PackMember<'a> = (&'a str, usize);

    fn upload_packs(
        store: &Store,
        client: &crate::pass::Client,
        mut members: &[PackMember<'_>],
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<OutputPack>, SharedTransferError> {
        const _: () = assert!(PACK_TARGET <= crate::pass::MAX_BLOB_SIZE - crate::seal::OVERHEAD);
        let mut packs = Vec::new();
        let mut bytes = Vec::new();
        while !members.is_empty() {
            let mut len = 0;
            let mut count = 0;
            for &(_, size) in members {
                if len + size > PACK_TARGET as usize {
                    break;
                }
                len += size;
                count += 1;
            }
            let (group, rest) = members.split_at(count);
            members = rest;
            bytes.resize(len, 0);
            let mut tail = bytes.as_mut_slice();
            for &(hash, size) in group {
                check_deadline(deadline)?;
                let (part, next) = tail.split_at_mut(size);
                tail = next;
                let mut file = store_member(&store.objects, hash, false).map_err(store_error)?;
                file.read_exact(part).map_err(store_error)?;
                if file.read(&mut [0]).map_err(store_error)? != 0
                    || blake3::hash(part).to_hex().as_str() != hash
                {
                    return Err("damaged output object".to_owned().into());
                }
            }
            check_deadline(deadline)?;
            let hash = blake3::hash(&bytes).to_hex().to_string();
            client
                .put_blob(&hash, bytes.len() as u64, &mut bytes.as_slice(), deadline)
                .map_err(|error| error.to_string())?;
            packs.push(OutputPack {
                hash,
                members: count,
            });
        }
        Ok(packs)
    }

    fn download_packs(
        store: &Store,
        client: &crate::pass::Client,
        mut members: &[PackMember<'_>],
        packs: &[OutputPack],
        deadline: Option<std::time::Instant>,
    ) -> Result<(), SharedTransferError> {
        let invalid = || SharedTransferError::Failed("damaged shared output pack".into());
        let mut unchecked = members;
        for pack in packs {
            let (group, rest) = unchecked
                .split_at_checked(pack.members)
                .ok_or_else(invalid)?;
            if group.iter().map(|&(_, size)| size as u64).sum::<u64>() > crate::pass::MAX_BLOB_SIZE
            {
                return Err(invalid());
            }
            unchecked = rest;
        }
        if !unchecked.is_empty() {
            return Err(invalid());
        }
        let mut bytes = Vec::new();
        for pack in packs {
            check_deadline(deadline)?;
            let (group, rest) = members.split_at(pack.members);
            members = rest;
            let mut len = 0;
            let mut missing = Vec::new();
            for &(hash, size) in group {
                check_deadline(deadline)?;
                let start = len;
                len += size;
                match store_member(&store.objects, hash, false) {
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        missing.push((hash, start..len))
                    }
                    Err(e) => return Err(store_error(e).into()),
                }
            }
            if missing.is_empty() {
                continue;
            }
            bytes.resize(len, 0);
            let mut tail = bytes.as_mut_slice();
            let fetched = client.get_blob(&pack.hash, &mut tail, deadline);
            check_deadline(deadline)?;
            fetched.map_err(|error| error.to_string())?;
            if !tail.is_empty() {
                return Err(invalid());
            }
            for (hash, range) in missing {
                check_deadline(deadline)?;
                let part = &bytes[range];
                if blake3::hash(part).to_hex().as_str() != hash {
                    return Err(invalid());
                }
                let mut staging = temp(&store.tmp).map_err(store_error)?;
                staging.file.write_all(part).map_err(store_error)?;
                check_deadline(deadline)?;
                store.install(staging, hash, false)?;
            }
        }
        Ok(())
    }

    fn transfer_member(
        store: &Store,
        client: &crate::pass::Client,
        hash: &str,
        manifest: bool,
        upload: bool,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), SharedTransferError> {
        check_deadline(deadline)?;
        let parent = if manifest {
            &store.manifests
        } else {
            &store.objects
        };
        let result = match store_member(parent, hash, manifest) {
            Ok(mut file) if upload => {
                let size = file.metadata().map_err(store_error)?.len();
                client
                    .put_blob(hash, size, &mut file, deadline)
                    .map_err(|error| error.to_string())
            }
            Ok(_) => Ok(()),
            Err(error) if !upload && error.kind() == io::ErrorKind::NotFound => {
                let mut staging = temp(&store.tmp).map_err(store_error)?;
                client
                    .get_blob(hash, &mut staging.file, deadline)
                    .map_err(|error| {
                        if check_deadline(deadline).is_err() {
                            SharedTransferError::Expired
                        } else {
                            SharedTransferError::Failed(error.to_string())
                        }
                    })?;
                check_deadline(deadline)?;
                store.install(staging, hash, manifest)
            }
            Err(error) => Err(store_error(error)),
        };
        check_deadline(deadline)?;
        result.map_err(SharedTransferError::Failed)
    }

    /// The one manifest a bundle holds, whichever recording made it. Anything but exactly one
    /// regular manifest file is a bundle stoop does not take.
    fn read_bundle_manifest(dir: &Path) -> Result<LoadedManifest, BundleError> {
        let unreadable =
            |error: io::Error| BundleError::Unavailable(format!("cannot read the bundle: {error}"));
        let refused = |what: &str| BundleError::Refused(what.to_owned());
        let shards = match fs::read_dir(dir.join("manifests")) {
            Ok(shards) => shards,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(refused("the bundle has no manifest"));
            }
            Err(error) => return Err(unreadable(error)),
        };
        let mut found: Option<PathBuf> = None;
        for shard in shards {
            let shard = shard.map_err(unreadable)?.path();
            if !fs::symlink_metadata(&shard).map_err(unreadable)?.is_dir() {
                return Err(refused("the bundle's manifests are not in directories"));
            }
            for file in fs::read_dir(&shard).map_err(unreadable)? {
                if found.replace(file.map_err(unreadable)?.path()).is_some() {
                    return Err(refused("the bundle holds more than one manifest"));
                }
            }
        }
        let Some(path) = found else {
            return Err(refused("the bundle has no manifest"));
        };
        let metadata = fs::symlink_metadata(&path).map_err(unreadable)?;
        if !metadata.is_file() || metadata.len() > MAX_MANIFEST as u64 {
            return Err(refused(
                "the bundle's manifest is not a regular file within its size limit",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(unreadable)?;
        parse_manifest_file(file)
            .map(|(manifest, _)| manifest)
            .map_err(|error| {
                BundleError::Refused(format!("the bundle's manifest is damaged: {error}"))
            })
    }

    /// A relay's bundle is untrusted input. It is asked for by what the outputs are, not by the
    /// manifest of one recording, so the manifest it holds belongs to someone else's proof. This
    /// proof's manifest is rebuilt from the bundle's outputs under this proof's own key and core,
    /// and is installed only if it hashes to the digest the proof recorded. Each object is
    /// installed only if its bytes hash to the name the manifest gives it, and a restore then
    /// verifies every object again.
    pub(super) fn fetch_bundle(
        request: RestoreRequest<'_>,
        relay: &crate::outputs_relay::Client,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), BundleError> {
        use crate::outputs_relay::FetchError;
        check_deadline(deadline)?;
        let RestoreRequest {
            root,
            proof_store,
            outputs,
            explicit,
            key,
            proof,
        } = request;
        let restore = validate_restore_header(proof, deadline)?;
        let hash = restore
            .manifest
            .strip_prefix("m-")
            .expect("validated manifest");
        // A proof recorded before bundles were named by their content has none to ask for.
        let Some(content) = restore.content.as_deref() else {
            return Err(BundleError::Miss);
        };
        let wanted = content.strip_prefix("o-").expect("validated content");
        let open = || {
            Store::open_mode(root, proof_store, outputs, explicit, true, None, deadline).map_err(
                |error| {
                    if check_deadline(deadline).is_err() {
                        BundleError::Expired
                    } else {
                        BundleError::Unavailable(error)
                    }
                },
            )
        };
        // The store exists before anything is fetched, and stays unlocked while the bundle is in flight.
        drop(open()?);
        let staging = BundleStaging::new(&relay.incoming())
            .map_err(|error| BundleError::Unavailable(format!("cannot stage a bundle: {error}")))?;
        relay
            .fetch(wanted, &staging.path, deadline)
            .map_err(|error| match error {
                FetchError::Miss => BundleError::Miss,
                FetchError::Unavailable(message) => BundleError::Unavailable(message),
                FetchError::Refused(message) => BundleError::Refused(message),
                FetchError::Expired => BundleError::Expired,
            })?;
        check_deadline(deadline)?;
        let theirs = read_bundle_manifest(&staging.path)?;
        if content_key(&theirs.roots).map_err(BundleError::Refused)? != content {
            return Err(BundleError::Refused(
                "the bundle holds other outputs than the proof names".into(),
            ));
        }
        let store = open()?;
        let mut file =
            temp(&store.tmp).map_err(|error| BundleError::Unavailable(store_error(error)))?;
        let rebuilt = write_manifest(
            &mut file.file,
            &Manifest {
                format: "stoop.outputs/1",
                key,
                core: proof.core(),
                roots: theirs.roots,
            },
            restore.roots.first().map_or("<output>", String::as_str),
            MAX_MANIFEST,
        )
        .map_err(BundleError::Refused)?;
        if rebuilt != hash {
            return Err(BundleError::Refused(
                "the bundle's outputs are not the ones this proof recorded".into(),
            ));
        }
        store
            .install(file, &rebuilt, true)
            .map_err(BundleError::Unavailable)?;
        let manifest = load_manifest(&store, proof, key, &ParseBudget::default(), deadline)?;
        let mut seen = BTreeSet::new();
        for entry in manifest.roots.iter().flat_map(|root| &root.entries) {
            check_deadline(deadline)?;
            let Some(object) = entry
                .id
                .strip_prefix("f:")
                .or_else(|| entry.id.strip_prefix("x:"))
            else {
                continue;
            };
            if !seen.insert(object) || store_member(&store.objects, object, false).is_ok() {
                continue;
            }
            copy_member(
                &store,
                &staging.path,
                object,
                false,
                MAX_PROOF_FILE as u64,
                deadline,
            )?;
        }
        check_deadline(deadline)?;
        Ok(())
    }

    /// A fresh path below the relay's incoming directory. The relay creates it; it is removed when
    /// the fetch is over, whatever its outcome.
    struct BundleStaging {
        path: PathBuf,
    }
    impl BundleStaging {
        fn new(incoming: &Path) -> io::Result<Self> {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(incoming)?;
            let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            Ok(Self {
                path: incoming.join(format!("fetch-{}-{n}", std::process::id())),
            })
        }
    }
    impl Drop for BundleStaging {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Copies one bundle member into the store, hashing as it goes. A member that is missing,
    /// not a regular file, too large or whose bytes do not hash to its name installs nothing.
    fn copy_member(
        store: &Store,
        dir: &Path,
        hash: &str,
        manifest: bool,
        limit: u64,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), BundleError> {
        let (kind, name) = if manifest {
            ("manifests", format!("{}.json", &hash[2..]))
        } else {
            ("objects", hash[2..].to_owned())
        };
        let path = dir.join(kind).join(&hash[..2]).join(name);
        let what = if manifest { "manifest" } else { "object" };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(BundleError::Refused(format!(
                    "the bundle has no {what} {hash}"
                )));
            }
            Err(error) => {
                return Err(BundleError::Unavailable(format!(
                    "cannot read the bundle: {error}"
                )))
            }
        };
        if !metadata.is_file() || metadata.len() > limit {
            return Err(BundleError::Refused(format!(
                "the bundle's {what} {hash} is not a regular file within its size limit"
            )));
        }
        let mut input = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|error| {
                BundleError::Unavailable(format!("cannot read the bundle: {error}"))
            })?;
        let mut staged =
            temp(&store.tmp).map_err(|error| BundleError::Unavailable(store_error(error)))?;
        let mut hasher = blake3::Hasher::new();
        let mut buffer = vec![0u8; 256 * 1024];
        let mut total = 0u64;
        loop {
            check_deadline(deadline)?;
            let count = input.read(&mut buffer).map_err(|error| {
                BundleError::Unavailable(format!("cannot read the bundle: {error}"))
            })?;
            if count == 0 {
                break;
            }
            total += count as u64;
            if total > limit {
                return Err(BundleError::Refused(format!(
                    "the bundle's {what} {hash} exceeds its size limit"
                )));
            }
            hasher.update(&buffer[..count]);
            staged
                .file
                .write_all(&buffer[..count])
                .map_err(|error| BundleError::Unavailable(store_error(error)))?;
        }
        if hasher.finalize().to_hex().as_str() != hash {
            return Err(BundleError::Refused(format!(
                "the bundle's {what} {hash} does not match its digest"
            )));
        }
        store
            .install(staged, hash, manifest)
            .map_err(BundleError::Unavailable)
    }

    pub(super) fn restore_plan(
        request: RestoreRequest<'_>,
        deadline: Option<std::time::Instant>,
    ) -> Result<RestorePlan, RestoreError> {
        restore_plan_with_limit(request, MAX_MANIFEST, deadline)
    }

    fn restore_plan_with_limit(
        request: RestoreRequest<'_>,
        limit: usize,
        deadline: Option<std::time::Instant>,
    ) -> Result<RestorePlan, RestoreError> {
        check_deadline(deadline)?;
        let RestoreRequest {
            root,
            proof_store,
            outputs,
            explicit,
            key,
            proof,
        } = request;
        let restore = validate_restore_header(proof, deadline)?;
        let first = restore.roots.first().map_or("<output>", String::as_str);
        let repository = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|error| format!("cannot restore {first}: {error}"))?;
        let store = match Store::open_mode(
            root,
            proof_store,
            outputs,
            explicit,
            false,
            None,
            deadline,
        ) {
            Ok(store) => store,
            Err(error) => {
                check_deadline(deadline)?;
                if error == MISSING_STORE
                    && matches!(fs::symlink_metadata(outputs), Err(e) if e.kind() == io::ErrorKind::NotFound)
                {
                    validate_routes_before_fetch(&repository, restore, deadline)?;
                    return Err(RestoreError::MissingCas(format!(
                        "cannot restore {first}: manifest {} is not in the outputs store",
                        restore.manifest
                    )));
                }
                let detail = error
                    .strip_prefix("could not write the outputs store: ")
                    .unwrap_or(&error);
                return Err(RestoreError::Invalid(format!(
                    "cannot restore {first}: could not read the outputs store: {detail}"
                )));
            }
        };
        check_deadline(deadline)?;
        let parse_budget = ParseBudget::default();
        let manifest = match load_manifest(&store, proof, key, &parse_budget, deadline) {
            Err(RestoreError::MissingCas(message)) => {
                validate_routes_before_fetch(&repository, restore, deadline)?;
                return Err(RestoreError::MissingCas(message));
            }
            result => result?,
        };
        let mut budget = WalkBudget::new(limit);
        budget.deadline = deadline;
        let fixed = 64 * 1024 + manifest.roots.len() * std::mem::size_of::<Root>() * 2;
        budget
            .charge(fixed, first)
            .map_err(|_| format!("{first} is too large to compare"))?;
        for output in &manifest.roots {
            check_deadline(deadline)?;
            let ancestors = output
                .ancestors
                .iter()
                .map(|name| name.len() * 2 + std::mem::size_of::<String>() * 2)
                .sum::<usize>();
            budget
                .charge(output.root.len() * 2 + ancestors, &output.root)
                .map_err(|_| format!("{} is too large to compare", output.root))?;
        }
        let mut buffer = vec![0u8; 64 * 1024];
        let (mut count, mut bytes) = (0, 0);
        let mut absent: Option<&str> = None;
        let mut present: Option<&str> = None;
        for output in &manifest.roots {
            check_deadline(deadline)?;
            let state = root_state(
                &repository,
                output,
                &mut budget,
                &mut count,
                &mut bytes,
                &mut buffer,
            );
            check_deadline(deadline)?;
            match state {
                RootState::Absent => {
                    absent.get_or_insert(&output.root);
                }
                RootState::Exact => {
                    present.get_or_insert(&output.root);
                }
                RootState::TooLarge => {
                    return Err(format!("{} is too large to compare", output.root).into())
                }
                RootState::Differs(detail) => {
                    return Err(format!("output {} differs: {detail}", output.root).into())
                }
            }
        }
        if let (Some(present), Some(absent)) = (present, absent) {
            return Err(format!(
                "outputs are partly in place: {present} is present and {absent} is absent"
            )
            .into());
        }
        let needs_restore = absent.is_some();
        if needs_restore {
            let mut missing = None;
            for output in &manifest.roots {
                for entry in &output.entries {
                    check_deadline(deadline)?;
                    if let Some(hash) = entry
                        .id
                        .strip_prefix("f:")
                        .or_else(|| entry.id.strip_prefix("x:"))
                    {
                        let file = match store_member(&store.objects, hash, false) {
                            Ok(file) => file,
                            Err(_) if check_deadline(deadline).is_err() => {
                                return Err(RestoreError::Expired);
                            }
                            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                                missing.get_or_insert_with(|| {
                                    format!(
                                        "cannot restore {}: {} is missing from the outputs store",
                                        output.root, entry.path
                                    )
                                });
                                continue;
                            }
                            Err(error) => {
                                return Err(RestoreError::Invalid(format!(
                                    "cannot restore {}: could not read the outputs store: {}: {error}",
                                    output.root, entry.path
                                )));
                            }
                        };
                        if file
                            .metadata()
                            .map_err(|error| {
                                format!(
                                    "cannot restore {}: could not read the outputs store: {error}",
                                    output.root
                                )
                            })?
                            .len()
                            != entry.size.unwrap_or(0)
                        {
                            return Err(format!("cannot restore {}: {} does not match its hash in the outputs store", output.root, entry.path).into());
                        }
                    }
                }
            }
            if let Some(message) = missing {
                return Err(RestoreError::MissingCas(message));
            }
        }
        check_deadline(deadline)?;
        Ok(RestorePlan {
            repository,
            store,
            roots: manifest.roots,
            needs_restore,
            totals: Restored {
                entries: restore.entries,
                bytes: restore.bytes,
            },
        })
    }

    fn mkdir_mode(parent: &File, name: &OsStr, mode: libc::mode_t) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: parent and name remain valid for the call.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn remove_dir_at(parent: &File, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: parent and name remain valid for the call.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn rename_noreplace(from: &File, name: &OsStr, to: &File, dest: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        let dest = c_name(dest)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: the descriptors and names remain valid for the call. The system call is made
        // directly because the musl C library has no renameat2 wrapper. The kernel refuses an
        // existing destination with EEXIST; there is no fallback that replaces it.
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                dest.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        // SAFETY: renameatx_np is called with valid descriptors and names. RENAME_EXCL is 4.
        let result = unsafe {
            unsafe extern "C" {
                fn renameatx_np(
                    fromfd: libc::c_int,
                    from: *const libc::c_char,
                    tofd: libc::c_int,
                    to: *const libc::c_char,
                    flags: libc::c_uint,
                ) -> libc::c_int;
            }
            renameatx_np(
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                dest.as_ptr(),
                4,
            )
        };
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
        {
            let _ = (from, name, to, dest);
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "exclusive rename is unavailable",
            ));
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
        Ok(())
    }

    fn fresh_stage(
        parent: &File,
        deadline: Option<std::time::Instant>,
    ) -> io::Result<(OsString, File)> {
        loop {
            check_io_deadline(deadline)?;
            let number = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let name = OsString::from(format!(
                ".stoop-restore-{}-{number:016x}",
                std::process::id()
            ));
            match mkdir_mode(parent, &name, 0o700) {
                Ok(()) => match dir_at(parent, &name, false, true, format_args!("staging")) {
                    Ok(dir) => return Ok((name, dir)),
                    Err(error) => {
                        let _ = remove_dir_at(parent, &name);
                        return Err(error);
                    }
                },
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    fn remove_owned(parent: &File, name: &OsStr) -> io::Result<()> {
        let stat = stat_at(parent, name)?;
        if stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return remove_at(parent, name);
        }
        let dir = dir_at(parent, name, false, true, format_args!("staging"))?;
        let mut budget = WalkBudget::new(MAX_MANIFEST);
        for child in names(&dir, MAX_ENTRIES as usize, &mut budget)? {
            remove_owned(&dir, &child)?;
        }
        remove_dir_at(parent, name)
    }

    /// Open one validated component under a private staging directory.
    pub(crate) fn child_dir(parent: &File, name: &OsStr) -> io::Result<File> {
        dir_at(parent, name, true, true, format_args!("output directory"))
    }

    /// Populate a sibling stage, then publish the entire set without ever
    /// replacing an existing destination or following a directory symlink.
    pub(crate) fn with_new_directory(
        into: &Path,
        fill: impl FnOnce(&File) -> Result<(), String>,
    ) -> Result<(), String> {
        let dest = into.file_name().ok_or("expected a new output directory")?;
        let base = if into.is_absolute() { "/" } else { "." };
        let mut parent = File::open(base).map_err(|e| e.to_string())?;
        for part in into.parent().unwrap_or(Path::new("")).components() {
            match part {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) if !name.as_bytes().eq_ignore_ascii_case(b".git") => {
                    parent = dir_at(&parent, name, false, true, format_args!("output parent"))
                        .map_err(|e| format!("cannot open output parent: {e}"))?;
                }
                _ => return Err("unsafe output parent".into()),
            }
        }
        if dest.as_bytes().eq_ignore_ascii_case(b".git") {
            return Err("cannot restore into .git".into());
        }
        let (name, stage) = fresh_stage(&parent, None).map_err(|e| e.to_string())?;
        let result = fill(&stage).and_then(|()| {
            rename_noreplace(&parent, &name, &parent, dest)
                .map_err(|e| format!("cannot install outputs in a new directory: {e}"))
        });
        if result.is_err() {
            let _ = remove_owned(&parent, &name);
        }
        result
    }

    struct CreatedPath {
        parent: File,
        name: OsString,
    }

    fn root_parent(
        repository: &File,
        root: &str,
        created: &mut Vec<CreatedPath>,
        deadline: Option<std::time::Instant>,
    ) -> Result<(File, OsString), String> {
        let mut parent = repository.try_clone().map_err(|error| error.to_string())?;
        let mut path = PathBuf::new();
        let mut parts = Path::new(root).components().peekable();
        while let Some(part) = parts.next() {
            check_deadline(deadline).map_err(|error| error.to_string())?;
            let name = part.as_os_str();
            path.push(name);
            if parts.peek().is_none() {
                return Ok((parent, name.to_os_string()));
            }
            match stat_at(&parent, name) {
                Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFDIR => {}
                Ok(_) => return Err(format!("{} is not a directory", path.display())),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    let saved_parent = parent.try_clone().map_err(|error| error.to_string())?;
                    mkdir_mode(&parent, name, 0o777).map_err(|error| error.to_string())?;
                    created.push(CreatedPath {
                        parent: saved_parent,
                        name: name.to_os_string(),
                    });
                }
                Err(error) => return Err(error.to_string()),
            }
            parent = dir_at(
                &parent,
                name,
                false,
                true,
                format_args!("{}", path.display()),
            )
            .map_err(|_| format!("{} is not a directory", path.display()))?;
        }
        Err("invalid output root".into())
    }

    fn entry_parent(stage: &File, root: &str, entry: &Entry) -> io::Result<(File, OsString)> {
        const PAYLOAD: &str = "root";
        let relative = Path::new(&entry.path)
            .strip_prefix(root)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "entry is outside its root"))?;
        if relative.as_os_str().is_empty() {
            return Ok((stage.try_clone()?, OsString::from(PAYLOAD)));
        }
        let mut parent = dir_at(
            stage,
            OsStr::new(PAYLOAD),
            false,
            true,
            format_args!("output root"),
        )?;
        let mut parts = relative.components().peekable();
        while let Some(part) = parts.next() {
            if parts.peek().is_none() {
                return Ok((parent, part.as_os_str().to_os_string()));
            }
            parent = dir_at(
                &parent,
                part.as_os_str(),
                false,
                true,
                format_args!("output directory"),
            )?;
        }
        Err(io::Error::new(io::ErrorKind::InvalidData, "empty entry"))
    }

    fn build_entry(
        stage: &File,
        root: &Root,
        entry: &Entry,
        store: &Store,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), String> {
        check_deadline(deadline).map_err(|error| error.to_string())?;
        let (parent, name) =
            entry_parent(stage, &root.root, entry).map_err(|error| error.to_string())?;
        if entry.id == "d" {
            mkdir_mode(&parent, &name, 0o777).map_err(|error| error.to_string())?;
            let opened = dir_at(&parent, &name, false, true, format_args!("{}", entry.path))
                .and_then(|dir| {
                    if dir.metadata()?.mode() & 0o700 != 0o700 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "umask removed owner permissions",
                        ));
                    }
                    Ok(())
                });
            if let Err(error) = opened {
                let _ = remove_dir_at(&parent, &name);
                return Err(error.to_string());
            }
            return Ok(());
        }
        if let Some(target) = entry.id.strip_prefix("l:") {
            let target = c_name(OsStr::new(target)).map_err(|error| error.to_string())?;
            let name = c_name(&name).map_err(|error| error.to_string())?;
            // SAFETY: the target and name are valid C strings and parent is open.
            if unsafe { libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), name.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error().to_string());
            }
            return Ok(());
        }
        let executable = entry.id.starts_with("x:");
        let hash = &entry.id[2..];
        let mut source = store_member(&store.objects, hash, false).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                format!("{} is missing from the outputs store", entry.path)
            } else {
                format!("could not read the outputs store: {}: {error}", entry.path)
            }
        })?;
        let mut output = open_at(
            &parent,
            &name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            if executable { 0o777 } else { 0o666 },
        )
        .map_err(|error| error.to_string())?;
        if (output.metadata().map_err(|error| error.to_string())?.mode() & 0o111 != 0) != executable
        {
            return Err(format!(
                "{} cannot be restored with its executable bit",
                entry.path
            ));
        }
        let mut hasher = blake3::Hasher::new();
        let mut buffer = [0u8; 64 * 1024];
        let mut copied = 0u64;
        loop {
            check_deadline(deadline).map_err(|error| error.to_string())?;
            let n = source.read(&mut buffer).map_err(|error| {
                format!("could not read the outputs store: {}: {error}", entry.path)
            })?;
            if n == 0 {
                break;
            }
            copied = copied.checked_add(n as u64).ok_or("output is too large")?;
            if copied > entry.size.unwrap_or(0) {
                return Err(format!(
                    "{} does not match its hash in the outputs store",
                    entry.path
                ));
            }
            hasher.update(&buffer[..n]);
            output
                .write_all(&buffer[..n])
                .map_err(|error| error.to_string())?;
        }
        if copied != entry.size.unwrap_or(0) || hasher.finalize().to_hex().as_str() != hash {
            return Err(format!(
                "{} does not match its hash in the outputs store",
                entry.path
            ));
        }
        Ok(())
    }

    fn rollback(installed: &mut Vec<CreatedPath>, ancestors: &mut Vec<CreatedPath>) {
        for path in installed.drain(..).rev() {
            loop {
                let number = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
                let aside = OsString::from(format!(
                    ".stoop-restore-{}-{number:016x}",
                    std::process::id()
                ));
                match rename_noreplace(&path.parent, &path.name, &path.parent, &aside) {
                    Ok(()) => {
                        let _ = remove_owned(&path.parent, &aside);
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(_) => break,
                }
            }
        }
        for path in ancestors.drain(..).rev() {
            let _ = remove_dir_at(&path.parent, &path.name);
        }
    }

    impl RestorePlan {
        pub(super) fn restore(
            self,
            deadline: Option<std::time::Instant>,
        ) -> Result<Restored, String> {
            check_deadline(deadline).map_err(|error| error.to_string())?;
            if !self.needs_restore {
                return Ok(self.totals);
            }
            let (mut installed, mut ancestors) = (Vec::new(), Vec::new());
            for root in &self.roots {
                let result = (|| {
                    check_deadline(deadline).map_err(|error| error.to_string())?;
                    let (parent, name) =
                        root_parent(&self.repository, &root.root, &mut ancestors, deadline)?;
                    let tracked_parent = parent.try_clone().map_err(|error| error.to_string())?;
                    let (stage_name, stage) =
                        fresh_stage(&parent, deadline).map_err(|error| error.to_string())?;
                    let result = (|| {
                        for entry in &root.entries {
                            build_entry(&stage, root, entry, &self.store, deadline)?;
                        }
                        check_deadline(deadline).map_err(|error| error.to_string())?;
                        rename_noreplace(&stage, OsStr::new("root"), &parent, &name).map_err(
                            |error| {
                                if error.kind() == io::ErrorKind::AlreadyExists {
                                    format!("{} appeared while stoop restored it", root.root)
                                } else {
                                    error.to_string()
                                }
                            },
                        )?;
                        installed.push(CreatedPath {
                            parent: tracked_parent,
                            name,
                        });
                        #[cfg(test)]
                        RESTORE_INSTALL_PROBE.with(|probe| {
                            if let Some(probe) = probe.borrow_mut().as_deref_mut() {
                                probe();
                            }
                        });
                        check_deadline(deadline).map_err(|error| error.to_string())
                    })();
                    drop(stage);
                    let cleanup =
                        remove_owned(&parent, &stage_name).map_err(|error| error.to_string());
                    result.and(cleanup)?;
                    check_deadline(deadline).map_err(|error| error.to_string())
                })();
                if let Err(error) = result {
                    rollback(&mut installed, &mut ancestors);
                    return Err(format!("cannot restore {}: {error}", root.root));
                }
            }
            Ok(self.totals)
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        struct Fixture(PathBuf);
        impl Fixture {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "stoop-capture-unit-{}-{}",
                    std::process::id(),
                    NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&path).unwrap();
                Self(fs::canonicalize(path).unwrap())
            }
            fn prepared(&self) -> Vec<Prepared> {
                prepare(&self.0, &["out".into()]).unwrap()
            }
            fn trace(&self) -> Trace {
                let mut trace = Trace::default();
                trace.created_dirs.push(self.0.join("out"));
                trace
            }
            fn proof() -> Proof {
                serde_json::from_str(r#"{"created":1,"argv":[],"env":{},"inputs":[]}"#).unwrap()
            }
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fn captured_roots(fixture: &Fixture, roots: &[(&str, &[u8])]) -> Proof {
            captured_as(fixture, Fixture::proof(), roots)
        }

        /// Records `roots` for a proof that is already what it is, apart from its restore.
        fn captured_as(fixture: &Fixture, mut proof: Proof, roots: &[(&str, &[u8])]) -> Proof {
            let names: Vec<String> = roots.iter().map(|(name, _)| (*name).to_owned()).collect();
            let prepared = prepare(&fixture.0, &names).unwrap();
            let mut trace = Trace::default();
            for (name, bytes) in roots {
                let root = fixture.0.join(name);
                fs::create_dir_all(&root).unwrap();
                fs::write(root.join("file"), bytes).unwrap();
                trace.created_dirs.push(root);
            }
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &trace,
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            drop(captured);
            proof
        }

        fn plan(fixture: &Fixture, proof: &Proof) -> Result<RestorePlan, String> {
            plan_until(fixture, proof, None).map_err(|error| error.to_string())
        }

        fn plan_until(
            fixture: &Fixture,
            proof: &Proof,
            deadline: Option<std::time::Instant>,
        ) -> Result<RestorePlan, RestoreError> {
            restore_plan(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &fixture.0.join(".stoop"),
                    outputs: &fixture.0.join(".stoop/outputs"),
                    explicit: false,
                    key: "k",
                    proof,
                },
                deadline,
            )
        }

        fn object(fixture: &Fixture, bytes: &[u8]) -> PathBuf {
            let hash = blake3::hash(bytes).to_hex().to_string();
            fixture
                .0
                .join(".stoop/outputs/v1/objects")
                .join(&hash[..2])
                .join(&hash[2..])
        }

        #[test]
        fn a_directory_renamed_into_an_absent_name_is_captured_as_made() {
            let fixture = Fixture::new();
            let prepared = prepare(&fixture.0, &["out".into()]).unwrap();
            // The run built the directory beside its name and renamed it into place, as cargo does
            // for target: no directory was made at out, but its name was found absent and written.
            fs::create_dir_all(fixture.0.join("outTMP")).unwrap();
            fs::rename(fixture.0.join("outTMP"), fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"data").unwrap();
            let mut trace = Trace::default();
            trace.created_dirs.push(fixture.0.join("outTMP"));
            trace.written.insert(fixture.0.join("out"));
            trace.keys.insert(fixture.0.join("out"), "out".into());
            trace.priors.insert("out".into(), "a".into());
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let capture = |trace: &Trace| {
                capture_impl(Capture {
                    root: &fixture.0,
                    proof_store: &store,
                    outputs: &outputs,
                    explicit: false,
                    implicit_proof: true,
                    key: "k",
                    proof: &Fixture::proof(),
                    prepared: &prepared,
                    trace,
                })
            };
            assert!(capture(&trace).is_ok());

            // The control: when the name held something before the run, nothing says the run made it.
            trace.priors.insert("out".into(), "d".into());
            let refused = capture(&trace).err();
            assert_eq!(refused.as_deref(), Some("the run did not create out"));
        }

        #[test]
        fn restore_deadline_bounds_a_held_store_lock() {
            use std::time::{Duration, Instant};

            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"data")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let held = OpenOptions::new()
                .read(true)
                .write(true)
                .open(outputs.join("v1/lock"))
                .unwrap();
            lock(&held, true).unwrap();
            let client = crate::pass::Client::for_test(fixture.0.join("no-socket"));
            assert!(matches!(
                plan_until(
                    &fixture,
                    &proof,
                    Some(Instant::now() + Duration::from_millis(40))
                ),
                Err(RestoreError::Expired)
            ));
            for transfer in [SharedTransfer::Download(None), SharedTransfer::Upload] {
                assert!(matches!(
                    transfer_shared(
                        RestoreRequest {
                            root: &fixture.0,
                            proof_store: &proof_store,
                            outputs: &outputs,
                            explicit: false,
                            key: "k",
                            proof: &proof,
                        },
                        &client,
                        transfer,
                        Some(Instant::now() + Duration::from_millis(40)),
                    ),
                    Err(SharedTransferError::Expired)
                ));
            }
            assert!(!fixture.0.join("out").exists());
            drop(held);
            let observer = OpenOptions::new()
                .read(true)
                .write(true)
                .open(outputs.join("v1/lock"))
                .unwrap();
            lock_until(
                &observer,
                true,
                Some(Instant::now() + Duration::from_secs(1)),
            )
            .unwrap();
            drop(observer);
            plan(&fixture, &proof).unwrap().restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("out/file")).unwrap(), b"data");
        }

        #[test]
        fn restore_deadline_rejects_expired_planning_and_install() {
            use std::time::Instant;

            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"data")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, Some(Instant::now())),
                Err(RestoreError::Expired)
            ));
            let plan = plan(&fixture, &proof).unwrap();
            assert!(plan
                .restore(Some(Instant::now()))
                .unwrap_err()
                .contains("deadline expired"));
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn restore_deadline_rolls_back_installed_roots_and_ancestors() {
            use std::time::{Duration, Instant};

            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("build/a", b"a"), ("build/b", b"b")]);
            fs::remove_dir_all(fixture.0.join("build")).unwrap();
            let plan = plan(&fixture, &proof).unwrap();
            let deadline = Instant::now() + Duration::from_millis(500);
            let called = std::rc::Rc::new(std::cell::Cell::new(false));
            let observed = called.clone();
            RESTORE_INSTALL_PROBE.with(|probe| {
                *probe.borrow_mut() = Some(Box::new(move || {
                    observed.set(true);
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                }));
            });
            let result = plan.restore(Some(deadline));
            RESTORE_INSTALL_PROBE.with(|probe| {
                probe.borrow_mut().take();
            });
            assert!(called.get(), "the first root was not installed");
            assert!(result.unwrap_err().contains("deadline expired"));
            assert!(!fixture.0.join("build").exists());
        }

        #[test]
        fn restore_plan_fetches_only_missing_cas() {
            let fixture = Fixture::new();
            let mut proof = captured_roots(&fixture, &[("a", b"a"), ("b", b"b")]);
            fs::remove_dir_all(fixture.0.join("b")).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            fs::remove_dir_all(fixture.0.join("a")).unwrap();
            drop(plan_until(&fixture, &proof, None).unwrap());

            let object_path = object(&fixture, b"a");
            fs::remove_file(&object_path).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::MissingCas(_))
            ));
            let other_object = object(&fixture, b"b");
            fs::remove_file(&other_object).unwrap();
            std::os::unix::fs::symlink(fixture.0.join("untrusted"), &other_object).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            fs::remove_file(&other_object).unwrap();
            fs::write(other_object, b"b").unwrap();
            std::os::unix::fs::symlink(fixture.0.join("untrusted"), &object_path).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            fs::remove_file(&object_path).unwrap();
            fs::write(&object_path, b"a").unwrap();

            let manifest = manifest_path(&fixture, proof.restore.as_ref().unwrap());
            let original = fs::read(&manifest).unwrap();
            fs::remove_file(&manifest).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::MissingCas(_))
            ));
            std::os::unix::fs::symlink(fixture.0.join("untrusted"), fixture.0.join("a")).unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            fs::remove_file(fixture.0.join("a")).unwrap();
            let missing_store = Fixture::new();
            std::os::unix::fs::symlink(
                missing_store.0.join("untrusted"),
                missing_store.0.join("a"),
            )
            .unwrap();
            assert!(matches!(
                plan_until(&missing_store, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            proof.restore.as_mut().unwrap().roots[0] = "../escape".into();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            proof.restore.as_mut().unwrap().roots[0] = "a".into();
            fs::write(&manifest, b"{}").unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            fs::write(&manifest, original).unwrap();
            fs::set_permissions(
                fixture.0.join(".stoop/outputs/v1"),
                fs::Permissions::from_mode(0o777),
            )
            .unwrap();
            assert!(matches!(
                plan_until(&fixture, &proof, None),
                Err(RestoreError::Invalid(_))
            ));
            assert!(!fixture.0.join("a").exists());
            assert!(!fixture.0.join("b").exists());
        }

        #[test]
        fn shared_restore_distinguishes_local_only_from_delivery_failure() {
            let fixture = Fixture::new();
            let mut proof = captured_roots(&fixture, &[("out", b"data")]);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let client = crate::pass::Client::for_test(fixture.0.join("no-socket"));
            let failed = transfer_shared(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "k",
                    proof: &proof,
                },
                &client,
                SharedTransfer::Upload,
                None,
            );
            assert!(matches!(failed, Err(SharedTransferError::Failed(_))));

            let size = crate::pass::MAX_BLOB_SIZE + 1;
            let bytes = serde_json::to_vec(&Manifest {
                format: "stoop.outputs/1",
                key: "k",
                core: proof.core(),
                roots: vec![Root {
                    root: "out".into(),
                    ancestors: Vec::new(),
                    entries: vec![
                        Entry {
                            path: "out".into(),
                            id: "d".into(),
                            size: None,
                        },
                        Entry {
                            path: "out/file".into(),
                            id: format!("f:{}", blake3::hash(b"data").to_hex()),
                            size: Some(size),
                        },
                    ],
                }],
            })
            .unwrap();
            let restore = proof.restore.as_mut().unwrap();
            restore.manifest = format!("m-{}", blake3::hash(&bytes).to_hex());
            restore.bytes = size;
            let manifest = manifest_path(&fixture, restore);
            fs::create_dir_all(manifest.parent().unwrap()).unwrap();
            fs::write(manifest, bytes).unwrap();
            let local_only = transfer_shared(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "k",
                    proof: &proof,
                },
                &client,
                SharedTransfer::Upload,
                None,
            );
            assert!(matches!(local_only, Err(SharedTransferError::LocalOnly(_))));
        }

        #[test]
        fn shared_pack_index_is_bounded_on_both_sides_of_the_wire() {
            let fixture = Fixture::new();
            let mut proof = captured_roots(&fixture, &[("out", b"local")]);
            let member = OutputPack {
                hash: "a".repeat(64),
                members: MAX_ENTRIES as usize,
            };
            let bytes = proof.shared_bytes(&[], None);
            let restore = proof.restore.as_mut().unwrap();
            assert_eq!(pack_index_budget(restore), 0);
            restore.entries = MAX_ENTRIES;
            restore.bytes = MAX_BYTES;
            let bound = pack_index_budget(restore);
            let base = proof.shared_bytes(&[], None);
            let index = |n| OutputPacks {
                limit: PACK_MEMBER_LIMIT,
                packs: vec![member.clone(); n],
            };
            let largest = proof.shared_bytes(&[], Some(index(MAX_PACKS as usize)));
            assert!(largest.len() <= base.len() + bound as usize);
            assert!(Proof::from_shared(&bytes).is_some());
            let mut many = index(MAX_PACKS as usize + 1);
            for pack in &mut many.packs {
                pack.members = 1;
            }
            assert!(Proof::from_shared(&proof.shared_bytes(&[], Some(many.clone()))).is_none());
            many.packs.pop();
            assert!(Proof::from_shared(&proof.shared_bytes(&[], Some(many))).is_some());
            let mut bad = index(1);
            bad.packs[0].hash = "g".repeat(64);
            assert!(Proof::from_shared(&proof.shared_bytes(&[], Some(bad))).is_none());
        }

        #[test]
        fn shared_pack_checks_each_slice_and_fetches_only_missing_groups() {
            use crate::pass::{read_frame, write_frame, Client, Request, Response};
            use std::os::unix::net::UnixListener;
            use std::time::{Duration, Instant};

            let fixture = Fixture::new();
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let store =
                Store::open_mode(&fixture.0, &proof_store, &outputs, false, true, None, None)
                    .unwrap();
            let socket = fixture.0.join("pack.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            let client = Client::for_test(socket);
            let hash = |bytes: &[u8]| blake3::hash(bytes).to_hex().to_string();
            let existing = hash(b"cached");
            let first = hash(b"file");
            let second = hash(b"contents");
            let mut staged = temp(&store.tmp).unwrap();
            staged.file.write_all(b"cached").unwrap();
            store.install(staged, &existing, false).unwrap();
            let members = [
                (existing.as_str(), 6),
                (first.as_str(), 4),
                (second.as_str(), 8),
            ];
            let mut packs = [
                OutputPack {
                    hash: hash(b"cached"),
                    members: 1,
                },
                OutputPack {
                    hash: hash(b"filecontents"),
                    members: 2,
                },
            ];
            let fetch = |packs: &[OutputPack]| {
                download_packs(
                    &store,
                    &client,
                    &members,
                    packs,
                    Some(Instant::now() + Duration::from_secs(3)),
                )
            };
            assert!(matches!(
                fetch(&packs[..1]),
                Err(SharedTransferError::Failed(_))
            ));
            let server = std::thread::spawn(move || {
                for body in [
                    b"Xilecontents".as_slice(),
                    b"file",
                    b"filecontents+",
                    b"filecontents",
                ] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let Request::BlobGet {
                        hash, offset: 0, ..
                    } = read_frame(&mut stream).unwrap()
                    else {
                        panic!("expected the missing pack");
                    };
                    assert_eq!(hash, blake3::hash(body).to_hex().as_str());
                    write_frame(
                        &mut stream,
                        &Response::Blob {
                            hash,
                            offset: 0,
                            total: body.len() as u64,
                            data: crate::pass::encode_chunk(body),
                        },
                    )
                    .unwrap();
                }
            });
            for bad in [b"Xilecontents".as_slice(), b"file", b"filecontents+"] {
                packs[1].hash = hash(bad);
                assert!(matches!(fetch(&packs), Err(SharedTransferError::Failed(_))));
                assert!(!object(&fixture, b"file").exists());
                assert!(!object(&fixture, b"contents").exists());
            }
            packs[1].hash = hash(b"filecontents");
            fetch(&packs).unwrap();
            server.join().unwrap();
            assert_eq!(fs::read(object(&fixture, b"file")).unwrap(), b"file");
            assert_eq!(
                fs::read(object(&fixture, b"contents")).unwrap(),
                b"contents"
            );
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn shared_pack_never_queues_a_corrupted_local_member() {
            let fixture = Fixture::new();
            captured_roots(&fixture, &[("out", b"local")]);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let store =
                Store::open_mode(&fixture.0, &proof_store, &outputs, false, false, None, None)
                    .unwrap();
            let client = crate::pass::Client::for_test(fixture.0.join("no-socket"));
            let hash = blake3::hash(b"local").to_hex().to_string();
            fs::write(object(&fixture, b"local"), b"wrong").unwrap();
            assert!(matches!(
                upload_packs(&store, &client, &[(&hash, 5)], None),
                Err(SharedTransferError::Failed(reason)) if reason == "damaged output object"
            ));
        }

        #[test]
        fn shared_restore_downloads_and_installs_on_a_clean_consumer() {
            use std::collections::HashMap;
            use std::os::unix::net::UnixListener;
            use std::time::{Duration, Instant};

            let producer = Fixture::new();
            let consumer = Fixture::new();
            let proof = captured_roots(&producer, &[("out", b"payload")]);
            let restore = proof.restore.as_ref().unwrap();
            let manifest_hash = restore.manifest.strip_prefix("m-").unwrap().to_owned();
            let object_hash = blake3::hash(b"payload").to_hex().to_string();
            let blobs = HashMap::from([
                (
                    manifest_hash,
                    fs::read(manifest_path(&producer, restore)).unwrap(),
                ),
                (object_hash, b"payload".to_vec()),
            ]);
            let socket = consumer.0.join("pass.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let server = std::thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(3);
                let mut served = 0;
                while served < 2 && Instant::now() < until {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            stream.set_nonblocking(false).unwrap();
                            stream
                                .set_read_timeout(Some(Duration::from_secs(1)))
                                .unwrap();
                            let request =
                                crate::pass::read_frame::<crate::pass::Request>(&mut stream)
                                    .unwrap();
                            let crate::pass::Request::BlobGet {
                                hash,
                                offset,
                                length,
                            } = request
                            else {
                                panic!("unexpected relay request");
                            };
                            let bytes = blobs.get(&hash).expect("unexpected blob");
                            let start = offset as usize;
                            let end = (start + length as usize).min(bytes.len());
                            crate::pass::write_frame(
                                &mut stream,
                                &crate::pass::Response::Blob {
                                    hash,
                                    offset,
                                    total: bytes.len() as u64,
                                    data: crate::pass::encode_chunk(&bytes[start..end]),
                                },
                            )
                            .unwrap();
                            served += 1;
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("relay accept: {error}"),
                    }
                }
                served
            });
            let proof_store = consumer.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let client = crate::pass::Client::for_test(socket);
            let deadline = Some(Instant::now() + Duration::from_secs(3));
            let transfer = transfer_shared(
                RestoreRequest {
                    root: &consumer.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "k",
                    proof: &proof,
                },
                &client,
                SharedTransfer::Download(None),
                deadline,
            );
            let served = server.join().unwrap();
            assert_eq!(served, 2, "manifest and object were not both fetched");
            transfer.unwrap();
            assert!(!consumer.0.join("out").exists());
            plan_until(&consumer, &proof, deadline)
                .unwrap()
                .restore(deadline)
                .unwrap();
            assert_eq!(fs::read(consumer.0.join("out/file")).unwrap(), b"payload");
        }

        fn copy_tree(from: &Path, to: &Path) {
            fs::create_dir_all(to).unwrap();
            for entry in fs::read_dir(from).unwrap() {
                let entry = entry.unwrap();
                let target = to.join(entry.file_name());
                if entry.file_type().unwrap().is_dir() {
                    copy_tree(&entry.path(), &target);
                } else {
                    fs::copy(entry.path(), target).unwrap();
                }
            }
        }

        /// A relay that answers one request: `handler` sees it, does what it likes in `into`, and
        /// returns the response body, or None to hang up.
        fn one_shot_relay(
            fixture: &Fixture,
            handler: impl FnOnce(&Path) -> Option<String> + Send + 'static,
        ) -> (crate::outputs_relay::Client, std::thread::JoinHandle<()>) {
            use std::os::unix::net::UnixListener;
            let socket = fixture.0.join("relay.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let server = std::thread::spawn(move || {
                // A client that gives up before it connects must not leave this thread waiting.
                let until = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < until =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(_) => return,
                    }
                };
                stream.set_nonblocking(false).unwrap();
                // A client whose deadline passed before it asked has nothing to be answered.
                let Ok(request) = crate::pass::read_frame::<serde_json::Value>(&mut stream) else {
                    return;
                };
                assert_eq!(request["op"], "fetch");
                assert!(request["content"].as_str().is_some_and(hash_text));
                assert!(request.get("manifest").is_none());
                let into = PathBuf::from(request["into"].as_str().unwrap());
                if let Some(body) = handler(&into) {
                    stream
                        .write_all(&(body.len() as u32).to_be_bytes())
                        .unwrap();
                    stream.write_all(body.as_bytes()).unwrap();
                }
            });
            (crate::outputs_relay::Client::for_test(socket), server)
        }

        fn fetch(
            fixture: &Fixture,
            proof: &Proof,
            client: &crate::outputs_relay::Client,
            deadline: Option<std::time::Instant>,
        ) -> Result<(), BundleError> {
            fetch_bundle(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &fixture.0.join(".stoop"),
                    outputs: &fixture.0.join(".stoop/outputs"),
                    explicit: false,
                    key: "k",
                    proof,
                },
                client,
                deadline,
            )
        }

        /// Serves a copy of `producer`'s outputs store, damaged by `damage`, then asserts that the
        /// consumer ends with nothing restorable installed and its tree untouched.
        fn refused_bundle(
            damage: impl FnOnce(&Path) + Send + 'static,
            expected: &str,
        ) -> (Fixture, Proof, BundleError) {
            let producer = Fixture::new();
            let consumer = Fixture::new();
            let proof = captured_roots(&producer, &[("out", b"payload")]);
            let source = producer.0.join(".stoop/outputs/v1");
            let (client, server) = one_shot_relay(&consumer, move |into| {
                fs::create_dir(into).unwrap();
                copy_tree(&source.join("objects"), &into.join("objects"));
                copy_tree(&source.join("manifests"), &into.join("manifests"));
                damage(into);
                Some(r#"{"status":"hit"}"#.into())
            });
            let error = fetch(&consumer, &proof, &client, None).unwrap_err();
            server.join().unwrap();
            assert!(
                matches!(&error, BundleError::Refused(message) if message.contains(expected)),
                "{error:?}"
            );
            assert!(!consumer.0.join("out").exists());
            assert!(matches!(
                plan_until(&consumer, &proof, None),
                Err(RestoreError::MissingCas(_))
            ));
            assert_eq!(
                fs::read_dir(consumer.0.join("incoming")).unwrap().count(),
                0
            );
            drop(producer);
            (consumer, proof, error)
        }

        fn private_directory(fixture: &Fixture, name: &str) -> PathBuf {
            let dir = fixture.0.join(name);
            fs::create_dir(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            dir
        }

        fn listed(fixture: &Fixture) -> Result<Vec<Bundle>, String> {
            let proof_store = fixture.0.join(".stoop");
            list_bundles(
                &fixture.0,
                &proof_store,
                &proof_store.join("outputs"),
                false,
            )
        }

        fn exported(fixture: &Fixture, content: &str, into: &Path) -> Result<Bundle, String> {
            let proof_store = fixture.0.join(".stoop");
            export_bundle(
                &fixture.0,
                &proof_store,
                &proof_store.join("outputs"),
                false,
                content,
                into,
            )
        }

        fn content_digest(restore: &Restore) -> &str {
            restore
                .content
                .as_deref()
                .and_then(|content| content.strip_prefix("o-"))
                .unwrap()
        }

        #[test]
        fn only_manifests_a_stored_proof_names_and_the_store_holds_in_full_are_listed() {
            let fixture = Fixture::new();
            assert_eq!(
                listed(&fixture).unwrap(),
                Vec::new(),
                "there is no store yet"
            );
            let named = capture_for_prune(&fixture, "named", b"alpha", true);
            // A capture whose proof was never saved names a manifest no proof points at.
            capture_for_prune(&fixture, "unsaved", b"bravo", false);
            assert_eq!(
                listed(&fixture).unwrap(),
                vec![Bundle {
                    content: content_digest(&named).to_owned(),
                    objects: 1,
                    bytes: 5,
                }]
            );
            // Without one of its objects a bundle could never restore, so it is not offered.
            fs::remove_file(object(&fixture, b"alpha")).unwrap();
            assert_eq!(listed(&fixture).unwrap(), Vec::new());
        }

        #[test]
        fn an_exported_bundle_is_what_a_fresh_runner_fetches_and_restores() {
            let producer = Fixture::new();
            let consumer = Fixture::new();
            let proof = captured_roots(&producer, &[("out", b"payload")]);
            let restore = proof.restore.clone().unwrap();
            let into = private_directory(&producer, "bundle");
            let made = exported(&producer, content_digest(&restore), &into).unwrap();
            assert_eq!((made.objects, made.bytes), (1, 7));
            // The layout is the store's own and holds nothing else.
            let mut members = Vec::new();
            for kind in ["manifests", "objects"] {
                for shard in fs::read_dir(into.join(kind)).unwrap() {
                    for file in fs::read_dir(shard.unwrap().path()).unwrap() {
                        let file = file.unwrap().path();
                        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
                        members.push(file.strip_prefix(&into).unwrap().to_path_buf());
                    }
                }
            }
            assert_eq!(members.len(), 2, "{members:?}");
            assert_eq!(fs::read_dir(&into).unwrap().count(), 2);
            let copy = into.clone();
            let (client, server) = one_shot_relay(&consumer, move |target| {
                fs::create_dir(target).unwrap();
                copy_tree(&copy.join("objects"), &target.join("objects"));
                copy_tree(&copy.join("manifests"), &target.join("manifests"));
                Some(r#"{"status":"hit"}"#.into())
            });
            fetch(&consumer, &proof, &client, None).unwrap();
            server.join().unwrap();
            plan_until(&consumer, &proof, None)
                .unwrap()
                .restore(None)
                .unwrap();
            assert_eq!(fs::read(consumer.0.join("out/file")).unwrap(), b"payload");
        }

        #[test]
        fn an_export_refuses_what_it_cannot_prove_and_a_destination_it_does_not_own() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"payload")]);
            let restore = proof.restore.clone().unwrap();
            let digest = content_digest(&restore).to_owned();
            let stored = object(&fixture, b"payload");

            // A damaged store file is never published under the name it does not have.
            fs::remove_file(&stored).unwrap();
            fs::write(&stored, b"PAYLOAD").unwrap();
            fs::set_permissions(&stored, fs::Permissions::from_mode(0o600)).unwrap();
            let error =
                exported(&fixture, &digest, &private_directory(&fixture, "damaged")).unwrap_err();
            assert!(error.contains("does not match its digest"), "{error}");
            fs::remove_file(&stored).unwrap();
            let error =
                exported(&fixture, &digest, &private_directory(&fixture, "missing")).unwrap_err();
            assert!(error.contains("no readable object"), "{error}");
            fs::write(&stored, b"payload").unwrap();
            fs::set_permissions(&stored, fs::Permissions::from_mode(0o600)).unwrap();
            // Control: with the bytes back, the same call succeeds.
            exported(&fixture, &digest, &private_directory(&fixture, "intact")).unwrap();

            let not_empty = private_directory(&fixture, "not-empty");
            fs::write(not_empty.join("stray"), b"x").unwrap();
            let error = exported(&fixture, &digest, &not_empty).unwrap_err();
            assert!(error.contains("is not empty"), "{error}");

            let open = private_directory(&fixture, "open");
            fs::set_permissions(&open, fs::Permissions::from_mode(0o750)).unwrap();
            let error = exported(&fixture, &digest, &open).unwrap_err();
            assert!(error.contains("not a private directory"), "{error}");

            let real = private_directory(&fixture, "real");
            let link = fixture.0.join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(exported(&fixture, &digest, &link).is_err());
            assert_eq!(fs::read_dir(&real).unwrap().count(), 0);

            let error =
                exported(&fixture, "not-a-digest", &private_directory(&fixture, "a")).unwrap_err();
            assert!(error.contains("not a content digest"), "{error}");
            assert!(
                exported(&fixture, &"0".repeat(64), &private_directory(&fixture, "b")).is_err()
            );
        }

        #[test]
        fn recordings_of_identical_bytes_share_one_content_key_and_one_listed_bundle() {
            let fixture = Fixture::new();
            let one = capture_for_prune(&fixture, "one", b"same", true);
            let two = capture_for_prune(&fixture, "two", b"same", true);
            let three = capture_for_prune(&fixture, "three", b"same", true);
            // Control: the recordings are three different manifests, one per proof key.
            assert_ne!(one.manifest, two.manifest);
            assert_ne!(two.manifest, three.manifest);
            assert!(one
                .content
                .as_deref()
                .is_some_and(|content| content.starts_with("o-")));
            assert_eq!(one.content, two.content);
            assert_eq!(two.content, three.content);
            let listed_once = listed(&fixture).unwrap();
            assert_eq!(listed_once.len(), 1, "{listed_once:?}");
            assert_eq!(listed_once[0].content, content_digest(&one));
            // A changed byte is a different set of outputs.
            let changed = capture_for_prune(&fixture, "four", b"sAme", true);
            assert_ne!(changed.content, one.content);
            assert_eq!(listed(&fixture).unwrap().len(), 2);
        }

        #[test]
        fn a_fresh_proof_restores_from_a_bundle_exported_from_another_recording() {
            let producer = Fixture::new();
            let recorder = Fixture::new();
            let consumer = Fixture::new();
            let first = captured_roots(&producer, &[("out", b"payload")]);
            // The same outputs under a proof that differs, as another run of the same job does.
            let mut variant = Fixture::proof();
            variant.env.insert("VARIANT".into(), "2".into());
            let second = captured_as(&recorder, variant, &[("out", b"payload")]);
            let (one, two) = (
                first.restore.clone().unwrap(),
                second.restore.clone().unwrap(),
            );
            assert_ne!(first.core(), second.core());
            assert_ne!(
                one.manifest, two.manifest,
                "the recordings are not the same manifest"
            );
            assert_eq!(one.content, two.content);
            let into = private_directory(&producer, "bundle");
            exported(&producer, content_digest(&one), &into).unwrap();
            let copy = into.clone();
            let (client, server) = one_shot_relay(&consumer, move |target| {
                fs::create_dir(target).unwrap();
                copy_tree(&copy.join("objects"), &target.join("objects"));
                copy_tree(&copy.join("manifests"), &target.join("manifests"));
                Some(r#"{"status":"hit"}"#.into())
            });
            fetch(&consumer, &second, &client, None).unwrap();
            server.join().unwrap();
            plan_until(&consumer, &second, None)
                .unwrap()
                .restore(None)
                .unwrap();
            assert_eq!(fs::read(consumer.0.join("out/file")).unwrap(), b"payload");
            // The manifest that was installed is the consumer's own recording, not the producer's.
            assert!(manifest_path(&consumer, &two).is_file());
            assert!(!manifest_path(&consumer, &one).exists());
        }

        #[test]
        fn a_bundle_of_other_outputs_or_of_two_manifests_is_refused() {
            let other = Fixture::new();
            let other_proof = captured_roots(&other, &[("out", b"different")]);
            let other_manifest = manifest_path(&other, other_proof.restore.as_ref().unwrap());
            let name = other_manifest.file_name().unwrap().to_owned();
            let shard = other_manifest
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_owned();
            let bytes = fs::read(&other_manifest).unwrap();
            let (consumer, _, _) = refused_bundle(
                move |into| {
                    fs::remove_dir_all(into.join("manifests")).unwrap();
                    let dir = into.join("manifests").join(&shard);
                    fs::create_dir_all(&dir).unwrap();
                    fs::write(dir.join(&name), &bytes).unwrap();
                },
                "other outputs than the proof names",
            );
            assert!(!object(&consumer, b"payload").exists());
            refused_bundle(
                |into| {
                    let dir = into.join("manifests").join("ab");
                    fs::create_dir_all(&dir).unwrap();
                    fs::write(dir.join("extra.json"), b"{}").unwrap();
                },
                "more than one manifest",
            );
        }

        #[test]
        fn a_bundle_is_refused_unless_it_rebuilds_the_manifest_the_proof_recorded() {
            let producer = Fixture::new();
            let consumer = Fixture::new();
            let mut proof = captured_roots(&producer, &[("out", b"payload")]);
            proof.restore.as_mut().unwrap().manifest = format!("m-{}", "0".repeat(64));
            let source = producer.0.join(".stoop/outputs/v1");
            let (client, server) = one_shot_relay(&consumer, move |into| {
                fs::create_dir(into).unwrap();
                copy_tree(&source.join("objects"), &into.join("objects"));
                copy_tree(&source.join("manifests"), &into.join("manifests"));
                Some(r#"{"status":"hit"}"#.into())
            });
            let error = fetch(&consumer, &proof, &client, None).unwrap_err();
            server.join().unwrap();
            assert!(
                matches!(&error, BundleError::Refused(message) if message.contains("not the ones this proof recorded")),
                "{error:?}"
            );
            assert!(!object(&consumer, b"payload").exists());
            assert_eq!(
                fs::read_dir(consumer.0.join("incoming")).unwrap().count(),
                0
            );
        }

        #[test]
        fn a_proof_without_a_content_digest_is_a_miss_the_relay_is_never_asked() {
            let producer = Fixture::new();
            let consumer = Fixture::new();
            let mut proof = captured_roots(&producer, &[("out", b"payload")]);
            proof.restore.as_mut().unwrap().content = None;
            // No relay listens here: a fetch that reached for one would be Unavailable, not a miss.
            let client = crate::outputs_relay::Client::for_test(consumer.0.join("absent.sock"));
            assert_eq!(
                fetch(&consumer, &proof, &client, None),
                Err(BundleError::Miss)
            );
            // A content digest that is not one is a damaged proof, not a question for the relay.
            proof.restore.as_mut().unwrap().content = Some("o-junk".into());
            assert!(matches!(
                fetch(&consumer, &proof, &client, None),
                Err(BundleError::Refused(_))
            ));
        }

        #[test]
        fn the_fake_relay_lets_a_client_leave_before_it_asks() {
            // A client with a short deadline can hang up between connecting and asking, as a
            // loaded runner makes it do; that is the client's outcome, not a failure of the relay.
            let fixture = Fixture::new();
            let (_client, server) = one_shot_relay(&fixture, |_| panic!("nothing was asked"));
            drop(std::os::unix::net::UnixStream::connect(fixture.0.join("relay.sock")).unwrap());
            server.join().unwrap();
        }

        #[test]
        fn fetched_bundle_is_installed_without_touching_the_tree_until_restore() {
            let producer = Fixture::new();
            let consumer = Fixture::new();
            let proof = captured_roots(&producer, &[("out", b"payload")]);
            let source = producer.0.join(".stoop/outputs/v1");
            let unreferenced = b"not named by the manifest";
            let stray = {
                let hash = blake3::hash(unreferenced).to_hex().to_string();
                (hash[..2].to_owned(), hash[2..].to_owned())
            };
            let stray_name = stray.clone();
            let (client, server) = one_shot_relay(&consumer, move |into| {
                fs::create_dir(into).unwrap();
                copy_tree(&source.join("objects"), &into.join("objects"));
                copy_tree(&source.join("manifests"), &into.join("manifests"));
                let shard = into.join("objects").join(&stray_name.0);
                fs::create_dir_all(&shard).unwrap();
                fs::write(shard.join(&stray_name.1), unreferenced).unwrap();
                Some(r#"{"status":"hit"}"#.into())
            });
            fetch(&consumer, &proof, &client, None).unwrap();
            server.join().unwrap();
            // Verified bytes are in the store; nothing is in the tree; no skip was decided.
            assert!(!consumer.0.join("out").exists());
            assert!(object(&consumer, b"payload").is_file());
            assert!(
                !consumer
                    .0
                    .join(".stoop/outputs/v1/objects")
                    .join(&stray.0)
                    .join(&stray.1)
                    .exists(),
                "an object the manifest does not name was installed"
            );
            assert_eq!(
                fs::read_dir(consumer.0.join("incoming")).unwrap().count(),
                0
            );
            plan_until(&consumer, &proof, None)
                .unwrap()
                .restore(None)
                .unwrap();
            assert_eq!(fs::read(consumer.0.join("out/file")).unwrap(), b"payload");
        }

        #[test]
        fn a_corrupt_object_is_refused_and_never_installed() {
            let (consumer, _proof, _) = refused_bundle(
                |into| {
                    let hash = blake3::hash(b"payload").to_hex().to_string();
                    fs::write(
                        into.join("objects").join(&hash[..2]).join(&hash[2..]),
                        b"PAYLOAD",
                    )
                    .unwrap();
                },
                "does not match its digest",
            );
            assert!(!object(&consumer, b"payload").exists());
            assert!(!object(&consumer, b"PAYLOAD").exists());
        }

        #[test]
        fn a_bundle_missing_an_object_or_the_manifest_is_refused() {
            refused_bundle(
                |into| {
                    let hash = blake3::hash(b"payload").to_hex().to_string();
                    fs::remove_file(into.join("objects").join(&hash[..2]).join(&hash[2..]))
                        .unwrap();
                },
                "the bundle has no object",
            );
            refused_bundle(
                |into| fs::remove_dir_all(into.join("manifests")).unwrap(),
                "the bundle has no manifest",
            );
        }

        #[test]
        fn a_link_or_an_oversized_file_in_place_of_an_object_is_refused() {
            refused_bundle(
                |into| {
                    let hash = blake3::hash(b"payload").to_hex().to_string();
                    let object = into.join("objects").join(&hash[..2]).join(&hash[2..]);
                    let real = into.join("real");
                    fs::write(&real, b"payload").unwrap();
                    fs::remove_file(&object).unwrap();
                    std::os::unix::fs::symlink(real, object).unwrap();
                },
                "is not a regular file",
            );
            refused_bundle(
                |into| {
                    let hash = blake3::hash(b"payload").to_hex().to_string();
                    let object = into.join("objects").join(&hash[..2]).join(&hash[2..]);
                    fs::remove_file(&object).unwrap();
                    let file = fs::File::create(object).unwrap();
                    file.set_len(MAX_PROOF_FILE as u64 + 1).unwrap();
                },
                "not a regular file within its size limit",
            );
        }

        #[test]
        fn a_miss_a_failure_and_a_late_answer_are_three_different_errors() {
            use std::time::{Duration, Instant};
            let producer = Fixture::new();
            let proof = captured_roots(&producer, &[("out", b"payload")]);
            type Expect = fn(&BundleError) -> bool;
            let cases: [(&str, Expect); 3] = [
                (r#"{"status":"miss"}"#, |error| *error == BundleError::Miss),
                (
                    r#"{"status":"error","kind":"forbidden","message":"cache read denied"}"#,
                    |error| matches!(error, BundleError::Unavailable(m) if m == "forbidden: cache read denied"),
                ),
                (
                    r#"{"status":"error","kind":"refused","message":"a name is not UTF-8"}"#,
                    |error| matches!(error, BundleError::Refused(m) if m == "a name is not UTF-8"),
                ),
            ];
            for (body, expected) in cases {
                let consumer = Fixture::new();
                let (client, server) = one_shot_relay(&consumer, move |_| Some(body.into()));
                let error = fetch(&consumer, &proof, &client, None).unwrap_err();
                server.join().unwrap();
                assert!(expected(&error), "{body}: {error:?}");
                assert!(!consumer.0.join("out").exists());
            }
            let consumer = Fixture::new();
            let (client, server) = one_shot_relay(&consumer, |_| {
                std::thread::sleep(Duration::from_millis(500));
                None
            });
            let error = fetch(
                &consumer,
                &proof,
                &client,
                Some(Instant::now() + Duration::from_millis(100)),
            )
            .unwrap_err();
            assert_eq!(error, BundleError::Expired);
            server.join().unwrap();
            // No relay at all is a failure to reach it, never a miss and never a success.
            let consumer = Fixture::new();
            let client = crate::outputs_relay::Client::for_test(consumer.0.join("gone.sock"));
            assert!(matches!(
                fetch(&consumer, &proof, &client, None),
                Err(BundleError::Unavailable(_))
            ));
        }

        #[test]
        fn shared_restore_deadline_stops_a_delayed_blob_without_installing() {
            use std::os::unix::net::UnixListener;
            use std::sync::mpsc;
            use std::time::{Duration, Instant};

            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"data")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let manifest = manifest_path(&fixture, proof.restore.as_ref().unwrap());
            fs::remove_file(&manifest).unwrap();
            let socket = fixture.0.join("pass.sock");
            let listener = UnixListener::bind(&socket).unwrap();
            listener.set_nonblocking(true).unwrap();
            let (release, released) = mpsc::channel();
            let server = std::thread::spawn(move || {
                let until = Instant::now() + Duration::from_secs(2);
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = released.recv_timeout(Duration::from_secs(2));
                            drop(stream);
                            return true;
                        }
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < until =>
                        {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        _ => return false,
                    }
                }
            });
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let client = crate::pass::Client::for_test(socket);
            let result = transfer_shared(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "k",
                    proof: &proof,
                },
                &client,
                SharedTransfer::Download(None),
                Some(Instant::now() + Duration::from_millis(200)),
            );
            let _ = release.send(());
            assert!(server.join().unwrap(), "the fake relay was not contacted");
            assert!(matches!(result, Err(SharedTransferError::Expired)));
            assert!(!fixture.0.join("out").exists());
            assert!(!manifest.exists());
            assert_eq!(fs::read_dir(outputs.join("v1/tmp")).unwrap().count(), 0);
            let observer = OpenOptions::new()
                .read(true)
                .write(true)
                .open(outputs.join("v1/lock"))
                .unwrap();
            lock_until(
                &observer,
                true,
                Some(Instant::now() + Duration::from_secs(1)),
            )
            .unwrap();
        }
        fn capture_for_prune(fixture: &Fixture, key: &str, bytes: &[u8], save: bool) -> Restore {
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), bytes).unwrap();
            let proof_store = fixture.0.join(".stoop");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &proof_store.join("outputs"),
                explicit: false,
                implicit_proof: true,
                key,
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            let restore = captured.restore.clone();
            proof.restore = Some(restore.clone());
            if save {
                crate::proof::Store::new(proof_store)
                    .save(key, proof)
                    .unwrap();
            }
            drop(captured);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            restore
        }
        fn manifest_path(fixture: &Fixture, restore: &Restore) -> PathBuf {
            let hash = restore.manifest.strip_prefix("m-").unwrap();
            fixture
                .0
                .join(".stoop/outputs/v1/manifests")
                .join(&hash[..2])
                .join(format!("{}.json", &hash[2..]))
        }

        #[test]
        fn import_between_mark_and_sweep_leaves_a_proof_that_cannot_restore() {
            fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
                fn walk(root: &Path, dir: &Path, paths: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
                    for entry in fs::read_dir(dir).unwrap() {
                        let entry = entry.unwrap();
                        let path = entry.path();
                        let key = path.strip_prefix(root).unwrap().to_path_buf();
                        if entry.file_type().unwrap().is_dir() {
                            paths.insert(key, None);
                            walk(root, &path, paths);
                        } else {
                            paths.insert(key, Some(fs::read(path).unwrap()));
                        }
                    }
                }
                let mut paths = BTreeMap::new();
                walk(root, root, &mut paths);
                paths
            }

            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "imported", b"imported data", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let store = crate::proof::Store::new(proof_store.clone());
            let proof_file = store.export("imported").unwrap();
            assert!(store.forget("imported").unwrap());
            let imported = std::cell::Cell::new(0);
            let pruned = prune_with_limits(
                &fixture.0,
                &proof_store,
                &outputs,
                false,
                0,
                MAX_PROOF_FILE,
                || {
                    let before = snapshot(&outputs);
                    imported.set(store.import("imported", &proof_file).unwrap());
                    assert_eq!(snapshot(&outputs), before);
                },
            )
            .unwrap();
            assert_eq!(imported.get(), 1);
            assert_eq!((pruned.manifests, pruned.objects), (1, 1));
            assert!(!manifest_path(&fixture, &restore).exists());
            assert!(!object(&fixture, b"imported data").exists());
            let proof = store.load("imported").pop().unwrap();
            let error = match restore_plan(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "imported",
                    proof: &proof,
                },
                None,
            ) {
                Ok(_) => panic!("a missing manifest was accepted"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains(&restore.manifest), "{error}");
            assert!(error.contains("is not in the outputs store"), "{error}");
        }

        #[test]
        fn mutant_extension_filter_skips_empty_key() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "", b"empty key", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            assert!(proof_store.join("proofs/.json").exists());
            let result = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((result.manifests, result.objects), (0, 0));
            assert!(manifest_path(&fixture, &restore).exists());
            let proof = crate::proof::Store::new(proof_store.clone())
                .load("")
                .remove(0);
            let planned = restore_plan(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: false,
                    key: "",
                    proof: &proof,
                },
                None,
            )
            .unwrap();
            assert!(planned.needs_restore);
            planned.restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("out/file")).unwrap(), b"empty key");
        }

        #[test]
        fn mutant_missing_proofs_means_no_references() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"missing proofs", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::remove_dir_all(proof_store.join("proofs")).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"missing proofs").exists());
        }

        #[test]
        fn mutant_following_proofs_directory_link() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"proof dir", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::rename(proof_store.join("proofs"), fixture.0.join("saved-proofs")).unwrap();
            fs::create_dir(fixture.0.join("other-proofs")).unwrap();
            std::os::unix::fs::symlink(fixture.0.join("other-proofs"), proof_store.join("proofs"))
                .unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"proof dir").exists());
        }

        #[test]
        fn mutant_following_proof_file_link() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"proof file", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let proof = proof_store.join("proofs/k.json");
            fs::rename(&proof, fixture.0.join("saved-proof")).unwrap();
            std::os::unix::fs::symlink(fixture.0.join("saved-proof"), &proof).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"proof file").exists());
        }

        #[test]
        fn mutant_blocking_on_proof_fifo() {
            use std::os::unix::ffi::OsStrExt;
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"fifo proof", true);
            let proof_store = fixture.0.join(".stoop");
            let fifo =
                CString::new(proof_store.join("proofs/fifo.json").as_os_str().as_bytes()).unwrap();
            // SAFETY: fifo is a valid NUL-terminated path in this test's private fixture.
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::fifo_prune_child",
                    "--ignored",
                ])
                .env("STOOP_FIFO_TEST_ROOT", &fixture.0)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("prune blocked while opening a proof FIFO");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"fifo proof").exists());
        }

        #[test]
        #[ignore = "run only in the bounded FIFO child"]
        fn fifo_prune_child() {
            let root = PathBuf::from(std::env::var_os("STOOP_FIFO_TEST_ROOT").unwrap());
            let proof_store = root.join(".stoop");
            let error = prune(&root, &proof_store, &proof_store.join("outputs"), false, 0)
                .err()
                .unwrap();
            assert_eq!(error, "could not read proofs: not a regular file");
        }

        #[test]
        fn capture_refuses_an_owner_fifo_without_blocking() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"owner fifo", false);
            let owner = fixture.0.join(".stoop/outputs/v1/owner");
            fs::remove_file(&owner).unwrap();
            let name = CString::new(owner.as_os_str().as_bytes()).unwrap();
            // SAFETY: name is a NUL-terminated path in this fixture.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::owner_fifo_capture_child",
                    "--ignored",
                ])
                .env("STOOP_OWNER_FIFO_ROOT", &fixture.0)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success());
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("capture blocked while checking the owner FIFO");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        #[test]
        #[ignore = "run only in the bounded owner FIFO child"]
        fn owner_fifo_capture_child() {
            let root = PathBuf::from(std::env::var_os("STOOP_OWNER_FIFO_ROOT").unwrap());
            let proof_store = root.join(".stoop");
            match Store::open(
                &root,
                &proof_store,
                &proof_store.join("outputs"),
                false,
                None,
            ) {
                Err(error) => assert!(error.contains("not a regular file"), "{error}"),
                Ok(_) => panic!("capture accepted an owner FIFO"),
            }
        }

        struct ProbeReset;
        impl Drop for ProbeReset {
            fn drop(&mut self) {
                CAPTURE_PUBLISH_PROBE.with(|probe| probe.borrow_mut().take());
                BLOB_UNLINK_PROBE.with(|probe| probe.borrow_mut().take());
                REVERSE_INVENTORY_FOR_TEST.with(|probe| probe.set(None));
            }
        }

        #[test]
        fn an_interrupted_first_capture_leaves_a_reclaimable_orphan() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"interrupted").unwrap();
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let proof = Fixture::proof();
            let proofs_existed = std::rc::Rc::new(std::cell::Cell::new(false));
            let seen = proofs_existed.clone();
            let published_store = proof_store.clone();
            let probe: Box<dyn FnOnce() -> Result<(), String>> = Box::new(move || {
                seen.set(published_store.join("proofs").is_dir());
                Err("interrupted after publishing".to_owned())
            });
            let _reset = ProbeReset;
            CAPTURE_PUBLISH_PROBE.with(|slot| *slot.borrow_mut() = Some(probe));
            let error = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "interrupted",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .err()
            .unwrap();
            assert_eq!(error, "interrupted after publishing");
            assert!(
                proofs_existed.get(),
                "proofs/ must exist once anything is published"
            );
            assert!(object(&fixture, b"interrupted").exists());
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (0, 1));
            assert!(!object(&fixture, b"interrupted").exists());
        }

        #[test]
        fn absent_explicit_proof_root_requires_a_save_before_orphans_can_be_pruned() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"unpublished proof").unwrap();
            let proof_store = fixture.0.join("missing-proof-store");
            let outputs = fixture.0.join("separate-outputs");
            let proof = Fixture::proof();
            let _reset = ProbeReset;
            CAPTURE_PUBLISH_PROBE.with(|slot| {
                *slot.borrow_mut() = Some(Box::new(|| Err("interrupted".into())));
            });
            let error = match capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &outputs,
                explicit: true,
                implicit_proof: false,
                key: "interrupted",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            }) {
                Err(error) => error,
                Ok(_) => panic!("capture did not reach the interruption"),
            };
            assert_eq!(error, "interrupted");
            assert!(!proof_store.exists());
            assert!(prune(&fixture.0, &proof_store, &outputs, true, 0).is_err());
            assert_eq!(
                store_counts(&fixture.0, &proof_store, &outputs, true)
                    .unwrap()
                    .objects,
                1
            );
            crate::proof::Store::new(proof_store.clone())
                .save("later", Fixture::proof())
                .unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o700)).unwrap();
            let removed = prune(&fixture.0, &proof_store, &outputs, true, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (0, 1));
        }

        #[test]
        fn an_existing_store_without_proofs_gains_no_proof_directory_and_refuses_prune() {
            let fixture = Fixture::new();
            let orphan = capture_for_prune(&fixture, "orphan", b"no authority", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::remove_dir_all(proof_store.join("proofs")).unwrap();
            // A capture into the existing store must not create the proof directory. An empty one
            // marks nothing, so prune would then sweep live outputs.
            let second = capture_for_prune(&fixture, "second", b"second", false);
            assert!(!proof_store.join("proofs").exists());
            let error = prune(&fixture.0, &proof_store, &outputs, false, 0)
                .err()
                .unwrap();
            assert!(error.starts_with("could not read proofs:"), "{error}");
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(manifest_path(&fixture, &second).exists());
            assert!(object(&fixture, b"no authority").exists());
            assert!(object(&fixture, b"second").exists());
        }

        #[test]
        fn a_new_store_refuses_a_linked_proof_directory_before_publishing() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"linked proofs").unwrap();
            let proof_store = fixture.0.join(".stoop");
            fs::create_dir(&proof_store).unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o700)).unwrap();
            let elsewhere = fixture.0.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            std::os::unix::fs::symlink(&elsewhere, proof_store.join("proofs")).unwrap();
            let outputs = proof_store.join("outputs");
            let proof = Fixture::proof();
            let error = match capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "linked",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            }) {
                Err(error) => error,
                Ok(_) => panic!("capture followed the linked proof directory"),
            };
            assert!(
                error.starts_with("could not write the outputs store:"),
                "{error}"
            );
            assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
            assert!(!object(&fixture, b"linked proofs").exists());
        }

        fn proof_directory_mode_child(mode: &str) {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::capture_proof_directory_mode_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("STOOP_TEST_PROOFS_MODE", mode)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        fn explicit_root_proof_directory_obeys_umask() {
            proof_directory_mode_child("explicit");
        }

        #[test]
        fn implicit_root_proof_directory_is_private() {
            proof_directory_mode_child("implicit");
        }

        #[test]
        #[ignore = "run in an isolated child process"]
        fn capture_proof_directory_mode_child() {
            let mode = std::env::var("STOOP_TEST_PROOFS_MODE").unwrap();
            // SAFETY: this child executes no other tests concurrently.
            unsafe { libc::umask(0o002) };
            let fixture = Fixture::new();
            let explicit = mode == "explicit";
            let proof_store = fixture
                .0
                .join(if explicit { "shared-proofs" } else { ".stoop" });
            let outputs = if explicit {
                fs::create_dir(&proof_store).unwrap();
                fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o775)).unwrap();
                fixture.0.join("outputs")
            } else {
                proof_store.join("outputs")
            };
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"proof directory mode").unwrap();
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &outputs,
                explicit,
                implicit_proof: !explicit,
                key: "mode",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            crate::proof::Store::new(proof_store.clone())
                .save("mode", proof)
                .unwrap();
            drop(captured);
            let actual = fs::metadata(proof_store.join("proofs")).unwrap().mode() & 0o777;
            let expected = if explicit { 0o775 } else { 0o700 };
            assert_eq!(
                actual, expected,
                "expected {mode} proofs/ mode {expected:04o}, got {actual:04o}"
            );
        }

        #[test]
        fn explicit_root_refuses_linked_and_non_directory_proofs() {
            for linked in [true, false] {
                let fixture = Fixture::new();
                let proof_store = fixture.0.join("shared-proofs");
                let elsewhere = fixture.0.join("elsewhere");
                let outputs = fixture.0.join("outputs");
                fs::create_dir(&proof_store).unwrap();
                fs::create_dir(&elsewhere).unwrap();
                if linked {
                    std::os::unix::fs::symlink(&elsewhere, proof_store.join("proofs")).unwrap();
                } else {
                    fs::write(proof_store.join("proofs"), b"not a directory").unwrap();
                }
                let prepared = fixture.prepared();
                fs::create_dir(fixture.0.join("out")).unwrap();
                fs::write(fixture.0.join("out/file"), b"explicit refusal").unwrap();
                let proof = Fixture::proof();
                let result = capture_impl(Capture {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: true,
                    implicit_proof: false,
                    key: "linked",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                });
                assert!(result.is_err(), "accepted linked={linked} proofs/");
                assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
                let hash = blake3::hash(b"explicit refusal").to_hex().to_string();
                assert!(!outputs
                    .join("v1/objects")
                    .join(&hash[..2])
                    .join(&hash[2..])
                    .exists());
            }
        }

        #[test]
        fn explicit_group_writable_root_allows_capture_but_prune_refuses() {
            // Rule: capture applies the owner and mode check only to the implicit proof root, as the previous head did.
            // Prune keeps its own owner and mode check on the proof root, so it refuses this store.
            for existing_proofs in [false, true] {
                let fixture = Fixture::new();
                let proof_store = fixture.0.join("shared-proofs");
                let outputs = fixture.0.join("outputs");
                fs::create_dir(&proof_store).unwrap();
                fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o775)).unwrap();
                if existing_proofs {
                    fs::create_dir(proof_store.join("proofs")).unwrap();
                    fs::set_permissions(
                        proof_store.join("proofs"),
                        fs::Permissions::from_mode(0o775),
                    )
                    .unwrap();
                }
                let prepared = fixture.prepared();
                fs::create_dir(fixture.0.join("out")).unwrap();
                fs::write(fixture.0.join("out/file"), b"explicit root").unwrap();
                let mut proof = Fixture::proof();
                let captured = capture_impl(Capture {
                    root: &fixture.0,
                    proof_store: &proof_store,
                    outputs: &outputs,
                    explicit: true,
                    implicit_proof: false,
                    key: "live",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                })
                .expect("capture must accept an explicit group-writable proof root");
                assert!(proof_store.join("proofs").is_dir());
                proof.restore = Some(captured.restore.clone());
                crate::proof::Store::new(proof_store.clone())
                    .save("live", proof)
                    .unwrap();
                drop(captured);
                let error = match prune(&fixture.0, &proof_store, &outputs, true, 0) {
                    Err(error) => error,
                    Ok(_) => panic!("prune accepted a group-writable proof root"),
                };
                assert_eq!(
                    error,
                    "could not read proofs: proof store is not owned by the effective user or is writable by other users"
                );
                assert_eq!(
                    members(
                        &Store::open_existing(&fixture.0, &proof_store, &outputs, true)
                            .unwrap()
                            .manifests,
                        true
                    )
                    .unwrap()
                    .len(),
                    1
                );
            }
        }

        #[test]
        fn capture_and_prune_under_a_symlinked_temporary_root() {
            struct RemoveLink(PathBuf);
            impl Drop for RemoveLink {
                fn drop(&mut self) {
                    let _ = fs::remove_file(&self.0);
                }
            }
            let fixture = Fixture::new();
            // Resolve the requested repository root through the link, as the CLI does.
            let tmp = fs::canonicalize(std::env::temp_dir()).unwrap();
            let link = tmp.join(format!(
                "stoop-root-link-{}-{}",
                std::process::id(),
                NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
            ));
            std::os::unix::fs::symlink(&fixture.0, &link).unwrap();
            let _link = RemoveLink(link.clone());
            let options = crate::run::Opts {
                root: Some(link.clone()),
                ..Default::default()
            };
            assert_eq!(crate::run::root_for(&options, &fixture.0), fixture.0);
            let live = capture_for_prune(&fixture, "live", b"live root", true);
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan root", false);
            assert!(
                prune(
                    &fixture.0,
                    &fixture.0.join(".stoop"),
                    &link.join(".stoop/outputs"),
                    false,
                    0,
                )
                .is_err(),
                "prune followed a link in the outputs path"
            );
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(object(&fixture, b"orphan root").exists());
            let proof_store = fixture.0.join(".stoop");
            let removed = prune(
                &fixture.0,
                &proof_store,
                &proof_store.join("outputs"),
                false,
                0,
            )
            .unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"orphan root").exists());
            assert!(manifest_path(&fixture, &live).exists());
            assert!(object(&fixture, b"live root").exists());
        }

        #[test]
        fn an_older_proof_version_contributes_no_marks() {
            let fixture = Fixture::new();
            let live = capture_for_prune(&fixture, "live", b"live capture", true);
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let mut older = Fixture::proof();
            older.restore = Some(orphan.clone());
            let file = serde_json::json!({
                "v": crate::trace::version::PROOF_VERSION - 1,
                "key": "old",
                "proofs": [older],
            });
            fs::write(
                proof_store.join("proofs/old.json"),
                serde_json::to_vec(&file).unwrap(),
            )
            .unwrap();
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"orphan").exists());
            assert!(manifest_path(&fixture, &live).exists());
            assert!(object(&fixture, b"live capture").exists());
        }

        #[test]
        fn an_older_proof_missing_current_fields_neither_refuses_nor_marks() {
            let fixture = Fixture::new();
            let live = capture_for_prune(&fixture, "live", b"live capture", true);
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            // Version 3 records without the `env` and `inputs` fields that version 4 requires.
            let file = serde_json::json!({
                "v": crate::trace::version::PROOF_VERSION - 1,
                "key": "old",
                "proofs": [{"created": 1, "argv": [], "restore": orphan}],
            });
            fs::write(
                proof_store.join("proofs/old.json"),
                serde_json::to_vec(&file).unwrap(),
            )
            .unwrap();
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"orphan").exists());
            assert!(manifest_path(&fixture, &live).exists());
            assert!(object(&fixture, b"live capture").exists());
        }

        #[test]
        fn a_malformed_older_proof_refuses_before_deleting() {
            let fixture = Fixture::new();
            let orphan = capture_for_prune(&fixture, "orphan", b"malformed older", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            for bad in [
                br#"{"v":3,"key":"old","proofs":["#.as_slice(),
                br#"{"v":3,"proofs":[]}"#.as_slice(),
                br#"{"v":3,"key":"old","proofs":{}}"#.as_slice(),
            ] {
                fs::write(proof_store.join("proofs/old.json"), bad).unwrap();
                assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            }
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(object(&fixture, b"malformed older").exists());
        }

        #[test]
        fn a_newer_proof_version_refuses_before_deleting() {
            let fixture = Fixture::new();
            let orphan = capture_for_prune(&fixture, "orphan", b"newer orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let file = serde_json::json!({
                "v": crate::trace::version::PROOF_VERSION + 1,
                "key": "new",
                "proofs": [],
            });
            fs::write(
                proof_store.join("proofs/new.json"),
                serde_json::to_vec(&file).unwrap(),
            )
            .unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(object(&fixture, b"newer orphan").exists());
        }

        #[test]
        fn absent_mark_references_do_not_refuse_or_protect_anything() {
            let fixture = Fixture::new();
            let orphan = capture_for_prune(&fixture, "orphan", b"absent orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let mut proofs = Vec::new();
            for n in 0..200u64 {
                let mut restore = orphan.clone();
                restore.manifest = format!("m-{n:064x}");
                let mut proof = Fixture::proof();
                proof.restore = Some(restore);
                proofs.push(proof);
            }
            let file = serde_json::json!({
                "v": crate::trace::version::PROOF_VERSION,
                "key": "absent",
                "proofs": proofs,
            });
            fs::write(
                proof_store.join("proofs/absent.json"),
                serde_json::to_vec(&file).unwrap(),
            )
            .unwrap();
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"absent orphan").exists());
        }

        #[test]
        fn absent_object_references_do_not_prevent_reclaiming_an_orphan() {
            let fixture = Fixture::new();
            let live = capture_for_prune(&fixture, "live", b"missing live object", true);
            fs::remove_file(object(&fixture, b"missing live object")).unwrap();
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan object", false);
            let proof_store = fixture.0.join(".stoop");
            let removed = prune(
                &fixture.0,
                &proof_store,
                &proof_store.join("outputs"),
                false,
                0,
            )
            .unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(manifest_path(&fixture, &live).exists());
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"orphan object").exists());
        }

        #[test]
        fn implicit_root_created_under_umask_0002_is_refused_by_capture() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::group_writable_implicit_root_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("STOOP_TEST_GROUP_ROOT", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert!(stdout.contains("the implicit proof store is not owned by the effective user or is writable by other users"), "{stdout}");
            print!("{stdout}");
        }

        #[test]
        #[ignore = "run in an isolated child process"]
        fn group_writable_implicit_root_child() {
            assert_eq!(std::env::var("STOOP_TEST_GROUP_ROOT").as_deref(), Ok("1"));
            // SAFETY: this child executes no other tests concurrently.
            unsafe { libc::umask(0o002) };
            let fixture = Fixture::new();
            let proof_store = fixture.0.join(".stoop");
            fs::create_dir(&proof_store).unwrap();
            assert_eq!(fs::metadata(&proof_store).unwrap().mode() & 0o777, 0o775);
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"capture").unwrap();
            let proof = Fixture::proof();
            let error = match capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &proof_store.join("outputs"),
                explicit: false,
                implicit_proof: true,
                key: "umask",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            }) {
                Err(error) => error,
                Ok(_) => panic!("capture accepted a group-writable implicit proof root"),
            };
            println!("{error}");
            assert_eq!(error, "could not write the outputs store: the implicit proof store is not owned by the effective user or is writable by other users");
        }

        #[test]
        fn private_proof_root_accepts_writer_made_group_writable_children() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::private_root_umask_helper",
                    "--ignored",
                ])
                .env("STOOP_TEST_UMASK_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        #[ignore = "run in an isolated child process"]
        fn private_root_umask_helper() {
            assert_eq!(std::env::var("STOOP_TEST_UMASK_CHILD").as_deref(), Ok("1"));
            // SAFETY: this runs in a separate test process with no other test threads.
            unsafe {
                libc::umask(0o002);
            }
            let fixture = Fixture::new();
            let proof_store = fixture.0.join(".stoop");
            fs::create_dir(&proof_store).unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o700)).unwrap();
            // The proof writer creates proofs/ and its file under umask 0002.
            crate::proof::Store::new(proof_store.clone())
                .save("live", Fixture::proof())
                .unwrap();
            // What an earlier stoop left under this umask.
            let proofs = proof_store.join("proofs");
            fs::set_permissions(&proofs, fs::Permissions::from_mode(0o775)).unwrap();
            fs::set_permissions(proofs.join("live.json"), fs::Permissions::from_mode(0o664))
                .unwrap();
            let live = capture_for_prune(&fixture, "live", b"live capture", true);
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan", false);
            let outputs = proof_store.join("outputs");
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(manifest_path(&fixture, &live).exists());
            assert!(object(&fixture, b"live capture").exists());
            assert!(!manifest_path(&fixture, &orphan).exists());
            assert!(!object(&fixture, b"orphan").exists());
        }

        #[test]
        fn group_writable_proof_file_under_a_shared_root_is_refused() {
            let fixture = Fixture::new();
            let orphan = capture_for_prune(&fixture, "orphan", b"shared root", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            crate::proof::Store::new(proof_store.clone())
                .save("live", Fixture::proof())
                .unwrap();
            fs::set_permissions(
                proof_store.join("proofs/live.json"),
                fs::Permissions::from_mode(0o664),
            )
            .unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o755)).unwrap();
            let error = prune(&fixture.0, &proof_store, &outputs, false, 0)
                .err()
                .unwrap();
            assert_eq!(
                error,
                "could not read proofs: proof file is not owned by the effective user or is writable by other users"
            );
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(object(&fixture, b"shared root").exists());
        }

        #[test]
        fn unordered_inventories_refuse_before_any_deletion() {
            for manifest in [true, false] {
                let fixture = Fixture::new();
                let live = capture_for_prune(&fixture, "live", b"live inventory", true);
                let orphan = capture_for_prune(&fixture, "orphan", b"orphan inventory", false);
                let proof_store = fixture.0.join(".stoop");
                let _reset = ProbeReset;
                REVERSE_INVENTORY_FOR_TEST.with(|probe| probe.set(Some(manifest)));
                let result = prune(
                    &fixture.0,
                    &proof_store,
                    &proof_store.join("outputs"),
                    false,
                    0,
                );
                assert_eq!(
                    result.err().as_deref(),
                    Some(
                        "could not write the outputs store: outputs store inventory is not sorted"
                    ),
                    "prune must refuse the unordered {} inventory",
                    if manifest { "manifest" } else { "object" }
                );
                assert!(manifest_path(&fixture, &live).exists());
                assert!(manifest_path(&fixture, &orphan).exists());
                assert!(object(&fixture, b"live inventory").exists());
                assert!(object(&fixture, b"orphan inventory").exists());
            }
        }

        #[test]
        fn mutant_reopening_linked_shard_for_unlink() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"linked shard", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let hash = blake3::hash(b"linked shard").to_hex().to_string();
            let shard = outputs.join("v1/objects").join(&hash[..2]);
            let moved = outputs.join("v1/objects/moved-aside");
            let elsewhere = fixture.0.join("elsewhere");
            fs::create_dir(&elsewhere).unwrap();
            fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o700)).unwrap();
            let bystander = elsewhere.join(&hash[2..]);
            fs::write(&bystander, b"bystander").unwrap();
            fs::set_permissions(&bystander, fs::Permissions::from_mode(0o600)).unwrap();
            let (swap_shard, swap_moved, target) = (shard, moved.clone(), elsewhere);
            let probe: Box<dyn FnMut()> = Box::new(move || {
                // The inventory is already taken: the shard holding the orphan becomes a link.
                fs::rename(&swap_shard, &swap_moved).unwrap();
                std::os::unix::fs::symlink(&target, &swap_shard).unwrap();
            });
            let _reset = ProbeReset;
            BLOB_UNLINK_PROBE.with(|slot| *slot.borrow_mut() = Some(probe));
            let error = prune(&fixture.0, &proof_store, &outputs, false, 0)
                .err()
                .expect("a shard replaced by a link was unlinked through it");
            let link_loop = store_error(io::Error::from_raw_os_error(libc::ELOOP));
            let not_directory = store_error(io::Error::from_raw_os_error(libc::ENOTDIR));
            assert!(
                error == link_loop || error == not_directory,
                "expected refusal when reopening a linked shard, got {error}"
            );
            assert_eq!(fs::read(&bystander).unwrap(), b"bystander");
            assert!(moved.join(&hash[2..]).exists());
        }

        #[test]
        fn mutant_sweeping_before_all_kept_manifests_are_read() {
            let fixture = Fixture::new();
            let dead = capture_for_prune(&fixture, "dead", b"shared", false);
            // A kept manifest that sorts after the dead one, so a sweep in hash order runs first.
            let mut kept_key = None;
            for n in 0..256 {
                let key = format!("kept{n}");
                let trial = capture_for_prune(&fixture, &key, b"shared", false);
                let sorts_after = trial.manifest > dead.manifest;
                fs::remove_file(manifest_path(&fixture, &trial)).unwrap();
                if sorts_after {
                    kept_key = Some(key);
                    break;
                }
            }
            let kept_key = kept_key.expect("a kept key that sorts after the dead manifest");
            let kept = capture_for_prune(&fixture, &kept_key, b"shared", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 0));
            assert!(!manifest_path(&fixture, &dead).exists());
            assert!(manifest_path(&fixture, &kept).exists());
            assert!(object(&fixture, b"shared").exists());
        }

        #[test]
        fn mutant_trusting_wrong_hash_retained_manifest() {
            let fixture = Fixture::new();
            let retained = capture_for_prune(&fixture, "kept", b"retained", true);
            let other = capture_for_prune(&fixture, "other", b"other", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            // Valid JSON whose bytes hash to another name, placed where the kept manifest lives.
            fs::copy(
                manifest_path(&fixture, &other),
                manifest_path(&fixture, &retained),
            )
            .unwrap();
            let result = prune(&fixture.0, &proof_store, &outputs, false, 0);
            assert!(
                result.is_err(),
                "a retained manifest whose bytes do not hash to its name was trusted"
            );
            assert_eq!(
                result.err().unwrap(),
                "could not write the outputs store: damaged outputs manifest"
            );
            assert!(manifest_path(&fixture, &other).exists());
            assert!(object(&fixture, b"other").exists());
            assert!(object(&fixture, b"retained").exists());
        }

        #[test]
        fn mutant_unlocking_before_each_blob_unlink() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "first", b"first sweep lock", false);
            capture_for_prune(&fixture, "second", b"second sweep lock", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let lock_path = outputs.join("v1/lock");
            let probed = std::rc::Rc::new(std::cell::Cell::new(0));
            let count = probed.clone();
            let probe: Box<dyn FnMut()> = Box::new(move || {
                count.set(count.get() + 1);
                let observer = File::open(&lock_path).unwrap();
                // SAFETY: observer is an open descriptor; a nonblocking flock cannot wait.
                assert_eq!(
                    unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
                    -1
                );
                assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
            });
            let _reset = ProbeReset;
            BLOB_UNLINK_PROBE.with(|slot| *slot.borrow_mut() = Some(probe));
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (2, 2));
            assert_eq!(probed.get(), 2);
        }

        #[test]
        fn mutant_skipping_implicit_proof_mode_with_explicit_outputs() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"unsafe proof root", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, true, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"unsafe proof root").exists());
        }

        #[test]
        fn mutant_accepting_incomplete_proof_record() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"incomplete proof", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::write(
                proof_store.join("proofs/bad.json"),
                format!(
                    r#"{{"v":{},"key":"bad","proofs":[{{"created":1,"argv":[],"inputs":[]}}]}}"#,
                    crate::trace::version::PROOF_VERSION
                ),
            )
            .unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"incomplete proof").exists());
        }

        #[test]
        fn mutant_removing_proof_byte_budget() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"proof limit", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let result = prune_with_limits(&fixture.0, &proof_store, &outputs, false, 0, 16, || {});
            assert!(result.is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"proof limit").exists());
        }

        #[test]
        fn mutant_following_output_root_symlink() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "k", b"linked root", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let outside = fixture.0.join("moved-outputs");
            fs::rename(&outputs, &outside).unwrap();
            std::os::unix::fs::symlink(&outside, &outputs).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"linked root").exists());
        }

        #[test]
        fn mutant_following_output_shard_symlink() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"linked shard", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let blob = object(&fixture, b"linked shard");
            let shard = blob.parent().unwrap();
            let outside = fixture.0.join("moved-shard");
            fs::rename(shard, &outside).unwrap();
            std::os::unix::fs::symlink(&outside, shard).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(outside.join(blob.file_name().unwrap()).exists());
        }

        #[test]
        fn mutant_following_output_member_symlink() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"linked member", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let blob = object(&fixture, b"linked member");
            let sentinel = fixture.0.join("outside");
            fs::write(&sentinel, b"sentinel").unwrap();
            fs::remove_file(&blob).unwrap();
            std::os::unix::fs::symlink(&sentinel, &blob).unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert_eq!(fs::read(&sentinel).unwrap(), b"sentinel");
        }

        #[test]
        fn mutant_treating_future_mtime_as_expired() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"future", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            for path in [
                manifest_path(&fixture, &restore),
                object(&fixture, b"future"),
            ] {
                File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_times(std::fs::FileTimes::new().set_modified(
                        std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
                    ))
                    .unwrap();
            }
            let result = prune(&fixture.0, &proof_store, &outputs, false, 3600).unwrap();
            assert_eq!((result.manifests, result.objects), (0, 0));
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"future").exists());
        }

        #[test]
        fn mutant_sweeping_after_bad_retained_manifest() {
            let fixture = Fixture::new();
            let retained = capture_for_prune(&fixture, "kept", b"retained", true);
            let orphan = capture_for_prune(&fixture, "orphan", b"orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::write(manifest_path(&fixture, &retained), b"damaged").unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &orphan).exists());
            assert!(object(&fixture, b"orphan").exists());
            assert!(object(&fixture, b"retained").exists());
        }

        #[test]
        fn mutant_owner_check_after_first_unlink() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"foreign owner", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            fs::write(outputs.join("v1/owner"), b"/different/store").unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(manifest_path(&fixture, &restore).exists());
            assert!(object(&fixture, b"foreign owner").exists());
        }

        #[test]
        fn mutant_unlocking_before_blob_sweep() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"sweep lock", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let lock_path = outputs.join("v1/lock");
            let invoked = std::cell::Cell::new(false);
            let result = prune_with_limits(
                &fixture.0,
                &proof_store,
                &outputs,
                false,
                0,
                MAX_PROOF_FILE,
                || {
                    invoked.set(true);
                    let observer = File::open(&lock_path).unwrap();
                    // SAFETY: observer is an open descriptor; nonblocking flock cannot wait.
                    assert_eq!(
                        unsafe { libc::flock(observer.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) },
                        -1
                    );
                    assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);
                },
            )
            .unwrap();
            assert!(invoked.get());
            assert_eq!((result.manifests, result.objects), (1, 1));
        }

        // Fails if pruning marks the proofs for just one key.
        #[test]
        fn mutant_marking_only_one_key_prunes_another_keys_outputs() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "first", b"first", true);
            capture_for_prune(&fixture, "second", b"second", true);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (0, 0));
            assert!(object(&fixture, b"first").exists());
            assert!(object(&fixture, b"second").exists());
            let counts = store_counts(&fixture.0, &proof_store, &outputs, false).unwrap();
            assert_eq!((counts.manifests, counts.objects, counts.bytes), (2, 2, 11));
        }

        // Fails if pruning ignores the age of an unreferenced manifest.
        #[test]
        fn mutant_ignoring_grace_deletes_recent_unreferenced_outputs() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let spared = prune(&fixture.0, &proof_store, &outputs, false, 3600).unwrap();
            assert_eq!((spared.manifests, spared.objects), (0, 0));
            assert!(object(&fixture, b"orphan").exists());
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 1));
            assert!(!object(&fixture, b"orphan").exists());
        }
        #[test]
        fn grace_protects_a_fresh_blob_and_a_fresh_manifest_protects_its_old_blob() {
            fn age(path: &Path) {
                File::options()
                    .write(true)
                    .open(path)
                    .unwrap()
                    .set_times(std::fs::FileTimes::new().set_modified(std::time::UNIX_EPOCH))
                    .unwrap();
            }
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"fresh", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let hash = restore.manifest.strip_prefix("m-").unwrap();
            let manifest = outputs
                .join("v1/manifests")
                .join(&hash[..2])
                .join(format!("{}.json", &hash[2..]));
            age(&manifest);
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 3600).unwrap();
            assert_eq!((removed.manifests, removed.objects), (1, 0));
            assert!(object(&fixture, b"fresh").exists());
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 0).unwrap();
            assert_eq!((removed.manifests, removed.objects), (0, 1));

            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"old", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            age(&object(&fixture, b"old"));
            let removed = prune(&fixture.0, &proof_store, &outputs, false, 3600).unwrap();
            assert_eq!((removed.manifests, removed.objects), (0, 0));
            assert!(object(&fixture, b"old").exists());
        }

        #[test]
        fn prune_refuses_a_group_writable_object_before_deleting_manifests() {
            let fixture = Fixture::new();
            let restore = capture_for_prune(&fixture, "orphan", b"unsafe", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let blob = object(&fixture, b"unsafe");
            fs::set_permissions(&blob, fs::Permissions::from_mode(0o666)).unwrap();
            let error = prune(&fixture.0, &proof_store, &outputs, false, 0)
                .err()
                .unwrap();
            assert!(error.contains("writable by other users"), "{error}");
            let hash = restore.manifest.strip_prefix("m-").unwrap();
            assert!(outputs
                .join("v1/manifests")
                .join(&hash[..2])
                .join(format!("{}.json", &hash[2..]))
                .exists());
            assert!(blob.exists());
        }

        #[test]
        fn prune_waits_for_capture_to_publish_its_proof() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"in flight").unwrap();
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &proof_store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "inflight",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let root = fixture.0.clone();
            let thread_proof_store = proof_store.clone();
            let thread_outputs = outputs.clone();
            let worker = std::thread::spawn(move || {
                started_tx.send(()).unwrap();
                done_tx
                    .send(prune(&root, &thread_proof_store, &thread_outputs, false, 0))
                    .unwrap();
            });
            started_rx.recv().unwrap();
            assert!(done_rx
                .recv_timeout(std::time::Duration::from_millis(100))
                .is_err());
            crate::proof::Store::new(proof_store.clone())
                .save("inflight", proof)
                .unwrap();
            drop(captured);
            let result = done_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap()
                .unwrap();
            worker.join().unwrap();
            assert_eq!((result.manifests, result.objects), (0, 0));
            assert!(object(&fixture, b"in flight").exists());
        }

        #[test]
        fn prune_refuses_foreign_owner_and_invalid_proof_before_deleting() {
            let fixture = Fixture::new();
            capture_for_prune(&fixture, "orphan", b"orphan", false);
            let proof_store = fixture.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            let error = prune(&fixture.0, &fixture.0.join("other"), &outputs, false, 0)
                .err()
                .unwrap();
            assert_eq!(error, "the outputs store belongs to another proof store");
            fs::write(proof_store.join("proofs/bad.json"), b"{").unwrap();
            assert!(prune(&fixture.0, &proof_store, &outputs, false, 0).is_err());
            assert!(object(&fixture, b"orphan").exists());
        }

        #[test]
        fn mutant_lexical_link_containment_accepts_chains_reserved_names_and_loops() {
            for links in [
                vec![
                    ("b", "."),
                    ("z", "b/b/b/b/b/b/b/b/../../../../../../../../etc/passwd"),
                ],
                vec![("b", "."), ("z", "b/../.git")],
                vec![("a", "b"), ("b", "a")],
            ] {
                let fixture = Fixture::new();
                let prepared = fixture.prepared();
                fs::create_dir(fixture.0.join("out")).unwrap();
                let mut entries = vec![Entry {
                    path: "out".into(),
                    id: "d".into(),
                    size: None,
                }];
                for (name, target) in &links {
                    std::os::unix::fs::symlink(target, fixture.0.join("out").join(name)).unwrap();
                    entries.push(Entry {
                        path: format!("out/{name}"),
                        id: format!("l:{target}"),
                        size: None,
                    });
                }
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                let error = match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                    Err(error) => error,
                    Ok(_) => panic!("capture accepted {links:?}"),
                };
                assert!(
                    error.contains("link that leaves") || error.contains("reserved name"),
                    "{error}"
                );
                let proof = Fixture::proof();
                let restore = Restore {
                    v: 1,
                    roots: vec!["out".into()],
                    manifest: String::new(),
                    entries: entries.len() as u64,
                    bytes: 0,
                    mac: None,
                    content: None,
                    derived: false,
                };
                let manifest = LoadedManifest {
                    format: "stoop.outputs/1".into(),
                    key: "k".into(),
                    core: proof.core(),
                    roots: vec![Root {
                        root: "out".into(),
                        ancestors: vec![],
                        entries,
                    }],
                };
                assert_eq!(
                    validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                    Err("is damaged")
                );
            }
        }

        fn capture_links(links: &[(&str, &str)], files: &[(&str, &[u8])]) -> Result<(), String> {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            for (path, bytes) in files {
                let path = fixture.0.join("out").join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                fs::write(path, bytes).unwrap();
            }
            for (path, target) in links {
                let path = fixture.0.join("out").join(path);
                fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(target, path).unwrap();
            }
            walk(&fixture.0, &prepared, &fixture.trace(), None, None).map(|_| ())
        }

        #[test]
        fn alias_link_through_a_name_that_is_not_a_directory_is_refused() {
            let error = capture_links(&[("b", "."), ("z", "B/B/B/../../../x")], &[]).unwrap_err();
            assert!(
                error.contains(
                    "out/z is a link whose target backs out of a name that is not a directory in out"
                ),
                "{error}"
            );
            let (manifest, restore, proof) = forged_entries(&[
                ("out", "d"),
                ("out/b", "l:."),
                ("out/z", "l:B/B/B/../../../x"),
            ]);
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Err("is damaged")
            );
        }

        #[test]
        fn links_through_directories_and_missing_names_follow_the_rule() {
            let file = format!("f:{}", "0".repeat(64));
            capture_links(
                &[
                    ("node_modules/.bin/cli", "../pkg/bin/cli.js"),
                    ("l", "missing/x"),
                ],
                &[("node_modules/pkg/bin/cli.js", b"cli")],
            )
            .unwrap();
            let error = capture_links(&[("l", "missing/../x")], &[]).unwrap_err();
            assert!(
                error.contains(
                    "out/l is a link whose target backs out of a name that is not a directory in out"
                ),
                "{error}"
            );
            let (manifest, restore, proof) = forged_entries(&[
                ("out", "d"),
                ("out/l", "l:missing/x"),
                ("out/node_modules", "d"),
                ("out/node_modules/.bin", "d"),
                ("out/node_modules/.bin/cli", "l:../pkg/bin/cli.js"),
                ("out/node_modules/pkg", "d"),
                ("out/node_modules/pkg/bin", "d"),
                ("out/node_modules/pkg/bin/cli.js", file.as_str()),
            ]);
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Ok(())
            );
            let (manifest, restore, proof) = forged_link("missing/../x");
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Err("is damaged")
            );
        }

        #[test]
        fn reserved_name_in_a_link_target_is_refused_at_capture_and_manifest() {
            let error = capture_links(&[("b", "."), ("z", "b/.GiT")], &[]).unwrap_err();
            assert!(error.contains("out/z is a reserved name"), "{error}");
            let (manifest, restore, proof) = forged_link(".GiT/config");
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Err("is damaged")
            );
        }

        #[test]
        fn mutant_removing_walk_depth_limit_accepts_a_300_directory_tree() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            let mut path = fixture.0.join("out");
            for _ in 0..300 {
                path.push("d");
                fs::create_dir(&path).unwrap();
            }
            let prepared = vec![Prepared {
                root: "out".into(),
                first_missing_ancestor: None,
            }];
            let error = match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                Err(error) => error,
                Ok(_) => panic!("overdeep tree accepted"),
            };
            assert!(
                error.contains("out exceeds 255 directory levels"),
                "{error}"
            );
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("overdeep root skipped"),
            };
            assert!(error.contains("output out differs"), "{error}");
        }

        #[test]
        fn mutant_reporting_missing_store_as_write_error_uses_read_reasons() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            fs::remove_dir_all(fixture.0.join(".stoop/outputs")).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("missing store accepted"),
            };
            assert_eq!(
                error,
                format!(
                    "cannot restore out: manifest {} is not in the outputs store",
                    proof.restore.as_ref().unwrap().manifest
                )
            );
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            fs::set_permissions(
                fixture.0.join(".stoop/outputs/v1"),
                fs::Permissions::from_mode(0o777),
            )
            .unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("unsafe store accepted"),
            };
            assert!(
                error.contains("could not read the outputs store"),
                "{error}"
            );
            assert!(!error.contains("could not write"), "{error}");
        }

        #[test]
        fn restored_roots_match_bytes_modes_links_and_exact_state() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::create_dir(fixture.0.join("out/nested")).unwrap();
            fs::write(fixture.0.join("out/nested/run"), b"run").unwrap();
            fs::set_permissions(
                fixture.0.join("out/nested/run"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            std::os::unix::fs::symlink("nested/run", fixture.0.join("out/link")).unwrap();
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            drop(captured);
            assert!(!plan(&fixture, &proof).unwrap().needs_restore);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            assert!(planned.needs_restore);
            let restored = planned.restore(None).unwrap();
            assert_eq!((restored.entries, restored.bytes), (4, 3));
            assert_eq!(fs::read(fixture.0.join("out/nested/run")).unwrap(), b"run");
            assert_ne!(
                fs::metadata(fixture.0.join("out/nested/run"))
                    .unwrap()
                    .mode()
                    & 0o111,
                0
            );
            assert_eq!(
                fs::read_link(fixture.0.join("out/link")).unwrap(),
                Path::new("nested/run")
            );
            assert!(!plan(&fixture, &proof).unwrap().needs_restore);
        }

        #[test]
        fn mutant_accepting_mixed_root_states_must_run() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("a", b"a"), ("b", b"b")]);
            fs::remove_dir_all(fixture.0.join("b")).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("mixed roots accepted"),
            };
            assert!(error.contains("a is present and b is absent"), "{error}");
            assert_eq!(fs::read(fixture.0.join("a/file")).unwrap(), b"a");
            assert!(!fixture.0.join("b").exists());
        }

        #[test]
        fn mutant_skipping_blob_hash_verification_installs_changed_bytes() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            fs::write(object(&fixture, b"hi"), b"no").unwrap();
            let error = plan(&fixture, &proof).unwrap().restore(None).unwrap_err();
            assert!(error.contains("does not match its hash"), "{error}");
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn mutant_dropping_rename_noreplace_overwrites_an_appeared_root() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let error = planned.restore(None).unwrap_err();
            assert!(
                error.contains("appeared while stoop restored it"),
                "{error}"
            );
            assert_eq!(fs::read_dir(fixture.0.join("out")).unwrap().count(), 0);
        }

        #[test]
        fn mutant_skipping_core_check_accepts_a_forged_proof() {
            let fixture = Fixture::new();
            let mut proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            proof.env.insert("forged".into(), "value".into());
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("forged proof accepted"),
            };
            assert!(error.contains("belongs to another proof"), "{error}");
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn mutant_following_a_root_link_accepts_an_outside_tree() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::rename(fixture.0.join("out"), outside.0.join("tree")).unwrap();
            std::os::unix::fs::symlink(outside.0.join("tree"), fixture.0.join("out")).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("root link followed"),
            };
            assert!(error.contains("output out differs"), "{error}");
            assert_eq!(fs::read(outside.0.join("tree/file")).unwrap(), b"hi");
        }

        #[test]
        fn mutant_following_a_nested_link_while_walking_a_root_skips() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::rename(fixture.0.join("out/file"), outside.0.join("file")).unwrap();
            std::os::unix::fs::symlink(outside.0.join("file"), fixture.0.join("out/file")).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("nested link followed"),
            };
            assert!(error.contains("output out differs"), "{error}");
            assert_eq!(fs::read(outside.0.join("file")).unwrap(), b"hi");
        }

        #[test]
        fn restores_a_file_root_and_missing_ancestors() {
            let fixture = Fixture::new();
            let roots = vec!["build/bin".to_owned()];
            let prepared = prepare(&fixture.0, &roots).unwrap();
            fs::create_dir(fixture.0.join("build")).unwrap();
            fs::write(fixture.0.join("build/bin"), b"binary").unwrap();
            let mut trace = Trace::default();
            trace.created_dirs.push(fixture.0.join("build"));
            trace.written.insert(fixture.0.join("build/bin"));
            let store = fixture.0.join(".stoop");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &store.join("outputs"),
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &trace,
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            drop(captured);
            fs::remove_dir_all(fixture.0.join("build")).unwrap();
            plan(&fixture, &proof).unwrap().restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("build/bin")).unwrap(), b"binary");
            assert!(!plan(&fixture, &proof).unwrap().needs_restore);
        }

        #[test]
        fn mutant_skipping_rollback_leaves_first_root_installed() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("a", b"aa"), ("b", b"bb")]);
            fs::remove_dir_all(fixture.0.join("a")).unwrap();
            fs::remove_dir_all(fixture.0.join("b")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            fs::write(object(&fixture, b"bb"), b"xx").unwrap();
            let error = planned.restore(None).unwrap_err();
            assert!(error.contains("cannot restore b:"), "{error}");
            assert!(!fixture.0.join("a").exists());
            assert!(!fixture.0.join("b").exists());
        }

        #[test]
        fn rollback_removes_new_empty_ancestors() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("build/a", b"aa"), ("build/b", b"bb")]);
            fs::remove_dir_all(fixture.0.join("build")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            fs::write(object(&fixture, b"bb"), b"xx").unwrap();
            assert!(planned.restore(None).is_err());
            assert!(!fixture.0.join("build").exists());
        }

        #[test]
        fn manifest_budget_counts_retained_strings_scratch_and_walk_memory() {
            let budget = ParseBudget::default();
            budget.charge(MAX_MANIFEST - 16).unwrap();
            assert!(budget.consumed(6).is_err());
            let budget = ParseBudget::default();
            budget.consumed(8).unwrap();
            budget.retain(8).unwrap();
            assert_eq!(budget.total(), 24);
            assert!(budget.charge(MAX_MANIFEST - 23).is_err());
        }

        #[test]
        fn missing_extra_and_changed_entries_are_distinct_misses() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_file(fixture.0.join("out/file")).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("missing accepted"),
            };
            assert!(error.contains("out/file missing"), "{error}");
            fs::write(fixture.0.join("out/file"), b"hi").unwrap();
            fs::write(fixture.0.join("out/extra"), b"other").unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("extra accepted"),
            };
            assert!(error.contains("out/extra appeared"), "{error}");
            fs::remove_file(fixture.0.join("out/extra")).unwrap();
            fs::write(fixture.0.join("out/file"), b"no").unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("changed accepted"),
            };
            assert!(error.contains("out/file changed"), "{error}");
        }

        #[test]
        fn corrupt_manifest_paths_are_rejected_even_when_rehashed() {
            let fixture = Fixture::new();
            let mut proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let hash = proof
                .restore
                .as_ref()
                .unwrap()
                .manifest
                .strip_prefix("m-")
                .unwrap();
            let dir = fixture.0.join(".stoop/outputs/v1/manifests");
            let original =
                fs::read(dir.join(&hash[..2]).join(format!("{}.json", &hash[2..]))).unwrap();
            for bad in ["../escape", "out/.GiT/config", "out/.STOOP/item"] {
                let mut manifest: serde_json::Value = serde_json::from_slice(&original).unwrap();
                manifest["roots"][0]["entries"][1]["path"] = bad.into();
                if let Some((parent, _)) = bad.rsplit_once('/') {
                    if parent.starts_with("out/.") {
                        let entries = manifest["roots"][0]["entries"].as_array_mut().unwrap();
                        entries.push(serde_json::json!({"path": parent, "id": "d"}));
                        entries.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
                        proof.restore.as_mut().unwrap().entries = entries.len() as u64;
                    }
                } else {
                    proof.restore.as_mut().unwrap().entries = 2;
                }
                let bytes = serde_json::to_vec(&manifest).unwrap();
                let hash = blake3::hash(&bytes).to_hex().to_string();
                fs::create_dir_all(dir.join(&hash[..2])).unwrap();
                fs::set_permissions(dir.join(&hash[..2]), fs::Permissions::from_mode(0o700))
                    .unwrap();
                fs::write(
                    dir.join(&hash[..2]).join(format!("{}.json", &hash[2..])),
                    bytes,
                )
                .unwrap();
                proof.restore.as_mut().unwrap().manifest = format!("m-{hash}");
                let error = match plan(&fixture, &proof) {
                    Err(error) => error,
                    Ok(_) => panic!("corrupt path accepted"),
                };
                assert!(error.contains("is damaged"), "{bad}: {error}");
                assert!(!fixture.0.join("out").exists());
            }
        }

        fn forged_entries(entries: &[(&str, &str)]) -> (LoadedManifest, Restore, Proof) {
            let proof = Fixture::proof();
            let count = entries.len() as u64;
            let entries: Vec<Entry> = entries
                .iter()
                .map(|(path, id)| Entry {
                    path: (*path).into(),
                    id: (*id).into(),
                    size: id.starts_with("f:").then_some(0),
                })
                .collect();
            let manifest = LoadedManifest {
                format: "stoop.outputs/1".into(),
                key: "k".into(),
                core: proof.core(),
                roots: vec![Root {
                    root: "out".into(),
                    ancestors: vec![],
                    entries,
                }],
            };
            let restore = Restore {
                v: 1,
                roots: vec!["out".into()],
                manifest: String::new(),
                entries: count,
                bytes: 0,
                mac: None,
                content: None,
                derived: false,
            };
            (manifest, restore, proof)
        }

        fn forged_link(target: &str) -> (LoadedManifest, Restore, Proof) {
            let id = format!("l:{target}");
            forged_entries(&[("out", "d"), ("out/link", id.as_str())])
        }

        #[test]
        fn mutant_accepting_absolute_manifest_links_is_refused() {
            let (manifest, restore, proof) = forged_link("/etc/passwd");
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Err("is damaged")
            );
        }

        #[test]
        fn mutant_accepting_escaping_manifest_links_is_refused() {
            let (manifest, restore, proof) = forged_link("../../escape");
            assert_eq!(
                validate_manifest(&manifest, &restore, &proof, "k", MAX_MANIFEST, None),
                Err("is damaged")
            );
        }

        #[test]
        fn mutant_sharing_parse_and_walk_budget_rejects_a_captured_root() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            for n in 0..48 {
                fs::write(
                    fixture
                        .0
                        .join("out")
                        .join(format!("{n:03}{}", "x".repeat(120))),
                    b"x",
                )
                .unwrap();
            }
            let trace = fixture.trace();
            let mut walk_limit = WalkBudget::new(MAX_MANIFEST);
            walk_budget(&fixture.0, &prepared, &trace, None, None, &mut walk_limit).unwrap();
            let store = fixture.0.join(".stoop");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &store.join("outputs"),
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &trace,
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            drop(captured);
            let outputs = store.join("outputs");
            let request = || RestoreRequest {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                key: "k",
                proof: &proof,
            };
            let plan = restore_plan_with_limit(request(), walk_limit.used, None).unwrap();
            assert!(!plan.needs_restore);
            drop(plan);
            let error = match restore_plan_with_limit(request(), walk_limit.used - 1, None) {
                Err(error) => error,
                Ok(_) => panic!("undersized walk budget accepted"),
            };
            assert_eq!(error.to_string(), "out is too large to compare");
        }

        #[test]
        fn overdeep_present_root_differs_without_recursing() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            let mut path = fixture.0.join("out");
            for _ in 0..300 {
                path.push("d");
                fs::create_dir(&path).unwrap();
            }
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("overdeep root accepted"),
            };
            assert!(error.contains("out differs"), "{error}");
        }

        #[test]
        fn missing_and_linked_blobs_are_refused() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let path = object(&fixture, b"hi");
            fs::remove_file(&path).unwrap();
            let error = match plan(&fixture, &proof) {
                Err(error) => error,
                Ok(_) => panic!("missing blob accepted"),
            };
            assert!(error.contains("missing from the outputs store"), "{error}");
            std::os::unix::fs::symlink("/etc/passwd", &path).unwrap();
            assert!(plan(&fixture, &proof).is_err());
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn store_objects_are_checked_again_when_copied() {
            let fixture = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            let blob = object(&fixture, b"hi");
            fs::set_permissions(&blob, fs::Permissions::from_mode(0o666)).unwrap();
            let error = planned.restore(None).unwrap_err();
            assert!(error.contains("writable by other users"), "{error}");
            assert!(!fixture.0.join("out").exists());
        }

        #[test]
        fn a_corrupt_stored_object_is_replaced_by_the_next_capture_of_its_bytes() {
            let fixture = Fixture::new();
            let first = captured_roots(&fixture, &[("out", b"hi")]);
            let blob = object(&fixture, b"hi");
            fs::set_permissions(&blob, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&blob, b"ho").unwrap();
            // Control: the corrupt object is refused on restore, so it is what the heal must fix.
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let error = plan(&fixture, &first).unwrap().restore(None).unwrap_err();
            assert!(error.contains("does not match its hash"), "{error}");
            assert_eq!(
                fs::read(&blob).unwrap(),
                b"ho",
                "restore never rewrites the store"
            );
            // A re-run captures the same bytes again.
            fs::remove_dir_all(fixture.0.join("out")).ok();
            let second = captured_roots(&fixture, &[("out", b"hi")]);
            assert_eq!(
                fs::read(&blob).unwrap(),
                b"hi",
                "the corrupt object was replaced"
            );
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            plan(&fixture, &second).unwrap().restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("out/file")).unwrap(), b"hi");
        }

        #[test]
        fn a_good_stored_object_is_left_alone_by_a_repeated_capture() {
            let fixture = Fixture::new();
            captured_roots(&fixture, &[("out", b"hi")]);
            let blob = object(&fixture, b"hi");
            let before = fs::metadata(&blob).unwrap();
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            captured_roots(&fixture, &[("out", b"hi")]);
            let after = fs::metadata(&blob).unwrap();
            assert_eq!(fs::read(&blob).unwrap(), b"hi");
            assert_eq!(before.len(), after.len());
            assert_eq!(before.permissions().mode(), after.permissions().mode());
        }

        #[test]
        fn planned_restore_uses_the_open_store_descriptor() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let proof = captured_roots(&fixture, &[("out", b"hi")]);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let planned = plan(&fixture, &proof).unwrap();
            let base = fixture.0.join(".stoop/outputs/v1");
            fs::rename(base.join("objects"), base.join("objects-original")).unwrap();
            std::os::unix::fs::symlink(&outside.0, base.join("objects")).unwrap();
            planned.restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("out/file")).unwrap(), b"hi");
            assert_eq!(fs::read_dir(&outside.0).unwrap().count(), 0);
        }

        #[test]
        fn mutant_requiring_a_private_parent_breaks_capture_and_restore() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/file"), b"hi").unwrap();
            let shared = fixture.0.join("shared");
            fs::create_dir(&shared).unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
            let store_path = shared.join("proofs");
            let outputs = store_path.join("outputs");
            let mut proof = Fixture::proof();
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store_path,
                outputs: &outputs,
                explicit: false,
                implicit_proof: false,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            proof.restore = Some(captured.restore.clone());
            drop(captured);
            fs::remove_dir_all(fixture.0.join("out")).unwrap();
            let planned = restore_plan(
                RestoreRequest {
                    root: &fixture.0,
                    proof_store: &store_path,
                    outputs: &outputs,
                    explicit: false,
                    key: "k",
                    proof: &proof,
                },
                None,
            )
            .unwrap();
            planned.restore(None).unwrap();
            assert_eq!(fs::read(fixture.0.join("out/file")).unwrap(), b"hi");
        }
        #[test]
        fn mutant_accepting_overlong_or_overdeep_declarations_is_refused() {
            let fixture = Fixture::new();
            let long = "x".repeat(4097);
            let error = declarations(&[long], None, &fixture.0, &fixture.0, &[]).unwrap_err();
            assert!(error.ends_with("exceeds 4096 UTF-8 bytes"), "{error}");
            let deep = vec!["x"; 256].join("/");
            let error = declarations(&[deep], None, &fixture.0, &fixture.0, &[]).unwrap_err();
            assert!(error.ends_with("exceeds 255 path components"), "{error}");
            let at_length = "x".repeat(4096);
            assert_eq!(
                declarations(
                    std::slice::from_ref(&at_length),
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[]
                )
                .unwrap(),
                vec![at_length]
            );
            let at_depth = vec!["x"; 255].join("/");
            assert_eq!(
                declarations(
                    std::slice::from_ref(&at_depth),
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[]
                )
                .unwrap(),
                vec![at_depth]
            );
        }

        #[test]
        fn mutant_materializing_missing_prefixes_before_budget_loses_bound() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("existing")).unwrap();
            let name = "existing/a/b/out";
            let prepared = prepare(&fixture.0, &[name.into()]).unwrap();
            assert_eq!(prepared[0].first_missing_ancestor, Some(1));
            fs::create_dir_all(fixture.0.join(name)).unwrap();
            let mut trace = Trace::default();
            for dir in ["existing/a", "existing/a/b", name] {
                trace.created_dirs.push(fixture.0.join(dir));
            }
            let roots = walk(&fixture.0, &prepared, &trace, None, None).unwrap();
            assert_eq!(roots[0].ancestors, ["existing/a", "existing/a/b"]);
            let base = std::mem::size_of::<Root>() * 2
                + name.len() * 2
                + name.len() * 5
                + 2
                + std::mem::size_of::<Entry>() * 2
                + 128;
            let ancestor_cost: usize = ["existing/a", "existing/a/b"]
                .iter()
                .map(|path| path.len() * 2 + std::mem::size_of::<String>() * 2)
                .sum();
            let mut budget = WalkBudget::new(64 * 1024 + base + ancestor_cost - 1);
            match walk_budget(&fixture.0, &prepared, &trace, None, None, &mut budget) {
                Err(error) => {
                    assert_eq!(error, format!("{name}'s manifest exceeds 67108864 bytes"))
                }
                Ok(_) => panic!("ancestor prefixes exceeded the budget"),
            }
        }

        #[test]
        fn mutant_resolving_implicit_store_components_follows_a_link() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let prepared = fixture.prepared();
            let proof_store = fixture.0.join("proofs");
            let alias = fixture.0.join("alias");
            std::os::unix::fs::symlink(&outside.0, &alias).unwrap();
            let outputs = alias.join("outputs");
            let (route, _) =
                capture_routes(&fixture.0, &proof_store, &outputs, false, false, &prepared)
                    .unwrap();
            assert_eq!(route, outputs);
            match Store::open(&fixture.0, &proof_store, &route, false, None) {
                Err(error) => assert!(error.contains("link"), "{error}"),
                Ok(_) => panic!("implicit output store followed a link"),
            }
            assert!(!outside.0.join("outputs").exists());
        }

        #[test]
        fn linked_default_proof_store_reports_link_and_stores_no_outputs() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let link = fixture.0.join(".stoop");
            std::os::unix::fs::symlink(&outside.0, &link).unwrap();
            let outputs = link.join("outputs");
            let result = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &outside.0,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &Fixture::proof(),
                prepared: &prepared,
                trace: &fixture.trace(),
            });
            match result {
                Err(error) => assert_eq!(
                    error,
                    format!(
                        "the outputs store {} is reached through a link inside the repository",
                        outputs.display()
                    )
                ),
                Ok(_) => panic!("a linked default proof store was accepted"),
            }
            assert!(!outside.0.join("outputs").exists());
        }

        #[test]
        fn mutant_checking_root_type_only_before_walker_accepts_wrong_type() {
            let fixture = Fixture::new();
            let path = fixture.0.join("out");
            std::os::unix::fs::symlink("out", &path).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            let mut count = 0;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: false,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
                buffer: &mut [0; 64 * 1024],
            };
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("out is a symbolic link".into())
            );
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"not a created directory").unwrap();
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("the run did not create out".into())
            );
        }

        #[test]
        fn mutant_echoing_malformed_restore_environment_leaks_value() {
            let fixture = Fixture::new();
            let raw = OsString::from_vec(b"private-value-\xff".to_vec());
            let error = declarations(&[], Some(&raw), &fixture.0, &fixture.0, &[]).unwrap_err();
            assert_eq!(error, "STOOP_RESTORE is not valid UTF-8");
            assert!(!error.contains("private-value"));
        }

        #[test]
        fn mutant_accepting_writable_implicit_proof_store_is_refused() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let proof_store = fixture.0.join(".stoop");
            fs::create_dir(&proof_store).unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o770)).unwrap();
            let outputs = fixture.0.join("outputs");
            let result = capture_routes(&fixture.0, &proof_store, &outputs, true, true, &prepared);
            match result {
                Err(error) => assert!(error.contains("implicit proof store"), "{error}"),
                Ok(_) => panic!("a group-writable implicit proof store was accepted"),
            }
            assert!(!outputs.exists());
        }

        #[test]
        fn mutant_following_absence_ancestor_link_is_a_usage_error() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("existing")).unwrap();
            fs::write(fixture.0.join("existing/out"), "old").unwrap();
            std::os::unix::fs::symlink("existing", fixture.0.join("alias")).unwrap();
            let error = prepare(&fixture.0, &["alias/out".into()]).unwrap_err();
            assert_eq!(
                error,
                PrepareError::Usage("--restore alias/out: alias is a link".into())
            );
            std::os::unix::fs::symlink("existing", fixture.0.join("out")).unwrap();
            assert_eq!(
                prepare(&fixture.0, &["out".into()]).unwrap_err(),
                PrepareError::Usage("--restore out: out is a link".into())
            );
        }

        #[test]
        fn mutant_accepting_symlink_as_declared_root_is_refused() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            let path = fixture.0.join("out");
            std::os::unix::fs::symlink("out", &path).unwrap();
            let mut trace = Trace::default();
            trace.written.insert(path);
            match walk(&fixture.0, &prepared, &trace, None, None) {
                Err(error) => assert_eq!(error, "out is a symbolic link"),
                Ok(_) => panic!("a symbolic-link root was captured"),
            }
        }

        #[test]
        fn non_directory_store_route_is_left_for_capture_refusal() {
            let fixture = Fixture::new();
            let file = fixture.0.join("file");
            fs::write(&file, "x").unwrap();
            let path = file.join("store");
            assert_eq!(resolve_route(&path).unwrap(), path);
        }

        #[test]
        fn mutant_skipping_store_route_recheck_writes_inside_output() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("safe")).unwrap();
            std::os::unix::fs::symlink("safe", fixture.0.join("alias")).unwrap();
            let output_store = fixture.0.join("alias/cache");
            assert_eq!(
                resolve_route(&output_store).unwrap(),
                fixture.0.join("safe/cache")
            );
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::remove_file(fixture.0.join("alias")).unwrap();
            std::os::unix::fs::symlink("out", fixture.0.join("alias")).unwrap();
            let proof = Fixture::proof();
            let result = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &fixture.0.join(".stoop"),
                outputs: &output_store,
                explicit: true,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            });
            match result {
                Err(error) => assert_eq!(error, "out contains the stoop store"),
                Ok(_) => panic!("overlapping output store was accepted"),
            }
            assert!(!fixture.0.join("out/cache").exists());
        }

        #[test]
        fn mutant_reusing_group_writable_store_object_is_refused() {
            let fixture = Fixture::new();
            let store_path = fixture.0.join("outputs");
            let store = Store::open(
                &fixture.0,
                &fixture.0.join("proofs"),
                &store_path,
                true,
                None,
            )
            .unwrap();
            let hash = blake3::hash(b"bytes").to_hex().to_string();
            let mut first = temp(&store.tmp).unwrap();
            first.file.write_all(b"bytes").unwrap();
            store.install(first, &hash, false).unwrap();
            let object = store_path
                .join("v1/objects")
                .join(&hash[..2])
                .join(&hash[2..]);
            fs::set_permissions(&object, fs::Permissions::from_mode(0o666)).unwrap();
            let mut next = temp(&store.tmp).unwrap();
            next.file.write_all(b"bytes").unwrap();
            let error = store.install(next, &hash, false).unwrap_err();
            assert!(error.contains("writable by other users"), "{error}");
        }

        #[test]
        fn mutant_dropping_store_owner_check_accepts_foreign_owner() {
            assert!(store_owner_mode_safe(100, 0o700, 100));
            assert!(!store_owner_mode_safe(101, 0o700, 100));
            assert!(!store_owner_mode_safe(100, 0o720, 100));
            assert!(!store_owner_mode_safe(100, 0o702, 100));
        }

        #[test]
        fn mutant_accepting_group_writable_store_directory_is_refused() {
            let fixture = Fixture::new();
            let path = fixture.0.join("unsafe");
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o770)).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            match private_dir(&parent, "unsafe", format_args!("{}", path.display())) {
                Err(error) => assert_eq!(error, "writable"),
                Ok(_) => panic!("writable store directory was accepted"),
            }
        }

        #[test]
        fn overlapping_roots_are_detected_even_with_an_intervening_name() {
            let fixture = Fixture::new();
            let store = fixture.0.join(".stoop");
            let error = declarations(
                &["a".into(), "a-foo".into(), "a/b".into()],
                None,
                &fixture.0,
                &fixture.0,
                &[store.as_path()],
            )
            .unwrap_err();
            assert_eq!(error, "--restore a/b: overlaps a");
        }

        #[test]
        fn mutant_dropping_reverse_store_check_accepts_a_containing_root() {
            let fixture = Fixture::new();
            let default_store = fixture.0.join("store");
            let nested_store = fixture.0.join("out/cache");
            for (store, outputs) in [
                (&nested_store, &default_store),
                (&default_store, &nested_store),
            ] {
                let error = declarations(
                    &["out".into()],
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[store.as_path(), outputs.as_path()],
                )
                .unwrap_err();
                assert_eq!(error, "--restore out: contains the stoop store");
                let error = declarations(
                    &["out/cache/item".into()],
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[store.as_path(), outputs.as_path()],
                )
                .unwrap_err();
                assert_eq!(error, "--restore out/cache/item: is inside the stoop store");
            }
        }

        #[test]
        fn mutant_dropping_absence_check_accepts_an_existing_root() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("out")).unwrap();
            match prepare(&fixture.0, &["out".into()]) {
                Err(error) => assert_eq!(
                    error,
                    PrepareError::Refusal("out existed before the run".into())
                ),
                Ok(_) => panic!("the existing root was accepted"),
            }
        }

        #[test]
        fn mutant_unreadable_outputs_reported_as_changed() {
            for directory in [false, true] {
                let fixture = Fixture::new();
                let prepared = fixture.prepared();
                fs::create_dir(fixture.0.join("out")).unwrap();
                let path = fixture.0.join("out/a");
                if directory {
                    fs::create_dir(&path).unwrap();
                } else {
                    fs::write(&path, "x").unwrap();
                }
                fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
                let result = walk(&fixture.0, &prepared, &fixture.trace(), None, None);
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                match result {
                    Err(error) => {
                        assert!(error.starts_with("out/a could not be read: "), "{error}")
                    }
                    Ok(_) => panic!("the unreadable output was accepted"),
                }
            }
        }

        #[test]
        fn mutant_following_links_accepts_an_external_target() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            std::os::unix::fs::symlink("/etc", fixture.0.join("out/link")).unwrap();
            match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                Err(error) => assert_eq!(error, "out/link is a link that leaves out"),
                Ok(_) => panic!("the external link was accepted"),
            }
        }

        #[test]
        fn mutant_dropping_reserved_name_check_accepts_nested_git() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir_all(fixture.0.join("out/vendor/.git")).unwrap();
            match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                Err(error) => assert_eq!(error, "out/vendor/.git is a reserved name"),
                Ok(_) => panic!("the reserved name was accepted"),
            }
        }

        #[test]
        fn invalid_utf8_capture_guard_is_after_the_recorders_stronger_refusal() {
            let fixture = Fixture::new();
            let parent = File::open(&fixture.0).unwrap();
            let invalid = OsString::from_vec(vec![b'n', 0xff]);
            let mut count = 0;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: true,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
                buffer: &mut [0; 64 * 1024],
            };
            let error = walker
                .visit(&parent, &invalid, "out/n�".into())
                .unwrap_err();
            assert!(error.ends_with("is not valid UTF-8"), "{error}");
        }

        #[test]
        fn mutant_skipping_recorded_id_comparison_refuses_changed_file() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), "new").unwrap();
            let mut proof = Fixture::proof();
            proof.outputs.push(crate::input::Input {
                path: "out/a".into(),
                id: format!("f:{}", blake3::hash(b"old").to_hex()),
                oid: None,
                oid_basis: None,
            });
            let error = match capture_impl(Capture {
                root: &fixture.0,
                proof_store: &fixture.0.join(".stoop"),
                outputs: &fixture.0.join(".stoop/outputs"),
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            }) {
                Err(error) => error,
                Ok(_) => panic!("changed file was captured"),
            };
            assert_eq!(error, "out/a changed while stoop stored it");
        }

        #[test]
        fn mutant_skipping_ignored_snapshot_comparison_refuses_changed_file() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), "old").unwrap();
            let trace = fixture.trace();
            let first = walk(&fixture.0, &prepared, &trace, None, None).unwrap();
            let expected = first
                .iter()
                .flat_map(|root| &root.entries)
                .map(|entry| (entry.path.clone(), entry.clone()))
                .collect();
            fs::write(fixture.0.join("out/a"), "new").unwrap();
            let error = match walk(&fixture.0, &prepared, &trace, Some(&expected), None) {
                Err(error) => error,
                Ok(_) => panic!("changed ignored file was captured"),
            };
            assert_eq!(error, "out/a changed while stoop stored it");
        }

        #[test]
        fn entry_and_manifest_limits_fail_at_the_boundaries() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            let mut count = MAX_ENTRIES;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: true,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
                buffer: &mut [0; 64 * 1024],
            };
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("out holds more than 262144 entries".into())
            );
            fs::write(fixture.0.join("out/a"), "").unwrap();
            fs::write(fixture.0.join("out/b"), "").unwrap();
            let directory = File::open(fixture.0.join("out")).unwrap();
            assert_eq!(
                names(&directory, 1, &mut budget).unwrap_err().kind(),
                io::ErrorKind::FileTooLarge
            );
            let manifest = Manifest {
                format: "stoop.outputs/1",
                key: "k",
                core: "p-test".into(),
                roots: vec![Root {
                    root: "out".into(),
                    ancestors: vec![],
                    entries: vec![],
                }],
            };
            assert_eq!(
                write_manifest(Vec::new(), &manifest, "out", 8),
                Err("out's manifest exceeds 67108864 bytes".into())
            );
        }

        #[test]
        fn mutant_unbounded_walk_retains_many_long_names_before_manifest_limit() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            let root = fixture.0.join("out");
            fs::create_dir(&root).unwrap();
            for index in 0..80 {
                fs::write(root.join(format!("{index:03}{}", "x".repeat(180))), "").unwrap();
            }
            let proof = Fixture::proof();
            let outputs = fixture.0.join(".stoop/outputs");
            let result = capture_with_limit(
                Capture {
                    root: &fixture.0,
                    proof_store: &fixture.0.join(".stoop"),
                    outputs: &outputs,
                    explicit: false,
                    implicit_proof: true,
                    key: "k",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                },
                8192,
            );
            match result {
                Err(error) => assert_eq!(error, "out's manifest exceeds 67108864 bytes"),
                Ok(_) => panic!("an over-budget walk was captured"),
            }
            assert!(
                !outputs.exists(),
                "capture must refuse before opening the store"
            );
        }

        #[test]
        fn mutant_removing_or_changing_new_directory_after_hostile_umask() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::strict_umask_helper",
                    "--ignored",
                ])
                .env("STOOP_TEST_STRICT_UMASK_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        #[ignore = "run in an isolated child process"]
        fn strict_umask_helper() {
            assert_eq!(
                std::env::var("STOOP_TEST_STRICT_UMASK_CHILD").as_deref(),
                Ok("1")
            );
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), b"hi").unwrap();
            let proof = Fixture::proof();
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let sentinel = fixture.0.join("sentinel");
            fs::write(&sentinel, "untouched").unwrap();
            fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o640)).unwrap();
            for mask in [0o777, 0o100] {
                // SAFETY: this runs in a separate test process with no other test threads.
                let old = unsafe { libc::umask(mask) };
                let result = capture_impl(Capture {
                    root: &fixture.0,
                    proof_store: &store,
                    outputs: &outputs,
                    explicit: false,
                    implicit_proof: true,
                    key: "k",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                });
                // SAFETY: restore this process's own umask after capture.
                unsafe {
                    libc::umask(old);
                }
                match result {
                    Err(error) => {
                        assert!(error.contains("umask removed owner permissions"), "{error}");
                        assert!(
                            error.contains(&format!(
                                "an empty directory was left at {}",
                                store.display()
                            )),
                            "{error}"
                        );
                    }
                    Ok(_) => panic!("hostile umask unexpectedly allowed capture"),
                }
                assert_eq!(
                    u64::from(fs::metadata(&store).unwrap().mode() & 0o777),
                    0o700u64 & !u64::from(mask)
                );
                fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
                fs::remove_dir(&store).unwrap();
            }
            assert_eq!(fs::metadata(&sentinel).unwrap().mode() & 0o777, 0o640);
        }

        #[test]
        fn manifest_is_bound_to_the_proof_and_the_store_is_private() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), b"hi").unwrap();
            let mut proof = Fixture::proof();
            proof.outputs.push(crate::input::Input {
                path: "out/a".into(),
                id: format!("f:{}", blake3::hash(b"hi").to_hex()),
                oid: None,
                oid_basis: None,
            });
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            assert_eq!((captured.restore.entries, captured.restore.bytes), (2, 2));
            let manifest_hash = captured.restore.manifest.strip_prefix("m-").unwrap();
            let manifest = outputs
                .join("v1/manifests")
                .join(&manifest_hash[..2])
                .join(format!("{}.json", &manifest_hash[2..]));
            let raw = fs::read(&manifest).unwrap();
            assert_eq!(blake3::hash(&raw).to_hex().as_str(), manifest_hash);
            let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(value["core"], proof.core());
            let object_hash = blake3::hash(b"hi").to_hex().to_string();
            let object = outputs
                .join("v1/objects")
                .join(&object_hash[..2])
                .join(&object_hash[2..]);
            assert_eq!(fs::read(&object).unwrap(), b"hi");
            for path in [&outputs, &outputs.join("v1"), &manifest, &object] {
                assert_eq!(
                    fs::metadata(path).unwrap().mode() & 0o077,
                    0,
                    "{}",
                    path.display()
                );
            }
        }

        #[test]
        fn output_store_owner_and_unwritable_path_refuse_capture() {
            let fixture = Fixture::new();
            let first = fixture.0.join("first");
            let second = fixture.0.join("second");
            let outputs = fixture.0.join("shared");
            let store = Store::open(&fixture.0, &first, &outputs, true, None).unwrap();
            drop(store);
            match Store::open(&fixture.0, &second, &outputs, true, None) {
                Err(error) => assert_eq!(error, "the outputs store belongs to another proof store"),
                Ok(_) => panic!("the other store was accepted"),
            }
            let blocked = fixture.0.join("file");
            fs::write(&blocked, "file").unwrap();
            match Store::open(&fixture.0, &first, &blocked.join("nested"), true, None) {
                Err(error) => assert!(error.starts_with("could not write the outputs store:")),
                Ok(_) => panic!("the file was accepted as a directory"),
            }
        }
    }
}

#[cfg(unix)]
pub fn capture(spec: Capture<'_>) -> Result<Captured, String> {
    unix::capture_impl(spec)
}

#[cfg(all(test, unix))]
mod derive_tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-derive-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
        fn make(&self, name: &str, body: Option<&str>) {
            let path = self.0.join(name);
            match body {
                Some(body) => {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(path, body).unwrap();
                }
                None => fs::create_dir_all(path).unwrap(),
            }
        }
        /// What the run did to `name`: it made it (`created`) or changed what was there.
        fn wrote(&self, trace: &mut Trace, name: &str, created: bool) {
            let path = self.0.join(name);
            trace.written.insert(path.clone());
            trace.keys.insert(path, name.to_owned());
            trace.priors.insert(
                name.to_owned(),
                if created { "a" } else { "f:before" }.to_owned(),
            );
        }
        fn made_dir(&self, trace: &mut Trace, name: &str) {
            self.wrote(trace, name, true);
            trace.created_dirs.push(self.0.join(name));
        }
        fn roots(&self, trace: &Trace, stores: &[&Path]) -> Result<Vec<String>, String> {
            let ignore = crate::ignore::Ignore::new(&["skipped".to_owned()], None, &[]);
            derive(&self.0, trace, stores, &ignore)
                .map(|prepared| prepared.into_iter().map(|item| item.root).collect())
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_made_directory_is_one_root_and_a_made_file_in_an_old_directory_is_its_own() {
        let tree = Tree::new();
        tree.make("old", None);
        tree.make("old/changed.txt", Some("after"));
        tree.make("old/new.txt", Some("new"));
        tree.make("out/sub/a", Some("a"));
        tree.make("out/b", Some("b"));
        let mut trace = Trace::default();
        tree.made_dir(&mut trace, "out");
        tree.made_dir(&mut trace, "out/sub");
        tree.wrote(&mut trace, "out/sub/a", true);
        tree.wrote(&mut trace, "out/b", true);
        tree.wrote(&mut trace, "old/new.txt", true);
        tree.wrote(&mut trace, "old/changed.txt", false);
        // Made, then removed again before the run ended.
        tree.wrote(&mut trace, "gone", true);
        assert_eq!(tree.roots(&trace, &[]).unwrap(), ["old/new.txt", "out"]);
    }

    #[test]
    fn only_changing_what_was_there_chooses_nothing() {
        let tree = Tree::new();
        tree.make("config.json", Some("after"));
        let mut trace = Trace::default();
        tree.wrote(&mut trace, "config.json", false);
        assert_eq!(tree.roots(&trace, &[]).unwrap(), Vec::<String>::new());
        // Control: made rather than changed, the same file is the root.
        tree.wrote(&mut trace, "config.json", true);
        assert_eq!(tree.roots(&trace, &[]).unwrap(), ["config.json"]);
    }

    #[test]
    fn what_cannot_be_a_root_is_left_out_and_the_rest_is_kept() {
        let tree = Tree::new();
        tree.make("kept/a", Some("a"));
        tree.make(".git/objects/x", Some("x"));
        tree.make(".stoop/proofs/p", Some("p"));
        tree.make(".stoopignore", Some("x"));
        tree.make(".stoop.toml", Some("x"));
        tree.make("skipped/a", Some("a"));
        tree.make("store/outputs/o", Some("o"));
        tree.make("target", Some("real"));
        std::os::unix::fs::symlink("target", tree.0.join("link")).unwrap();
        let mut trace = Trace::default();
        tree.made_dir(&mut trace, "kept");
        tree.made_dir(&mut trace, ".git");
        tree.made_dir(&mut trace, ".stoop");
        tree.made_dir(&mut trace, "skipped");
        tree.made_dir(&mut trace, "store");
        for name in [".stoopignore", ".stoop.toml", "link", "target"] {
            tree.wrote(&mut trace, name, true);
        }
        let store = tree.0.join("store/outputs");
        assert_eq!(
            tree.roots(&trace, &[store.as_path()]).unwrap(),
            ["kept", "target"]
        );
        // Control: without the exclusions each one is a root, so each was left out for its reason.
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let all: Vec<String> = derive(&tree.0, &trace, &[], &ignore)
            .unwrap()
            .into_iter()
            .map(|item| item.root)
            .collect();
        assert_eq!(all, ["kept", "skipped", "store", "target"]);
    }

    #[test]
    fn roots_are_sorted_and_none_is_inside_another() {
        let tree = Tree::new();
        tree.make("b/x", Some("x"));
        tree.make("a/deep/er/x", Some("x"));
        tree.make("a-b", Some("x"));
        let mut trace = Trace::default();
        for dir in ["b", "a", "a/deep", "a/deep/er"] {
            tree.made_dir(&mut trace, dir);
        }
        tree.wrote(&mut trace, "a/deep/er/x", true);
        tree.wrote(&mut trace, "a-b", true);
        let roots = tree.roots(&trace, &[]).unwrap();
        assert_eq!(roots, ["a", "a-b", "b"]);
        // Whatever it chooses is a valid declaration, so capture takes it as it takes a flag.
        let stores: [&Path; 0] = [];
        assert_eq!(
            declarations(&roots, None, &tree.0, &tree.0, &stores).unwrap(),
            roots
        );
    }

    #[test]
    fn more_separate_outputs_than_the_limit_choose_nothing() {
        let tree = Tree::new();
        let mut trace = Trace::default();
        for index in 0..=MAX_DERIVED_ROOTS {
            let name = format!("f{index:03}");
            tree.make(&name, Some("x"));
            tree.wrote(&mut trace, &name, true);
        }
        let error = tree.roots(&trace, &[]).unwrap_err();
        assert!(error.contains("257 separate outputs"), "{error}");
        // Control: one fewer is within the limit.
        let mut fewer = Trace::default();
        for index in 0..MAX_DERIVED_ROOTS {
            tree.wrote(&mut fewer, &format!("f{index:03}"), true);
        }
        assert_eq!(tree.roots(&fewer, &[]).unwrap().len(), MAX_DERIVED_ROOTS);
    }

    #[test]
    fn outputs_over_the_byte_limit_choose_nothing_and_cost_no_reading() {
        let tree = Tree::new();
        // Ten bytes in two files, one of them in a directory the run made.
        tree.make("out/a", Some("aaaaa"));
        tree.make("loose", Some("bbbbb"));
        let mut trace = Trace::default();
        tree.made_dir(&mut trace, "out");
        tree.wrote(&mut trace, "out/a", true);
        tree.wrote(&mut trace, "loose", true);
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let within = |limit| derive_within(&tree.0, &trace, &[], &ignore, limit);
        let error = within(9).unwrap_err();
        assert!(
            error.contains("outputs, the most stoop captures on its own"),
            "{error}"
        );
        // Control: exactly at the limit is kept, so the limit is a count of bytes, not a hunch.
        assert_eq!(within(10).unwrap().len(), 2);
        // The walk reads sizes: a file the process could not open still counts.
        use std::os::unix::fs::PermissionsExt;
        let secret = tree.0.join("out/a");
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o000)).unwrap();
        assert!(within(9).is_err());
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o644)).unwrap();
    }

    #[test]
    fn the_default_limit_matches_the_action_bundle_limit() {
        // The Action refuses to save a bundle over this many bytes (`bundleBytes` in
        // action/src/lib/outputs-publish.js), so default capture stops where saving stops.
        assert_eq!(MAX_DERIVED_BYTES, 512 * 1024 * 1024);
        let source = include_str!("../action/src/lib/outputs-publish.js");
        assert!(
            source.contains("bundleBytes: 512 * MIB"),
            "the action limit moved"
        );
    }
}
/// The log as an object in the outputs store: stored, read, kept by the proofs that name it,
/// listed and exported as a bundle of one, and fetched through a relay.
#[cfg(all(test, unix))]
mod log_store_tests {
    use super::*;
    use crate::log::{Body, LogRef, Recorder, Stream};
    use std::io::Write;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Dir(PathBuf);
    impl Dir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-log-store-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(std::fs::canonicalize(path).unwrap())
        }
        fn store(&self) -> (PathBuf, PathBuf) {
            let proof_store = self.0.join(".stoop");
            let outputs = proof_store.join("outputs");
            (proof_store, outputs)
        }
        fn object(&self, reference: &LogRef) -> PathBuf {
            let object = reference.object.as_ref().unwrap();
            self.0
                .join(".stoop/outputs/v1/objects")
                .join(&object[..2])
                .join(&object[2..])
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn spec<'a>(root: &'a Path, proof_store: &'a Path, outputs: &'a Path) -> LogStore<'a> {
        LogStore {
            root,
            proof_store,
            outputs,
            explicit: false,
            implicit_proof: true,
        }
    }

    fn body(text: &str) -> Body {
        let mut recorder = Recorder::new(1 << 20, 3 << 20);
        recorder.push(Stream::Out, text.as_bytes());
        recorder.push(Stream::Err, b"a warning\n");
        recorder.finish().body
    }

    fn proof_with(log: Option<LogRef>) -> Proof {
        let mut proof: Proof =
            serde_json::from_str(r#"{"created":1,"argv":[],"env":{},"inputs":[]}"#).unwrap();
        proof.log = log;
        proof
    }

    #[test]
    fn packing_writes_only_the_named_bundles_smallest_first_within_the_budget() {
        use std::collections::BTreeSet;
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let long: String = (0..3000)
            .map(|n| format!("line {n} {}\n", n * 7919 % 10007))
            .collect();
        let small = store_log(&spec, 7, &body("small\n")).unwrap();
        let large = store_log(&spec, 8, &body(&long)).unwrap();
        let unnamed = store_log(&spec, 9, &body("not named\n")).unwrap();
        let (small, large, unnamed) = (
            small.reference.clone(),
            large.reference.clone(),
            unnamed.reference.clone(),
        );
        assert!(large.size > small.size);
        let store = crate::proof::Store::new(proof_store.clone());
        for (key, log) in [("a", &small), ("b", &large), ("c", &unnamed)] {
            store.save(key, proof_with(Some(log.clone()))).unwrap();
        }
        // The proofs of the unnamed log are not part of the payload, and one name is not in the
        // store at all.
        let missing = "f".repeat(64);
        let names: BTreeSet<String> = [
            small.content().unwrap(),
            large.content().unwrap(),
            missing.clone(),
        ]
        .into_iter()
        .collect();

        let all = dir.0.join("all");
        let packed = pack_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            &names,
            &all,
            u64::MAX,
        )
        .unwrap();
        assert_eq!((packed.bundles, packed.left_out), (2, 1));
        let listed: Vec<String> = std::fs::read_dir(all.join("bundles"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(listed.contains(&small.content().unwrap()));
        assert!(listed.contains(&large.content().unwrap()));
        assert!(
            !listed.contains(&unnamed.content().unwrap()),
            "an unnamed bundle travelled"
        );
        assert_eq!(packed.bytes, tree_bytes(&all.join("bundles")).unwrap());
        let object = small.object.as_ref().unwrap();
        assert_eq!(
            std::fs::read(
                all.join("bundles")
                    .join(small.content().unwrap())
                    .join("objects")
                    .join(&object[..2])
                    .join(&object[2..])
            )
            .unwrap(),
            std::fs::read(dir.object(&small)).unwrap()
        );

        // A budget that holds the small bundle and not the large one keeps the small one.
        let small_bytes = tree_bytes(&all.join("bundles").join(small.content().unwrap())).unwrap();
        let tight = dir.0.join("tight");
        let packed = pack_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            &names,
            &tight,
            small_bytes,
        )
        .unwrap();
        assert_eq!((packed.bundles, packed.left_out), (1, 2));
        assert!(tight
            .join("bundles")
            .join(small.content().unwrap())
            .is_dir());
        assert!(!tight
            .join("bundles")
            .join(large.content().unwrap())
            .exists());

        // The outputs belong to the proof store they were recorded with. A packed copy of it is
        // another store, and nothing is read through it.
        let copy = dir.0.join("copy");
        std::fs::create_dir_all(copy.join("proofs")).unwrap();
        let refused = pack_bundles(
            &dir.0,
            &copy,
            &outputs,
            false,
            &names,
            &dir.0.join("none"),
            u64::MAX,
        )
        .unwrap_err();
        assert!(refused.contains("another proof store"), "{refused}");
    }

    #[test]
    fn pack_selected_bundles_packs_log_and_outputs_and_rejects_missing_or_over_budget() {
        use std::os::unix::fs::DirBuilderExt;

        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let prepared = prepare(&dir.0, &["out.txt".to_owned()]).unwrap();
        let file = dir.0.join("out.txt");
        std::fs::write(&file, b"hello outputs\n").unwrap();
        let mut trace = Trace::default();
        trace.written.insert(file.clone());
        trace.keys.insert(file, "out.txt".to_owned());
        let stored_log = store_log(&spec, 7, &body("built 12 crates\n")).unwrap();
        let mut selected = proof_with(Some(stored_log.reference.clone()));
        drop(stored_log);
        let captured = capture(Capture {
            root: &dir.0,
            proof_store: &proof_store,
            outputs: &outputs,
            explicit: false,
            implicit_proof: true,
            key: "build",
            proof: &selected,
            prepared: &prepared,
            trace: &trace,
        })
        .unwrap();
        selected.restore = Some(captured.restore.clone());
        drop(captured);
        let store = crate::proof::Store::new(proof_store.clone());
        store.save("build", selected.clone()).unwrap();
        // Unrelated invalid proof file must not prevent selected bundle packing.
        std::fs::write(proof_store.join("proofs/corrupt.json"), b"{").unwrap();

        let into = dir.0.join("selected-out");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&into)
            .unwrap();
        let packed = pack_selected_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            ("build", &selected),
            &into,
            u64::MAX,
        )
        .unwrap();
        assert_eq!((packed.bundles, packed.left_out), (2, 0));
        let out_content = selected
            .restore
            .as_ref()
            .unwrap()
            .content
            .as_deref()
            .unwrap()
            .strip_prefix("o-")
            .unwrap();
        let log_content = selected.log.as_ref().unwrap().content().unwrap();
        assert!(into.join("bundles").join(out_content).is_dir());
        assert!(into.join("bundles").join(log_content).is_dir());

        // Over budget fails cleanly and cleans up the partial directory.
        let tight = dir.0.join("selected-tight");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tight)
            .unwrap();
        let err = pack_selected_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            ("build", &selected),
            &tight,
            1,
        )
        .unwrap_err();
        assert!(err.contains("budget"), "{err}");

        // Missing log object fails.
        let log_file = dir.object(selected.log.as_ref().unwrap());
        let saved_log_bytes = std::fs::read(&log_file).unwrap();
        std::fs::remove_file(&log_file).unwrap();
        let missing_log = dir.0.join("selected-missing-log");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&missing_log)
            .unwrap();
        assert!(pack_selected_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            ("build", &selected),
            &missing_log,
            u64::MAX,
        )
        .is_err());
        std::fs::write(&log_file, saved_log_bytes).unwrap();

        // Missing manifest fails.
        let manifest_hash = selected
            .restore
            .as_ref()
            .unwrap()
            .manifest
            .strip_prefix("m-")
            .unwrap();
        let manifest_file = outputs
            .join("v1/manifests")
            .join(&manifest_hash[..2])
            .join(format!("{}.json", &manifest_hash[2..]));
        std::fs::remove_file(&manifest_file).unwrap();
        let missing_manifest = dir.0.join("selected-missing-manifest");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&missing_manifest)
            .unwrap();
        assert!(pack_selected_bundles(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            ("build", &selected),
            &missing_manifest,
            u64::MAX,
        )
        .is_err());
    }

    #[test]
    fn a_log_is_stored_as_an_object_named_by_its_stored_bytes_and_read_back() {
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let original = body("built 12 crates\n");
        let stored = store_log(&spec, 7, &original).unwrap();
        let reference = stored.reference.clone();
        reference.validate().unwrap();
        assert_eq!(reference.created, 7);
        let file = dir.object(&reference);
        let bytes = std::fs::read(&file).unwrap();
        assert_eq!(
            blake3::hash(&bytes).to_hex().as_str(),
            reference.object.as_deref().unwrap()
        );
        assert_eq!(bytes.len() as u64, reference.size);
        drop(stored);
        assert_eq!(read_log(&spec, &reference).unwrap(), original);

        // The control: a log that is not there is missing, not empty and not an error.
        std::fs::remove_file(&file).unwrap();
        let missing = read_log(&spec, &reference).unwrap_err();
        assert_eq!(
            missing,
            LogError::Missing("the log is not in the outputs store".into())
        );
    }

    #[test]
    fn a_log_that_is_not_what_the_proof_names_is_refused_not_replayed() {
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let stored = store_log(&spec, 7, &body("one\n")).unwrap();
        let reference = stored.reference.clone();
        drop(stored);
        let file = dir.object(&reference);
        let good = std::fs::read(&file).unwrap();

        std::fs::write(&file, b"something else entirely").unwrap();
        let error = read_log(&spec, &reference).unwrap_err();
        assert!(
            matches!(&error, LogError::Refused(message) if message.contains("does not match its digest")),
            "{error}"
        );
        // The control: the same bytes put back are read again.
        std::fs::write(&file, &good).unwrap();
        assert!(read_log(&spec, &reference).is_ok());

        // A proof whose totals say something else than the stored log is refused as well.
        let mut lying = reference.clone();
        lying.bytes += 1;
        assert!(matches!(
            read_log(&spec, &lying),
            Err(LogError::Refused(message)) if message.contains("totals")
        ));
    }

    #[test]
    fn a_log_of_nothing_needs_no_object_and_no_store() {
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let stored = store_log(&spec, 7, &Body::default()).unwrap();
        assert_eq!(stored.reference, LogRef::empty(7));
        assert!(!outputs.exists(), "nothing may be created for an empty log");
        assert_eq!(read_log(&spec, &stored.reference).unwrap(), Body::default());
    }

    #[test]
    fn a_log_a_proof_names_survives_pruning_is_listed_and_exported_and_an_orphan_goes() {
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let stored = store_log(&spec, 7, &body("kept\n")).unwrap();
        let reference = stored.reference.clone();
        let kept = dir.object(&reference);
        let other = store_log(&spec, 8, &body("orphaned\n")).unwrap();
        let orphan_reference = other.reference.clone();
        let orphan = dir.object(&orphan_reference);
        drop((stored, other));
        crate::proof::Store::new(proof_store.clone())
            .save("k", proof_with(Some(reference.clone())))
            .unwrap();

        // Only the log a proof names is a bundle, and it is one object named apart from outputs.
        let listed = list_bundles(&dir.0, &proof_store, &outputs, false).unwrap();
        assert_eq!(
            listed,
            vec![Bundle {
                content: reference.content().unwrap(),
                objects: 1,
                bytes: reference.size,
            }]
        );
        let into = dir.0.join("export");
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&into)
                .unwrap();
        }
        let exported = export_bundle(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            &reference.content().unwrap(),
            &into,
        )
        .unwrap();
        assert_eq!(exported.objects, 1);
        let object = reference.object.as_ref().unwrap();
        assert_eq!(
            std::fs::read(into.join("objects").join(&object[..2]).join(&object[2..])).unwrap(),
            std::fs::read(&kept).unwrap()
        );
        // The orphan is not offered.
        let into = dir.0.join("export-orphan");
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&into)
                .unwrap();
        }
        assert!(export_bundle(
            &dir.0,
            &proof_store,
            &outputs,
            false,
            &crate::log::object_content(orphan_reference.object.as_ref().unwrap()),
            &into
        )
        .is_err());

        let pruned = prune(&dir.0, &proof_store, &outputs, false, 0).unwrap();
        assert_eq!((pruned.manifests, pruned.objects), (0, 1));
        assert!(kept.exists());
        assert!(!orphan.exists());

        // The control: once no proof names it, the same log goes.
        crate::proof::Store::new(proof_store.clone())
            .save("k", proof_with(None))
            .unwrap();
        let pruned = prune(&dir.0, &proof_store, &outputs, false, 0).unwrap();
        assert_eq!(pruned.objects, 1);
        assert!(!kept.exists());
        assert!(list_bundles(&dir.0, &proof_store, &outputs, false)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_log_a_proof_file_names_wrongly_makes_the_file_invalid_before_anything_is_deleted() {
        let dir = Dir::new();
        let (proof_store, outputs) = dir.store();
        let spec = spec(&dir.0, &proof_store, &outputs);
        let stored = store_log(&spec, 7, &body("kept\n")).unwrap();
        let reference = stored.reference.clone();
        drop(stored);
        let mut bad = reference.clone();
        bad.object = Some("not a digest".into());
        crate::proof::Store::new(proof_store.clone())
            .save("k", proof_with(Some(bad)))
            .unwrap();
        assert!(prune(&dir.0, &proof_store, &outputs, false, 0).is_err());
        assert!(dir.object(&reference).exists());
    }

    /// A relay that answers one fetch with `reply`, after `serve` has put what it likes into the
    /// directory it was asked to fill.
    fn relay(
        dir: &Path,
        serve: impl FnOnce(&Path) + Send + 'static,
        reply: &'static str,
    ) -> crate::outputs_relay::Client {
        let socket = dir.join("relay.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request: serde_json::Value = crate::pass::read_frame(&mut stream).unwrap();
            let into = PathBuf::from(request["into"].as_str().unwrap());
            std::fs::create_dir_all(&into).unwrap();
            serve(&into);
            let bytes = reply.as_bytes();
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(bytes).unwrap();
        });
        crate::outputs_relay::Client::for_test(socket)
    }

    fn put_object(into: &Path, object: &str, bytes: &[u8]) {
        let shard = into.join("objects").join(&object[..2]);
        std::fs::create_dir_all(&shard).unwrap();
        std::fs::write(shard.join(&object[2..]), bytes).unwrap();
    }

    #[test]
    fn a_log_comes_through_the_relay_and_only_if_it_is_the_one_the_proof_names() {
        // The cache side: a store that holds the log.
        let cache = Dir::new();
        let (cache_proof, cache_outputs) = cache.store();
        let cache_spec = spec(&cache.0, &cache_proof, &cache_outputs);
        let stored = store_log(&cache_spec, 7, &body("from the cache\n")).unwrap();
        let reference = stored.reference.clone();
        drop(stored);
        let object = reference.object.clone().unwrap();
        let bytes = std::fs::read(cache.object(&reference)).unwrap();

        let fetch = |reply: &'static str, serve: Box<dyn FnOnce(&Path) + Send>| {
            let job = Dir::new();
            let (proof_store, outputs) = job.store();
            let client = relay(&job.0, serve, reply);
            let spec = spec(&job.0, &proof_store, &outputs);
            let result = fetch_log(&spec, &reference, &client, None);
            let read = result.as_ref().ok().map(|()| read_log(&spec, &reference));
            (result, read)
        };

        let (served, read) = {
            let object = object.clone();
            let bytes = bytes.clone();
            fetch(
                r#"{"status":"hit"}"#,
                Box::new(move |into| put_object(into, &object, &bytes)),
            )
        };
        assert_eq!(served, Ok(()));
        assert_eq!(read.unwrap().unwrap(), body("from the cache\n"));

        let (missed, _) = fetch(r#"{"status":"miss"}"#, Box::new(|_| {}));
        assert_eq!(
            missed,
            Err(LogError::Missing("the log is not in the cache".into()))
        );

        let (failed, _) = fetch(
            r#"{"status":"error","kind":"unavailable","message":"cache is down"}"#,
            Box::new(|_| {}),
        );
        assert!(
            matches!(&failed, Err(LogError::Unavailable(message))
            if message.starts_with("the outputs relay failed:") && message.contains("cache is down")),
            "{failed:?}"
        );

        // A hit that holds other bytes than the digest names installs nothing.
        let (forged, _) = {
            let object = object.clone();
            fetch(
                r#"{"status":"hit"}"#,
                Box::new(move |into| put_object(into, &object, b"forged")),
            )
        };
        assert!(
            matches!(&forged, Err(LogError::Refused(message))
            if message.starts_with("the cached log was refused:")),
            "{forged:?}"
        );

        // A hit with nothing in it is refused too.
        let (empty, _) = fetch(r#"{"status":"hit"}"#, Box::new(|_| {}));
        assert!(matches!(empty, Err(LogError::Refused(_))));
    }
}

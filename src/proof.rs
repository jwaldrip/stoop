//! Proofs: the inputs a command read the last time it passed.

use crate::input::Input;
use crate::trace::Provenance;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static REFUSAL_SERIAL: AtomicU64 = AtomicU64::new(0);

/// Proofs kept per key, newest first. Several are kept so that switching
/// between branches does not evict the proof the other branch still matches.
pub(crate) const MAX_PROOFS: usize = 8;

use crate::trace::version::PROOF_VERSION;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Proof {
    pub created: u64,
    /// Milliseconds the command ran for when this proof was recorded, under the tracer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    pub argv: Vec<String>,
    /// Working directory relative to the selected root. Missing on old proofs.
    #[serde(default)]
    pub cwd: Option<String>,
    /// Repository identity when proofs can share a store across roots.
    #[serde(default)]
    pub scope: Option<String>,
    /// Verifiable identity of a shell step, without its transient script path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) shell_identity: Option<crate::stepkey::ShellIdentity>,
    /// The operating system, architecture and tracer that made the observation.
    #[serde(default)]
    pub provenance: Option<Provenance>,
    /// Hashes of the effective environment captured for the run.
    pub env: BTreeMap<String, String>,
    /// The recorded relevance decision and its evidence for newly added names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) env_relevance: Option<crate::env_relevance::EnvRelevance>,
    pub inputs: Vec<Input>,
    /// Files the run produced inside the repository. A skip needs them still in
    /// place, because skipping does not run the command that makes them.
    #[serde(default)]
    pub outputs: Vec<Input>,
    /// Repository paths written by the run that were absent when it finished.
    #[serde(default)]
    pub removed: Vec<String>,
    /// Effective ignore patterns, or None for proofs recorded before planning.
    #[serde(default)]
    pub ignore: Option<Vec<String>>,
    /// Whether the run accepted network access. Missing on proofs made before option identity.
    #[serde(default)]
    pub allow_network: Option<bool>,
    /// Hash of the observed roots and overlay policy, absent for syscall tracers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub view: Option<String>,
    /// State of each written path before the run, or None for older proofs.
    #[serde(default)]
    pub priors: Option<Vec<Input>>,
    /// Reasons this proof cannot be replayed by the planner.
    #[serde(default)]
    pub unplannable: Vec<String>,
    /// External state the user vouched for with `--probe`: command text to the hash
    /// of its output when the run happened. A skip needs every probe to match again.
    #[serde(default)]
    pub probes: BTreeMap<String, String>,
    /// Environment names the volatility policy left out of `env`: bookkeeping that changes on every
    /// run, excluded by the curated table or by what was learned. A name is never in both lists.
    #[serde(default)]
    pub env_excluded: Vec<String>,
    /// Excluded names learned by the recorder. Missing on proofs without cause evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_learned: Option<Vec<String>>,
    /// Captured output metadata, absent from proofs made without capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore: Option<crate::outputs::Restore>,
}

impl Proof {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn shared_bytes(&self, argv: &[std::ffi::OsString]) -> Vec<u8> {
        #[derive(Serialize)]
        struct SharedProof<'a> {
            v: u32,
            proof: &'a Proof,
            #[serde(skip_serializing_if = "Option::is_none")]
            encoded_argv: Option<Vec<String>>,
        }
        let encoded_argv = (self.shell_identity.is_none()
            && argv.iter().any(|arg| arg.to_str().is_none()))
        .then(|| {
            argv.iter()
                .map(|arg| crate::pass::encode_chunk(arg.as_encoded_bytes()))
                .collect()
        });
        serde_json::to_vec(&SharedProof {
            v: PROOF_VERSION,
            proof: self,
            encoded_argv,
        })
        .expect("proof serializes")
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn from_shared(bytes: &[u8]) -> Option<(Self, Option<Vec<String>>)> {
        #[derive(Deserialize)]
        struct SharedProof {
            v: u32,
            proof: Proof,
            #[serde(default)]
            encoded_argv: Option<Vec<String>>,
        }
        let shared: SharedProof = serde_json::from_slice(bytes).ok()?;
        (shared.v == PROOF_VERSION).then_some((shared.proof, shared.encoded_argv))
    }

    /// C1 signature: proof format version, key, and the recorded code path.
    /// The index never replaces the full candidate comparison.
    pub(crate) fn signature(&self, key: &str) -> String {
        self.signature_with_version(key, PROOF_VERSION)
    }

    fn signature_with_version(&self, key: &str, version: u32) -> String {
        let bytes = serde_json::to_vec(&(
            version,
            key,
            &self.provenance,
            &self.cwd,
            &self.scope,
            &self.shell_identity,
            &self.inputs,
            &self.priors,
            &self.env,
            &self.env_relevance,
            &self.env_excluded,
            &self.env_learned,
            &self.probes,
            &self.ignore,
            &self.allow_network,
            &self.unplannable,
        ))
        .expect("signature fields serialize");
        let bytes = match &self.view {
            Some(view) => serde_json::to_vec(&(bytes, view)).expect("view serializes"),
            None => bytes,
        };
        format!("s-{}", blake3::hash(&bytes).to_hex())
    }

    /// Build the indexed start-state pathset. Ambiguous or socket facts stay local.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn shared_index(&self) -> Option<(crate::pass::Pathset, String)> {
        let mut paths = BTreeMap::new();
        for input in self.inputs.iter().chain(self.priors.iter().flatten()) {
            if matches!(
                input.id.as_str(),
                crate::input::SOCKET_ABSENT | crate::input::SOCKET_ROOT
            ) {
                return None;
            }
            let key = (input.path.clone(), input.id.starts_with("dl:"));
            if paths
                .insert(key, &input.id)
                .is_some_and(|old| old != &input.id)
            {
                return None;
            }
        }
        let entries = paths
            .keys()
            .map(|(path, listed)| crate::pass::PathEntry {
                path: path.clone(),
                listed: *listed,
            })
            .collect::<Vec<_>>();
        let ids = paths
            .iter()
            .map(|((path, _), id)| (path.as_str(), id.as_str()))
            .collect::<Vec<_>>();
        Some((
            crate::pass::Pathset {
                id: pathset_id(&entries),
                paths: entries,
            },
            content_id(&ids),
        ))
    }

    #[allow(dead_code)]
    pub fn digest(&self) -> String {
        self.digest_with_restore(self.restore.as_ref())
    }

    /// Identity of the proof before the manifest was attached.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub fn core(&self) -> String {
        self.digest_with_restore(None)
    }

    fn digest_with_restore(&self, restore: Option<&crate::outputs::Restore>) -> String {
        let mut bytes = serde_json::to_vec(&(
            &self.inputs,
            &self.outputs,
            &self.removed,
            &self.env,
            &self.probes,
            &self.env_excluded,
            &self.ignore,
            &self.allow_network,
            &self.priors,
            &self.unplannable,
            &self.cwd,
            &self.scope,
            &self.provenance,
        ))
        .expect("proof fields serialize");
        if let Some(view) = &self.view {
            let closing = bytes.pop();
            debug_assert_eq!(closing, Some(b']'));
            bytes.extend_from_slice(b",{\"view\":");
            serde_json::to_writer(&mut bytes, view).expect("overlay view serializes");
            bytes.extend_from_slice(b"}]");
        }
        if let Some(relevance) = &self.env_relevance {
            let closing = bytes.pop();
            debug_assert_eq!(closing, Some(b']'));
            bytes.extend_from_slice(b",{\"env_relevance\":");
            serde_json::to_writer(&mut bytes, &relevance.identity())
                .expect("environment relevance serializes");
            bytes.extend_from_slice(b"}]");
        }
        if let Some(learned) = &self.env_learned {
            let closing = bytes.pop();
            debug_assert_eq!(closing, Some(b']'));
            bytes.extend_from_slice(b",{\"env_learned\":");
            serde_json::to_writer(&mut bytes, learned).expect("learned names serialize");
            bytes.extend_from_slice(b"}]");
        }
        if let Some(identity) = &self.shell_identity {
            let closing = bytes.pop();
            debug_assert_eq!(closing, Some(b']'));
            bytes.extend_from_slice(b",{\"shell_identity\":");
            serde_json::to_writer(&mut bytes, identity).expect("shell identity serializes");
            bytes.extend_from_slice(b"}]");
        }
        if let Some(restore) = restore {
            bytes.pop();
            bytes.push(b',');
            serde_json::to_writer(&mut bytes, restore).expect("restore fields serialize");
            bytes.push(b']');
        }
        format!("p-{}", &blake3::hash(&bytes).to_hex()[..32])
    }
}
/// Hash the canonical list, including directory listing mode.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_id(paths: &[crate::pass::PathEntry]) -> String {
    let bytes = serde_json::to_vec(paths).expect("pathset serializes");
    format!("ps-{}", blake3::hash(&bytes).to_hex())
}

#[cfg_attr(not(unix), allow(dead_code))]
fn content_id(ids: &[(&str, &str)]) -> String {
    let bytes = serde_json::to_vec(ids).expect("content identities serialize");
    format!("c-{}", blake3::hash(&bytes).to_hex())
}

/// Recompute the indexed content in this process, not in the host-side relay.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_content(root: &Path, set: &crate::pass::Pathset) -> Option<String> {
    if set.id != pathset_id(&set.paths)
        || set
            .paths
            .windows(2)
            .any(|w| (&w[0].path, w[0].listed) >= (&w[1].path, w[1].listed))
    {
        return None;
    }
    let mut identities = Vec::with_capacity(set.paths.len());
    for item in &set.paths {
        let path = crate::pathutil::from_key(root, &item.path);
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return None;
        }
        let id = crate::input::identify(&path, path.starts_with(root), item.listed)?;
        if id == "u" {
            return None;
        }
        identities.push(id);
    }
    let ids = set
        .paths
        .iter()
        .zip(&identities)
        .map(|(item, id)| (item.path.as_str(), id.as_str()))
        .collect::<Vec<_>>();
    Some(content_id(&ids))
}

#[derive(Serialize, Deserialize)]
struct ProofFile {
    v: u32,
    key: String,
    proofs: Vec<Proof>,
}

impl ProofFile {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let file: Self = serde_json::from_slice(bytes).ok()?;
        (file.v == PROOF_VERSION).then_some(file)
    }
}
#[cfg(unix)]
pub(crate) fn readable_proof_key(bytes: &[u8]) -> Option<String> {
    ProofFile::decode(bytes).map(|file| file.key)
}

/// Validate a remote snapshot before either lookup or import uses it.
fn import_file(key: &str, bytes: &[u8]) -> io::Result<Option<ProofFile>> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "not a proof file for this key");
    let file: ProofFile = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if file.key != key || file.v > PROOF_VERSION {
        return Err(bad());
    }
    Ok((file.v == PROOF_VERSION).then_some(file))
}

/// A legacy proof did not separate hook observations from other reasons.
/// Carry all its relevant names forward rather than forgetting a dependency.
pub(crate) fn environment_floor(proofs: &[Proof]) -> BTreeSet<String> {
    let mut floor = BTreeSet::new();
    for proof in proofs {
        if let Some(relevance) = &proof.env_relevance {
            if let Some(names) = &relevance.hook_floor {
                floor.extend(names.iter().cloned());
            } else {
                floor.extend(relevance.reasons.keys().cloned());
            }
        }
    }
    floor
}

/// Whether any candidate for this key carries hook-enumeration evidence.
pub(crate) fn hook_enumeration_floor(proofs: &[Proof]) -> bool {
    proofs.iter().any(|proof| {
        proof.env_relevance.as_ref().is_some_and(|relevance| {
            relevance.hook_enumeration_floor == Some(true)
                || (relevance.hook_enumeration_floor.is_none() && relevance.runtime_hooks.is_some())
        })
    })
}

/// Return the first hook required now which was not injected when recording.
pub(crate) fn missing_hook(
    recorded: Option<&BTreeSet<String>>,
    active: &[&'static str],
) -> Option<&'static str> {
    active
        .iter()
        .copied()
        .find(|id| recorded.is_none_or(|hooks| !hooks.contains(*id)))
}

pub(crate) fn missing_runtime_hook(proof: &Proof, active: &[&'static str]) -> Option<&'static str> {
    missing_hook(
        proof
            .env_relevance
            .as_ref()
            .and_then(|relevance| relevance.active_runtime_hooks.as_ref()),
        active,
    )
}

pub(crate) fn satisfies_environment_floor<'a>(
    proof: &Proof,
    floor: impl IntoIterator<Item = &'a String>,
    enumeration_floor: bool,
) -> bool {
    proof.env_relevance.as_ref().is_some_and(|relevance| {
        relevance.hook_floor.is_some()
            && !relevance.hook_floor_legacy
            && relevance.hook_enumeration_floor.is_some()
            && (!enumeration_floor
                || (relevance.hook_enumeration_floor == Some(true) && relevance.full_environment))
            && floor
                .into_iter()
                .all(|name| relevance.reasons.contains_key(name))
    })
}

fn merge_imported(proofs: &mut Vec<Proof>, file: ProofFile) -> (usize, bool) {
    let mut added = 0;
    let mut enriched = false;
    let imported_enumeration_floor = hook_enumeration_floor(&file.proofs);
    for proof in file.proofs {
        if let Some(old) = proofs.iter_mut().find(|old| same_proof(old, &proof)) {
            if old.duration_ms.is_none() && proof.duration_ms.is_some() {
                old.duration_ms = proof.duration_ms;
                enriched = true;
            }
        } else {
            proofs.push(proof);
            added += 1;
        }
    }
    let floor = environment_floor(proofs);
    let enumeration_floor = hook_enumeration_floor(proofs) || imported_enumeration_floor;
    if !floor.is_empty() || enumeration_floor {
        // Keep both floors even if trimming evicts the proof that first supplied them.
        for proof in proofs.iter_mut() {
            let relevance = proof.env_relevance.get_or_insert_with(Default::default);
            if !floor.is_empty() {
                if relevance.hook_floor.is_none() {
                    relevance.hook_floor_legacy = true;
                }
                if relevance.hook_floor.as_ref() != Some(&floor) {
                    relevance.hook_floor = Some(floor.clone());
                    enriched = true;
                }
            }
            if enumeration_floor && relevance.hook_enumeration_floor != Some(true) {
                relevance.hook_floor_legacy = true;
                relevance.hook_enumeration_floor = Some(true);
                enriched = true;
            }
        }
    }
    if added > 0 {
        proofs.sort_by_key(|proof| std::cmp::Reverse(proof.created));
        proofs.truncate(MAX_PROOFS);
    }
    (added, enriched)
}

pub(crate) fn merge_import(key: &str, bytes: &[u8], proofs: &mut Vec<Proof>) -> io::Result<bool> {
    Ok(import_file(key, bytes)?.is_some_and(|file| {
        let (added, enriched) = merge_imported(proofs, file);
        added > 0 || enriched
    }))
}

/// A local witness for an earlier whole-command input. It is not part of a proof.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct SeenStat {
    pub(crate) size: u64,
    pub(crate) mtime_s: i64,
    pub(crate) hash: String,
    pub(crate) content: bool,
}

#[derive(Deserialize)]
struct StatsFile {
    v: u32,
    key: String,
    files: BTreeMap<String, SeenStat>,
}
impl StatsFile {
    fn decode(bytes: &[u8], key: &str) -> Option<Self> {
        let file: Self = serde_json::from_slice(bytes).ok()?;
        (file.v == 1 && file.key == key).then_some(file)
    }
}

#[cfg(unix)]
pub(crate) fn readable_stats(bytes: &[u8], key: &str) -> bool {
    StatsFile::decode(bytes, key).is_some()
}

#[derive(Serialize)]
struct StatsFileRef<'a> {
    v: u32,
    key: &'a str,
    files: &'a BTreeMap<String, SeenStat>,
}

pub struct ProofSummary {
    pub key: String,
    pub count: usize,
    pub created: u64,
    pub inputs: usize,
    pub duration_ms: Option<u64>,
    pub dirs: Vec<String>,
    pub platforms: Vec<String>,
    /// Names the newest proof leaves out of its environment (see `Proof::env_excluded`).
    pub ignored: Vec<String>,
    /// Captured output counts in the newest proof.
    pub restore: Option<(u64, u64)>,
}

pub struct Store {
    dir: PathBuf,
}

pub fn sanitize(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn same_proof(a: &Proof, b: &Proof) -> bool {
    a.cwd == b.cwd
        && a.scope == b.scope
        && a.shell_identity == b.shell_identity
        && a.provenance == b.provenance
        && a.inputs == b.inputs
        && a.outputs == b.outputs
        && a.removed == b.removed
        && a.env == b.env
        && a.env_relevance.as_ref().map(|r| r.identity())
            == b.env_relevance.as_ref().map(|r| r.identity())
        && a.probes == b.probes
        && a.env_excluded == b.env_excluded
        && a.env_learned == b.env_learned
        && a.ignore == b.ignore
        && a.allow_network == b.allow_network
        && a.view == b.view
        && a.priors == b.priors
        && a.unplannable == b.unplannable
        && a.restore == b.restore
}

/// The existing proofs that a save of `added` will keep, in current order.
pub(crate) fn retained_on_save<'a>(
    proofs: &'a [Proof],
    added: &'a Proof,
) -> impl Iterator<Item = &'a Proof> {
    proofs
        .iter()
        .filter(move |proof| !same_proof(proof, added))
        .take(MAX_PROOFS - 1)
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn read_checked(path: &std::path::Path) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

impl Store {
    pub fn new(dir: PathBuf) -> Store {
        Store { dir }
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.dir
    }

    fn file(&self, key: &str) -> PathBuf {
        self.dir
            .join("proofs")
            .join(format!("{}.json", sanitize(key)))
    }

    fn refusal(&self, key: &str) -> PathBuf {
        self.dir
            .join("proofs")
            .join(format!("{}.refused", sanitize(key)))
    }

    pub(crate) fn is_refused(&self, key: &str) -> io::Result<bool> {
        match fs::symlink_metadata(self.refusal(key)) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// A separate marker per failed run prevents a concurrent save from clearing a newer refusal.
    pub(crate) fn mark_refused(&self, key: &str) -> io::Result<()> {
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;

        let dir = self.refusal(key);
        for _ in 0..16 {
            match fs::create_dir(&dir) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if !fs::symlink_metadata(&dir)?.file_type().is_dir() {
                        return Ok(());
                    }
                }
                Err(error) => return Err(error),
            }
            let name = format!(
                "mark-{}-{}",
                std::process::id(),
                REFUSAL_SERIAL.fetch_add(1, Ordering::Relaxed)
            );
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            match options.open(dir.join(name)) {
                Ok(_) => return Ok(()),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                    ) =>
                {
                    continue
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("could not create refusal marker"))
    }

    fn refusal_marks(&self, key: &str) -> io::Result<Option<Vec<PathBuf>>> {
        let dir = self.refusal(key);
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.file_type().is_dir() => {}
            Ok(_) => return Ok(None),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Some(Vec::new())),
            Err(error) => return Err(error),
        }
        fs::read_dir(dir)?
            .filter_map(|entry| match entry {
                Ok(entry) if entry.file_name().to_string_lossy().starts_with("mark-") => {
                    Some(Ok(entry.path()))
                }
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<io::Result<Vec<_>>>()
            .map(Some)
    }

    fn clear_refusal_marks(&self, key: &str, marks: Vec<PathBuf>) -> io::Result<()> {
        for mark in marks {
            match fs::symlink_metadata(&mark) {
                Ok(metadata) if !metadata.file_type().is_file() => continue,
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
            match fs::remove_file(mark) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let dir = self.refusal(key);
        if fs::symlink_metadata(&dir).is_ok_and(|metadata| !metadata.file_type().is_dir()) {
            return Ok(());
        }
        match fs::remove_dir(dir) {
            Ok(()) => Ok(()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Every same-key writer shares this lock, which remains in place after forget.
    pub(crate) fn lock_key(&self, key: &str) -> io::Result<File> {
        let dir = self.dir.join("locks");
        fs::create_dir_all(&dir)?;
        let ignore = self.dir.join(".gitignore");
        if !ignore.exists() {
            let _ = fs::write(ignore, "*\n");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{}.lock", sanitize(key))))?;
        file.lock()?;
        Ok(file)
    }

    /// Bound contention after an expired lookup without following a substituted lock file.
    pub(crate) fn lock_key_until(&self, key: &str, deadline: Instant) -> io::Result<File> {
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;

        let dir = self.dir.join("locks");
        fs::create_dir_all(&dir)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
        let file = options.open(dir.join(format!("{}.lock", sanitize(key))))?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "key lock is not a regular file",
            ));
        }
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(file),
                Err(error) => {
                    let error = io::Error::from(error);
                    if error.kind() != io::ErrorKind::WouldBlock || Instant::now() >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(
                        Duration::from_millis(20)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
        }
    }

    fn stats_file(&self, key: &str) -> PathBuf {
        self.dir
            .join("stats")
            .join(format!("{}.json", sanitize(key)))
    }

    /// Missing, corrupt, foreign or unsupported local witnesses do not supply evidence.
    pub(crate) fn stats_checked(&self, key: &str) -> io::Result<BTreeMap<String, SeenStat>> {
        let Some(bytes) = read_checked(&self.stats_file(key))? else {
            return Ok(BTreeMap::new());
        };
        Ok(match StatsFile::decode(&bytes, key) {
            Some(file) => file.files,
            None => BTreeMap::new(),
        })
    }

    pub(crate) fn save_stats(
        &self,
        key: &str,
        files: &BTreeMap<String, SeenStat>,
    ) -> io::Result<()> {
        let path = self.stats_file(key);
        fs::create_dir_all(path.parent().unwrap())?;
        let body =
            serde_json::to_vec(&StatsFileRef { v: 1, key, files }).map_err(io::Error::other)?;
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        fs::write(&tmp, body)?;
        fs::rename(tmp, path)
    }

    /// Missing, unreadable or foreign-version files read as "no proof".
    /// Follows links and can block on FIFOs; the run path uses `load_checked`.
    pub fn load(&self, key: &str) -> Vec<Proof> {
        if self.is_refused(key).unwrap_or(true) {
            return Vec::new();
        }
        let Ok(bytes) = fs::read(self.file(key)) else {
            return Vec::new();
        };
        match ProofFile::decode(&bytes) {
            Some(f) if f.key == key => f.proofs,
            _ => Vec::new(),
        }
    }

    pub(crate) fn load_checked(&self, key: &str) -> io::Result<Vec<Proof>> {
        if self.is_refused(key)? {
            return Ok(Vec::new());
        }
        let Some(bytes) = read_checked(&self.file(key))? else {
            return Ok(Vec::new());
        };
        Ok(match ProofFile::decode(&bytes) {
            Some(file) if file.key == key => file.proofs,
            _ => Vec::new(),
        })
    }

    #[cfg(test)]
    pub fn save(&self, key: &str, proof: Proof) -> io::Result<()> {
        let _guard = self.lock_key(key)?;
        self.save_locked(key, proof)
    }

    /// The caller must hold this key's lock across the full witness transaction.
    pub(crate) fn save_locked(&self, key: &str, proof: Proof) -> io::Result<()> {
        self.save_locked_with(key, proof, || {})
    }

    fn save_locked_with(
        &self,
        key: &str,
        proof: Proof,
        after_snapshot: impl FnOnce(),
    ) -> io::Result<()> {
        let marks = self.refusal_marks(key)?;
        after_snapshot();
        let mut proofs = self.load_checked(key)?;
        let floor = environment_floor(&proofs);
        let enumeration_floor = hook_enumeration_floor(&proofs);
        if enumeration_floor
            && !proof.env_relevance.as_ref().is_some_and(|relevance| {
                relevance.hook_enumeration_floor == Some(true)
                    && !relevance.hook_floor_legacy
                    && relevance.full_environment
            })
        {
            return Err(io::Error::other(
                "a concurrent proof added hook enumeration; run again to bind it",
            ));
        }
        if !floor.is_empty()
            && !proof.env_relevance.as_ref().is_some_and(|relevance| {
                relevance
                    .hook_floor
                    .as_ref()
                    .is_some_and(|names| floor.is_subset(names))
                    && floor
                        .iter()
                        .all(|name| relevance.reasons.contains_key(name))
            })
        {
            return Err(io::Error::other(
                "a concurrent proof added environment dependencies; run again to bind them",
            ));
        }
        proofs.retain(|p| !same_proof(p, &proof));
        proofs.insert(0, proof);
        self.write_proofs(key, proofs)?;
        if let Some(marks) = marks {
            self.clear_refusal_marks(key, marks)?;
        }
        Ok(())
    }

    fn write_proofs(&self, key: &str, mut proofs: Vec<Proof>) -> io::Result<()> {
        proofs.truncate(MAX_PROOFS);
        let path = self.file(key);
        fs::create_dir_all(path.parent().unwrap())?;
        let ignore = self.dir.join(".gitignore");
        if !ignore.exists() {
            let _ = fs::write(ignore, "*\n");
        }
        let body = serde_json::to_vec(&ProofFile {
            v: PROOF_VERSION,
            key: key.to_string(),
            proofs,
        })
        .map_err(io::Error::other)?;
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        fs::write(&tmp, body)?;
        fs::rename(tmp, path)
    }

    /// The stored file, as published to a remote.
    pub fn export(&self, key: &str) -> Option<Vec<u8>> {
        if self.is_refused(key).unwrap_or(true) {
            return None;
        }
        read_checked(&self.file(key)).ok().flatten()
    }

    /// Merge a published file into the local proofs, newest first. Returns how many
    /// proofs were new. Older proof files add nothing; other invalid files are refused.
    pub fn import(&self, key: &str, bytes: &[u8]) -> io::Result<usize> {
        let Some(theirs) = import_file(key, bytes)? else {
            return Ok(0);
        };
        let _guard = self.lock_key(key)?;
        let mut proofs = self.load_checked(key)?;
        let (added, enriched) = merge_imported(&mut proofs, theirs);
        if added > 0 || enriched {
            self.write_proofs(key, proofs)?;
        }
        Ok(added)
    }

    pub fn key_of(bytes: &[u8]) -> Option<String> {
        serde_json::from_slice::<ProofFile>(bytes)
            .ok()
            .map(|f| f.key)
    }

    pub fn newest_created(bytes: &[u8]) -> Option<u64> {
        let f = serde_json::from_slice::<ProofFile>(bytes).ok()?;
        f.proofs.iter().map(|p| p.created).max()
    }

    pub fn forget(&self, key: &str) -> io::Result<bool> {
        let _guard = self.lock_key(key)?;
        self.forget_locked(key)
    }

    /// The caller must hold this key's lock across validation and removal.
    pub(crate) fn forget_locked(&self, key: &str) -> io::Result<bool> {
        let removed = match fs::remove_file(self.file(key)) {
            Ok(()) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        let refusal = self.refusal(key);
        let cleared = match fs::symlink_metadata(&refusal) {
            Ok(metadata) => {
                if metadata.file_type().is_dir() {
                    fs::remove_dir_all(refusal)?;
                } else {
                    fs::remove_file(refusal)?;
                }
                true
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        match fs::remove_file(self.stats_file(key)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        Ok(removed || cleared)
    }

    /// Remove a validated proof even when its optional stats sidecar is unsafe.
    pub(crate) fn forget_checked_locked(&self, key: &str) -> io::Result<bool> {
        let removed = match fs::remove_file(self.file(key)) {
            Ok(()) => true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error),
        };
        if self.stats_checked(key).is_ok() {
            match fs::remove_file(self.stats_file(key)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(removed)
    }

    /// Older proof formats contribute no marks, but must still have a valid envelope.
    /// Current proofs use the same decoder as a lookup. Future versions refuse.
    #[cfg(unix)]
    pub(crate) fn visit_manifest_references(
        bytes: &[u8],
        filename: &str,
        mut mark: impl FnMut(&str) -> io::Result<()>,
    ) -> io::Result<()> {
        #[derive(Deserialize)]
        struct Envelope {
            v: u32,
            #[serde(rename = "key")]
            _key: String,
            #[serde(rename = "proofs")]
            _proofs: Vec<serde::de::IgnoredAny>,
        }
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid proof file");
        let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if envelope.v < PROOF_VERSION {
            return Ok(());
        }
        if envelope.v > PROOF_VERSION {
            return Err(invalid());
        }
        let file: ProofFile = serde_json::from_slice(bytes).map_err(|_| invalid())?;
        if format!("{}.json", sanitize(&file.key)) != filename {
            return Err(invalid());
        }
        for proof in file.proofs {
            let Some(restore) = proof.restore else {
                continue;
            };
            let hash = restore
                .manifest
                .strip_prefix("m-")
                .filter(|hash| {
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
                .ok_or_else(invalid)?;
            mark(hash)?;
        }
        Ok(())
    }

    pub fn list(&self) -> Vec<ProofSummary> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(self.dir.join("proofs")) else {
            return out;
        };
        for e in rd.flatten() {
            let Ok(bytes) = fs::read(e.path()) else {
                continue;
            };
            if let Some(f) = ProofFile::decode(&bytes) {
                if let Some(p) = f.proofs.first() {
                    let dirs = f
                        .proofs
                        .iter()
                        .map(|proof| match proof.cwd.as_deref() {
                            Some("") => ".".to_string(),
                            Some(dir) => dir.to_string(),
                            None => "?".to_string(),
                        })
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let platforms = f
                        .proofs
                        .iter()
                        .map(|proof| match &proof.provenance {
                            Some(p) => {
                                format!("{}/{} {}/v{}", p.os, p.arch, p.tracer, p.version)
                            }
                            None => "unknown".to_string(),
                        })
                        .collect::<std::collections::BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    out.push(ProofSummary {
                        key: f.key.clone(),
                        count: f.proofs.len(),
                        created: p.created,
                        inputs: p.inputs.len(),
                        duration_ms: p.duration_ms,
                        dirs,
                        platforms,
                        ignored: p.env_excluded.clone(),
                        restore: p
                            .restore
                            .as_ref()
                            .map(|restore| (restore.entries, restore.bytes)),
                    });
                }
            }
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oid_attrs::OidBasis;

    fn store(name: &str) -> Store {
        let d = std::env::temp_dir().join(format!("stoop-proof-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        Store::new(d)
    }

    fn proof(id: &str) -> Proof {
        Proof {
            created: 1,
            duration_ms: None,
            argv: vec!["x".into()],
            cwd: Some(String::new()),
            scope: None,
            shell_identity: None,
            provenance: Some(Provenance::current()),
            env: BTreeMap::new(),
            inputs: vec![Input {
                path: "a".into(),
                id: id.into(),
                oid: None,
                oid_basis: None,
            }],
            outputs: vec![],
            probes: BTreeMap::new(),
            env_excluded: vec![],
            env_learned: None,
            env_relevance: None,
            removed: vec![],
            ignore: None,
            allow_network: None,
            view: None,
            priors: None,
            unplannable: vec![],
            restore: None,
        }
    }

    #[test]
    fn shared_identifiers_bind_inputs_and_exclude_result_details() {
        let root = std::env::temp_dir().join(format!("stoop-shared-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a"), b"one").unwrap();
        let id = crate::input::identify(&root.join("a"), true, false).unwrap();
        let original = proof(&id);
        let (pathset, content) = original.shared_index().unwrap();
        assert_eq!(pathset_content(&root, &pathset), Some(content));
        let signature = original.signature("key");
        let mut result = original.clone();
        result.created += 1;
        result.duration_ms = Some(20);
        result.outputs.push(Input {
            path: "out".into(),
            id: "a".into(),
            oid: None,
            oid_basis: None,
        });
        result.removed.push("old".into());
        assert_eq!(signature, result.signature("key"));
        result.inputs[0].id = "a".into();
        assert_ne!(signature, result.signature("key"));
        assert_ne!(signature, original.signature("other-key"));
        fs::write(root.join("a"), b"two").unwrap();
        assert_ne!(
            pathset_content(&root, &pathset),
            original.shared_index().map(|(_, id)| id)
        );
        let mut invalid = pathset.clone();
        invalid.paths[0].path = "../outside".into();
        invalid.id = pathset_id(&invalid.paths);
        assert!(pathset_content(&root, &invalid).is_none());
        let mut ambiguous = original.clone();
        ambiguous.priors = Some(vec![Input {
            path: "a".into(),
            id: "a".into(),
            oid: None,
            oid_basis: None,
        }]);
        assert!(ambiguous.shared_index().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shared_blob_requires_the_current_proof_version() {
        let original = proof("a");
        let bytes = original.shared_bytes(&[std::ffi::OsString::from("x")]);
        assert!(Proof::from_shared(&bytes).is_some());
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["v"] = (PROOF_VERSION + 1).into();
        assert!(Proof::from_shared(&serde_json::to_vec(&value).unwrap()).is_none());
    }

    #[test]
    fn shared_signatures_separate_proof_versions() {
        let original = proof("a");
        assert_ne!(
            original.signature_with_version("key", 8),
            original.signature_with_version("key", 9)
        );
        assert_eq!(
            original.signature("key"),
            original.signature_with_version("key", PROOF_VERSION)
        );
    }

    fn proof_with_floor(name: &str) -> Proof {
        let mut proof = proof(name);
        proof.env_relevance = Some(crate::env_relevance::EnvRelevance {
            reasons: BTreeMap::from([(name.to_owned(), "read through a hook".into())]),
            hook_floor: Some(BTreeSet::from([name.to_owned()])),
            hook_enumeration_floor: Some(false),
            ..Default::default()
        });
        proof
    }
    #[test]
    fn active_hooks_are_proof_specific_and_part_of_identity() {
        let plain = proof_with_floor("GITHUB_A");
        let mut hooked = plain.clone();
        hooked.env_relevance.as_mut().unwrap().active_runtime_hooks =
            Some(BTreeSet::from(["fake".to_owned()]));

        assert_eq!(missing_runtime_hook(&plain, &[]), None);
        assert_eq!(missing_runtime_hook(&plain, &["fake"]), Some("fake"));
        assert_eq!(missing_runtime_hook(&hooked, &[]), None);
        assert_eq!(missing_runtime_hook(&hooked, &["fake"]), None);
        assert_eq!(
            missing_runtime_hook(&hooked, &["fake", "node"]),
            Some("node")
        );
        assert_ne!(plain.digest(), hooked.digest());
        assert_ne!(plain.core(), hooked.core());
        assert!(!same_proof(&plain, &hooked));

        let store = store("active-runtime-identity");
        store.save("k", plain.clone()).unwrap();
        store.save("k", hooked.clone()).unwrap();
        store.save("k", hooked.clone()).unwrap();
        assert_eq!(store.load("k").len(), 2);
        let mut imported = vec![plain];
        merge_imported(
            &mut imported,
            ProofFile {
                v: PROOF_VERSION,
                key: "k".into(),
                proofs: vec![hooked],
            },
        );
        assert_eq!(imported.len(), 2);
        assert_eq!(
            imported
                .iter()
                .filter(|proof| missing_runtime_hook(proof, &["fake"]).is_none())
                .count(),
            1
        );
    }

    #[test]
    fn runtime_hook_counts_do_not_change_proof_identity() {
        let mut first = proof_with_floor("GITHUB_A");
        first.env_relevance.as_mut().unwrap().runtime_hooks =
            Some(BTreeMap::from([("fake".into(), 1)]));
        let mut second = first.clone();
        second.env_relevance.as_mut().unwrap().runtime_hooks =
            Some(BTreeMap::from([("fake".into(), 42)]));
        assert_eq!(first.digest(), second.digest());
        assert!(same_proof(&first, &second));
        let store = store("hook-count-identity");
        store.save("k", first).unwrap();
        store.save("k", second).unwrap();
        assert_eq!(store.load("k").len(), 1);
    }

    #[test]
    fn imported_floor_union_survives_reordering_and_truncation() {
        let mut proofs = vec![proof_with_floor("GITHUB_A")];
        let mut remote = Vec::new();
        for index in 0..MAX_PROOFS {
            let mut proof = proof_with_floor("GITHUB_B");
            proof.created = 100 + index as u64;
            proof.inputs[0].id = format!("f:{index}");
            remote.push(proof);
        }
        merge_imported(
            &mut proofs,
            ProofFile {
                v: PROOF_VERSION,
                key: "k".into(),
                proofs: remote,
            },
        );
        let floor = BTreeSet::from(["GITHUB_A".into(), "GITHUB_B".into()]);
        assert_eq!(proofs.len(), MAX_PROOFS);
        assert_eq!(environment_floor(&proofs), floor);
        assert!(proofs
            .iter()
            .all(|proof| !satisfies_environment_floor(proof, &floor, false)));
    }

    #[test]
    fn concurrent_new_floor_rejects_weaker_save() {
        let store = store("floor-concurrent");
        store.save("k", proof_with_floor("GITHUB_A")).unwrap();
        assert!(store.save("k", proof("weaker")).is_err());
        assert_eq!(
            environment_floor(&store.load("k")),
            BTreeSet::from(["GITHUB_A".into()])
        );
    }

    #[test]
    fn legacy_relevance_requires_refresh_before_it_can_match() {
        let mut old = proof("legacy");
        old.env_relevance = Some(crate::env_relevance::EnvRelevance {
            reasons: BTreeMap::from([("GITHUB_OLD".into(), "read through a hook".into())]),
            ..Default::default()
        });
        let floor = environment_floor(std::slice::from_ref(&old));
        assert!(floor.contains("GITHUB_OLD"));
        assert!(!satisfies_environment_floor(&old, &floor, false));
    }

    #[test]
    fn imported_enumeration_floor_survives_trimming_without_warming_weaker_proofs() {
        let mut enumerated = proof_with_floor("GITHUB_A");
        let relevance = enumerated.env_relevance.as_mut().unwrap();
        relevance.hook_enumeration_floor = Some(true);
        relevance.full_environment = true;
        let mut proofs = vec![enumerated];
        let mut remote = Vec::new();
        for index in 0..MAX_PROOFS {
            let mut weaker = proof_with_floor("GITHUB_A");
            weaker.created = 100 + index as u64;
            weaker.inputs[0].id = format!("f:{index}");
            remote.push(weaker);
        }
        merge_imported(
            &mut proofs,
            ProofFile {
                v: PROOF_VERSION,
                key: "k".into(),
                proofs: remote,
            },
        );
        assert!(hook_enumeration_floor(&proofs));
        assert!(proofs.iter().all(|proof| !satisfies_environment_floor(
            proof,
            &BTreeSet::from(["GITHUB_A".into()]),
            true,
        )));
    }

    #[test]
    fn missing_enumeration_marker_is_legacy() {
        let mut old = proof_with_floor("GITHUB_A");
        old.env_relevance.as_mut().unwrap().hook_enumeration_floor = None;
        assert!(!satisfies_environment_floor(
            &old,
            &BTreeSet::from(["GITHUB_A".into()]),
            false,
        ));
    }

    #[test]
    fn enumeration_floor_rejects_weaker_concurrent_save() {
        let store = store("enumeration-concurrent");
        let mut enumerated = proof_with_floor("GITHUB_A");
        let relevance = enumerated.env_relevance.as_mut().unwrap();
        relevance.hook_enumeration_floor = Some(true);
        relevance.full_environment = true;
        store.save("k", enumerated).unwrap();
        assert!(store.save("k", proof_with_floor("GITHUB_A")).is_err());
        assert!(hook_enumeration_floor(&store.load("k")));
    }

    #[test]
    fn imported_duplicate_legacy_hook_metadata_keeps_enumeration_floor() {
        let mut original = proof_with_floor("GITHUB_A");
        original
            .env_relevance
            .as_mut()
            .unwrap()
            .hook_enumeration_floor = None;
        let mut legacy_hook = original.clone();
        legacy_hook.env_relevance.as_mut().unwrap().runtime_hooks =
            Some(BTreeMap::from([("fake".into(), 1)]));
        let mut proofs = vec![original];
        merge_imported(
            &mut proofs,
            ProofFile {
                v: PROOF_VERSION,
                key: "k".into(),
                proofs: vec![legacy_hook],
            },
        );
        assert!(hook_enumeration_floor(&proofs));
        assert!(!satisfies_environment_floor(
            &proofs[0],
            &BTreeSet::from(["GITHUB_A".into()]),
            true,
        ));
    }

    fn legacy_proof() -> Proof {
        serde_json::from_str(
            r#"{"created":1,"argv":["x"],"env":{},"inputs":[{"path":"a","id":"f:1"}],"priors":[{"path":"prior","id":"f:2"}]}"#,
        )
        .unwrap()
    }

    fn oid_basis() -> OidBasis {
        OidBasis {
            text: "unspecified".into(),
            crlf: "unspecified".into(),
            eol: "unspecified".into(),
            filter: "unspecified".into(),
            ident: "unspecified".into(),
            working_tree_encoding: "unspecified".into(),
            export_subst: "unspecified".into(),
            autocrlf: "unset".into(),
        }
    }

    #[test]
    fn refusal_hides_old_proofs_until_a_fresh_save() {
        let store = store("refusal");
        store.save("k", proof("f:old")).unwrap();
        store.mark_refused("k").unwrap();
        assert!(
            store.load("k").is_empty(),
            "planner could read a refused proof"
        );
        assert!(
            store.load_checked("k").unwrap().is_empty(),
            "lookup could read a refused proof"
        );
        assert!(
            store.export("k").is_none(),
            "refused proof could be exported"
        );
        store.save("k", proof("f:new")).unwrap();
        assert!(
            !store.is_refused("k").unwrap(),
            "successful save left refusal in place"
        );
        let proofs = store.load_checked("k").unwrap();
        assert_eq!(proofs.len(), 1);
        assert_eq!(
            proofs[0].inputs[0].id, "f:new",
            "save retained the refuted proof"
        );
    }

    #[test]
    fn later_refusal_survives_a_concurrent_save_snapshot() {
        let store = store("refusal-generation");
        store.save("k", proof("f:old")).unwrap();
        store.mark_refused("k").unwrap();
        let observed = store.refusal_marks("k").unwrap().unwrap();
        store.mark_refused("k").unwrap();
        store.clear_refusal_marks("k", observed).unwrap();
        assert!(
            store.is_refused("k").unwrap(),
            "a newer refusal was cleared"
        );
        assert!(store.load("k").is_empty());
        store.save("k", proof("f:new")).unwrap();
        assert!(!store.is_refused("k").unwrap());
    }

    #[test]
    fn explicit_forget_clears_refusal_with_foreign_entries() {
        let store = store("forget-refusal");
        store.save("k", proof("f:old")).unwrap();
        store.mark_refused("k").unwrap();
        let refusal = store.refusal("k");
        fs::write(refusal.join("foreign"), b"foreign").unwrap();
        assert!(store.forget("k").unwrap());
        assert!(
            !refusal.exists(),
            "explicit forget retained the refusal and foreign entry"
        );
        assert!(!store.file("k").exists());
        store.mark_refused("k").unwrap();
        assert!(
            store.forget("k").unwrap(),
            "forget failed to report a refusal-only repair"
        );
        assert!(!store.is_refused("k").unwrap());
    }

    #[test]
    fn forget_clears_refusal_even_when_stats_removal_fails() {
        let store = store("forget-unsafe-stats");
        store.save("k", proof("f:old")).unwrap();
        store.mark_refused("k").unwrap();
        let stats = store.stats_file("k");
        fs::create_dir_all(&stats).unwrap();
        assert!(
            store.forget("k").is_err(),
            "unsafe stats removal unexpectedly succeeded"
        );
        assert!(
            !store.is_refused("k").unwrap(),
            "stats error left the refusal in place"
        );
        assert!(
            !store.file("k").exists(),
            "stats error left the old proof in place"
        );
        assert!(stats.is_dir(), "forget removed the unsafe stats directory");
    }

    #[cfg(unix)]
    #[test]
    fn linked_refusal_survives_save_and_forget_does_not_follow_it() {
        use std::os::unix::fs::symlink;

        let store = store("refusal-link");
        store.save("k", proof("f:old")).unwrap();
        let target = store.dir.join("outside");
        fs::write(&target, b"keep").unwrap();
        symlink(&target, store.refusal("k")).unwrap();
        store
            .save("k", proof("f:new"))
            .expect("linked refusal made the save fail");
        assert!(store.is_refused("k").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert!(store.forget("k").unwrap());
        assert!(!store.is_refused("k").unwrap());
        assert_eq!(fs::read(target).unwrap(), b"keep");
    }

    #[test]
    fn save_keeps_a_non_directory_refusal_without_error() {
        let store = store("refusal-file");
        store.save("k", proof("f:old")).unwrap();
        fs::write(store.refusal("k"), b"foreign").unwrap();
        store
            .save("k", proof("f:new"))
            .expect("save failed after rewriting the proof");
        assert!(store.is_refused("k").unwrap());
        let file = ProofFile::decode(&fs::read(store.file("k")).unwrap()).unwrap();
        assert_eq!(file.proofs[0].inputs[0].id, "f:new");
        assert!(store.forget("k").unwrap());
        assert!(!store.is_refused("k").unwrap());
    }

    #[test]
    fn a_mark_created_during_save_survives_its_snapshot() {
        let store = store("save-mark-order");
        store.save("k", proof("f:old")).unwrap();
        store.mark_refused("k").unwrap();
        let _guard = store.lock_key("k").unwrap();
        store
            .save_locked_with("k", proof("f:new"), || store.mark_refused("k").unwrap())
            .unwrap();
        assert!(
            store.is_refused("k").unwrap(),
            "save cleared a mark created after its snapshot"
        );
        let file = ProofFile::decode(&fs::read(store.file("k")).unwrap()).unwrap();
        assert_eq!(file.proofs[0].inputs[0].id, "f:new");
    }

    #[cfg(unix)]
    #[test]
    fn timed_key_lock_refuses_symlinks_and_non_regular_files() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, FileTypeExt};

        let store = store("unsafe-bounded-lock");
        fs::create_dir_all(store.dir.join("locks")).unwrap();
        let path = store.dir.join("locks/k.lock");
        let target = store.dir.join("outside");
        fs::write(&target, b"unchanged").unwrap();
        symlink(&target, &path).unwrap();
        assert!(
            store
                .lock_key_until("k", Instant::now() + Duration::from_secs(1))
                .is_err(),
            "symlink lock was accepted"
        );
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        fs::remove_file(&path).unwrap();
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let start = Instant::now();
        assert!(
            store
                .lock_key_until("k", start + Duration::from_secs(1))
                .is_err(),
            "FIFO lock was accepted"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "FIFO lock blocked"
        );
        assert!(fs::symlink_metadata(path).unwrap().file_type().is_fifo());
    }

    #[test]
    fn timed_key_lock_stops_waiting_when_busy() {
        let store = store("bounded-lock");
        let guard = store.lock_key("k").unwrap();
        let start = Instant::now();
        assert!(
            store
                .lock_key_until("k", start + Duration::from_millis(50))
                .is_err(),
            "busy key lock was acquired"
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "key lock wait exceeded its bound"
        );
        drop(guard);
        assert!(store
            .lock_key_until("k", Instant::now() + Duration::from_secs(1))
            .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn failed_proof_cleanup_leaves_unsafe_stats_link_untouched() {
        use std::os::unix::fs::symlink;

        let store = store("unsafe-stats-drop");
        store.save("k", proof("f:old")).unwrap();
        let target = store.dir.join("outside-stats");
        fs::write(&target, b"keep").unwrap();
        fs::create_dir_all(store.dir.join("stats")).unwrap();
        let stats = store.dir.join("stats/k.json");
        symlink(&target, &stats).unwrap();
        let _guard = store.lock_key("k").unwrap();
        assert!(store.forget_checked_locked("k").unwrap());
        assert!(
            store.load_checked("k").unwrap().is_empty(),
            "refuted proof survived unsafe stats"
        );
        assert!(
            fs::symlink_metadata(&stats)
                .unwrap()
                .file_type()
                .is_symlink(),
            "unsafe stats link was removed"
        );
        assert_eq!(fs::read(target).unwrap(), b"keep");
    }

    #[cfg(unix)]
    #[test]
    fn checked_proof_and_stats_reads_refuse_fifos_and_symlinks() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::sync::mpsc;
        use std::time::Duration;

        let store = store("checked-reads");
        for folder in ["proofs", "stats"] {
            fs::create_dir_all(store.dir.join(folder)).unwrap();
            let path = store.dir.join(folder).join("k.json");
            let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let (send, receive) = mpsc::sync_channel(1);
            let dir = store.dir.clone();
            std::thread::spawn(move || {
                let store = Store::new(dir);
                let refused = if folder == "proofs" {
                    store.load_checked("k").is_err()
                } else {
                    store.stats_checked("k").is_err()
                };
                let _ = send.send(refused);
            });
            assert_eq!(
                receive.recv_timeout(Duration::from_secs(1)),
                Ok(true),
                "{folder} FIFO blocked or was accepted"
            );
            fs::remove_file(&path).unwrap();
            fs::write(store.dir.join("target.json"), "{}").unwrap();
            symlink(store.dir.join("target.json"), &path).unwrap();
            let refused = if folder == "proofs" {
                store.load_checked("k").is_err()
            } else {
                store.stats_checked("k").is_err()
            };
            assert!(refused, "{folder} symlink was accepted");
        }
        fs::remove_dir_all(store.dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn store_writers_refuse_unsafe_proof_files() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        use std::sync::mpsc;
        use std::time::Duration;

        for op in ["save", "import", "export"] {
            let store = store(&format!("unsafe-writers-{op}"));
            store.save("k", proof("f:old")).unwrap();
            let bytes = store.export("k").unwrap();
            let path = store.file("k");
            fs::remove_file(&path).unwrap();
            let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            let (send, receive) = mpsc::sync_channel(1);
            let dir = store.dir.clone();
            std::thread::spawn(move || {
                let store = Store::new(dir);
                let refused = match op {
                    "save" => store.save("k", proof("f:new")).is_err(),
                    "import" => store.import("k", &bytes).is_err(),
                    "export" => store.export("k").is_none(),
                    _ => unreachable!(),
                };
                let _ = send.send(refused);
            });
            let result = receive.recv_timeout(Duration::from_secs(1));
            let _ = OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path);
            assert_eq!(result, Ok(true), "{op} read a FIFO proof");
            assert!(fs::symlink_metadata(&path).unwrap().file_type().is_fifo());
            fs::remove_dir_all(store.dir).unwrap();
        }
    }

    #[test]
    fn legacy_proof_without_oids_serializes_null_and_updates_digest() {
        let legacy = legacy_proof();
        assert_eq!(legacy.inputs[0].oid, None);
        assert_eq!(legacy.inputs[0].oid_basis, None);
        assert_eq!(legacy.priors.as_ref().unwrap()[0].oid, None);
        assert_eq!(legacy.priors.as_ref().unwrap()[0].oid_basis, None);
        let serialized = serde_json::to_value(&legacy).unwrap();
        assert_eq!(
            serialized["inputs"][0],
            serde_json::json!({"path": "a", "id": "f:1", "oid": null})
        );
        assert_eq!(
            serialized["priors"][0],
            serde_json::json!({"path": "prior", "id": "f:2", "oid": null})
        );
        let expected =
            br#"[[{"path":"a","id":"f:1","oid":null}],[],[],{},{},[],null,null,[{"path":"prior","id":"f:2","oid":null}],[],null,null,null]"#;
        let digest = blake3::hash(expected).to_hex();
        assert_eq!(legacy.digest(), format!("p-{}", &digest[..32]));
        assert_ne!(legacy.digest(), "p-0d2ac5193d1ccb16d01c21b0e61f858e");
    }

    #[test]
    fn network_option_is_bound_to_proof_digest_and_deduplication() {
        let legacy = legacy_proof();
        assert_eq!(legacy.allow_network, None);
        let mut denied = legacy.clone();
        denied.allow_network = Some(false);
        let mut allowed = denied.clone();
        allowed.allow_network = Some(true);
        assert_ne!(
            legacy.digest(),
            denied.digest(),
            "legacy and explicit options share a digest"
        );
        assert_ne!(
            denied.digest(),
            allowed.digest(),
            "network options share a digest"
        );
        assert!(
            !same_proof(&legacy, &denied),
            "legacy and explicit options deduplicated"
        );
        assert!(
            !same_proof(&denied, &allowed),
            "network options deduplicated"
        );
        let store = store("option-dedup");
        store.save("k", denied).unwrap();
        store.save("k", allowed).unwrap();
        assert_eq!(
            store.load("k").len(),
            2,
            "network options were not kept separately"
        );
    }

    #[test]
    fn overlay_view_is_bound_to_proof_identity() {
        let legacy = legacy_proof();
        let mut overlay = legacy.clone();
        overlay.view = Some("view-a".into());
        let mut other = overlay.clone();
        other.view = Some("view-b".into());
        assert_ne!(legacy.digest(), overlay.digest());
        assert_ne!(overlay.digest(), other.digest());
        assert_ne!(legacy.signature("key"), overlay.signature("key"));
        assert_ne!(overlay.signature("key"), other.signature("key"));
        assert!(!same_proof(&legacy, &overlay));
        assert!(!same_proof(&overlay, &other));
    }

    #[test]
    fn socket_absence_is_bound_to_proof_digest() {
        let original = proof("a");
        let mut with_socket = original.clone();
        with_socket.inputs.push(Input {
            path: "/tmp/service.sock".into(),
            id: crate::input::SOCKET_ABSENT.into(),
            oid: None,
            oid_basis: None,
        });
        assert_ne!(original.digest(), with_socket.digest());
        assert!(!same_proof(&original, &with_socket));
        let mut bound = with_socket.clone();
        bound.inputs.push(Input {
            path: "/checkout/one".into(),
            id: crate::input::SOCKET_ROOT.into(),
            oid: None,
            oid_basis: None,
        });
        let mut relocated = bound.clone();
        relocated.inputs.last_mut().unwrap().path = "/checkout/two".into();
        assert_ne!(bound.digest(), relocated.digest());
        assert!(!same_proof(&bound, &relocated));
        let saved = serde_json::to_vec(&with_socket).unwrap();
        let decoded: Proof = serde_json::from_slice(&saved).unwrap();
        assert_eq!(decoded.digest(), with_socket.digest());
        assert!(same_proof(&decoded, &with_socket));
    }

    #[cfg(unix)]
    #[test]
    fn imported_socket_absence_remains_a_checked_input() {
        let remote = store("socket-remote");
        let local = store("socket-local");
        fs::create_dir_all(remote.path()).unwrap();
        let path = fs::canonicalize(remote.path()).unwrap().join("s");
        let mut recorded = proof("a");
        recorded.inputs = vec![
            Input {
                path: path.to_str().unwrap().to_owned(),
                id: crate::input::SOCKET_ABSENT.into(),
                oid: None,
                oid_basis: None,
            },
            Input {
                path: fs::canonicalize(remote.path())
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .into(),
                id: crate::input::SOCKET_ROOT.into(),
                oid: None,
                oid_basis: None,
            },
        ];
        remote.save("k", recorded.clone()).unwrap();
        assert_eq!(local.import("k", &remote.export("k").unwrap()).unwrap(), 1);
        let imported = local.load("k").remove(0);
        assert_eq!(imported.digest(), recorded.digest());
        assert!(crate::input::verify(remote.path(), &imported.inputs, true).is_empty());
        assert_eq!(
            crate::input::verify(local.path(), &imported.inputs, true)[0].why,
            "socket proof belongs to another checkout"
        );
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let mismatch = crate::input::verify(remote.path(), &imported.inputs, true);
        assert_eq!(mismatch.len(), 1);
        assert_eq!(mismatch[0].path, path.to_str().unwrap());
        drop(listener);
        fs::remove_dir_all(remote.path()).unwrap();
        fs::remove_dir_all(local.path()).unwrap();
    }

    #[test]
    fn learned_exclusion_evidence_is_bound_to_digest_and_equality() {
        let legacy = legacy_proof();
        let mut marked = legacy.clone();
        marked.env_learned = Some(vec![]);
        let mut learned = marked.clone();
        learned.env_learned = Some(vec!["NSC_VM_ID".into()]);
        assert_ne!(legacy.digest(), marked.digest());
        assert_ne!(marked.digest(), learned.digest());
        assert!(!same_proof(&legacy, &marked));
        assert!(!same_proof(&marked, &learned));
        for original in [&legacy, &marked, &learned] {
            let restored: Proof =
                serde_json::from_slice(&serde_json::to_vec(original).unwrap()).unwrap();
            assert!(same_proof(original, &restored));
            assert_eq!(original.digest(), restored.digest());
        }
    }

    #[test]
    fn learned_and_restore_fields_keep_digest_order_and_core_identity() {
        // The learned-only digest was generated by 11ef3be6's unmodified Proof::digest.
        let learned: Proof = serde_json::from_str(
            r#"{"created":1,"argv":["x"],"cwd":"src","env":{"CI":"hash"},"inputs":[],"env_excluded":["BUILD_ID","RUN_ID"],"env_learned":["BUILD_ID","RUN_ID"]}"#,
        ).unwrap();
        assert_ne!(learned.digest(), "p-04e97ead3aa29e6a10ff82339ecb72b3");

        let mut neither = learned.clone();
        neither.env_learned = None;
        let restore = crate::outputs::Restore {
            v: 1,
            roots: vec!["out".into()],
            manifest: format!("m-{}", "a".repeat(64)),
            entries: 1,
            bytes: 2,
            mac: None,
        };
        let mut restore_only = neither.clone();
        restore_only.restore = Some(restore.clone());
        let mut both = learned.clone();
        both.restore = Some(restore);
        let variants = [&neither, &learned, &restore_only, &both];
        let digests: std::collections::BTreeSet<_> = variants.iter().map(|p| p.digest()).collect();
        assert_eq!(digests.len(), 4);
        for (i, left) in variants.iter().enumerate() {
            for (j, right) in variants.iter().enumerate() {
                assert_eq!(same_proof(left, right), i == j);
            }
        }
        for original in variants {
            let json = serde_json::to_value(original).unwrap();
            assert_eq!(
                json.get("env_learned").is_some(),
                original.env_learned.is_some()
            );
            assert_eq!(json.get("restore").is_some(), original.restore.is_some());
            let roundtrip: Proof = serde_json::from_value(json).unwrap();
            assert!(same_proof(original, &roundtrip));
            assert_eq!(original.digest(), roundtrip.digest());
        }
        assert_eq!(restore_only.core(), neither.digest());
        assert_eq!(both.core(), learned.digest());
        assert_ne!(
            both.core(),
            restore_only.core(),
            "mutant: core dropped learned exclusions"
        );

        let ordered = concat!(
            r#"[[],[],[],{"CI":"hash"},{},["BUILD_ID","RUN_ID"],null,null,null,[],"src",null,null,"#,
            r#"{"env_learned":["BUILD_ID","RUN_ID"]},"#,
            r#"{"v":1,"roots":["out"],"manifest":"m-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","entries":1,"bytes":2}]"#
        );
        let expected = blake3::hash(ordered.as_bytes()).to_hex();
        assert_eq!(
            both.digest(),
            format!("p-{}", &expected[..32]),
            "mutant: appended fields changed order"
        );
    }

    #[test]
    fn digest_and_equality_cover_input_and_prior_oids() {
        let legacy = legacy_proof();
        let first_oid = format!("sha1:{}", "1".repeat(40));
        let second_oid = format!("sha1:{}", "2".repeat(40));
        for prior in [false, true] {
            let mut first = legacy.clone();
            let mut second = legacy.clone();
            if prior {
                first.priors.as_mut().unwrap()[0].oid = Some(first_oid.clone());
                second.priors.as_mut().unwrap()[0].oid = Some(second_oid.clone());
                first.priors.as_mut().unwrap()[0].oid_basis = Some(oid_basis());
                second.priors.as_mut().unwrap()[0].oid_basis = Some(oid_basis());
            } else {
                first.inputs[0].oid = Some(first_oid.clone());
                second.inputs[0].oid = Some(second_oid.clone());
                first.inputs[0].oid_basis = Some(oid_basis());
                second.inputs[0].oid_basis = Some(oid_basis());
            }
            for changed in [&first, &second] {
                assert_ne!(legacy.digest(), changed.digest(), "prior={prior}");
                assert!(!same_proof(&legacy, changed), "prior={prior}");
            }
            assert_ne!(first.digest(), second.digest(), "prior={prior}");
            assert!(!same_proof(&first, &second), "prior={prior}");
            let round_trip: Proof =
                serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
            assert!(same_proof(&first, &round_trip));
            assert_eq!(first.digest(), round_trip.digest());
        }
    }

    #[test]
    fn digest_and_equality_cover_input_and_prior_oid_basis() {
        let basis = oid_basis();
        let changes: [fn(&mut OidBasis); 8] = [
            |b| b.text = "unset".into(),
            |b| b.crlf = "unset".into(),
            |b| b.eol = "unset".into(),
            |b| b.filter = "unset".into(),
            |b| b.ident = "unset".into(),
            |b| b.working_tree_encoding = "unset".into(),
            |b| b.export_subst = "unset".into(),
            |b| b.autocrlf = "false".into(),
        ];
        for prior in [false, true] {
            let mut original = legacy_proof();
            let input = if prior {
                &mut original.priors.as_mut().unwrap()[0]
            } else {
                &mut original.inputs[0]
            };
            input.oid = Some(format!("sha1:{}", "1".repeat(40)));
            input.oid_basis = Some(basis.clone());
            let serialized = serde_json::to_value(&original).unwrap();
            let wire = if prior {
                &serialized["priors"][0]
            } else {
                &serialized["inputs"][0]
            };
            assert_eq!(
                wire["oid_basis"],
                serde_json::json!({
                    "text": "unspecified",
                    "crlf": "unspecified",
                    "eol": "unspecified",
                    "filter": "unspecified",
                    "ident": "unspecified",
                    "working_tree_encoding": "unspecified",
                    "export_subst": "unspecified",
                    "autocrlf": "unset"
                })
            );
            let round_trip: Proof =
                serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
            assert!(same_proof(&original, &round_trip));
            assert_eq!(original.digest(), round_trip.digest());

            let mut missing = original.clone();
            let input = if prior {
                &mut missing.priors.as_mut().unwrap()[0]
            } else {
                &mut missing.inputs[0]
            };
            input.oid_basis = None;
            assert_ne!(original.digest(), missing.digest(), "prior={prior}");
            assert!(!same_proof(&original, &missing), "prior={prior}");

            for change in changes {
                let mut changed = original.clone();
                let input = if prior {
                    &mut changed.priors.as_mut().unwrap()[0]
                } else {
                    &mut changed.inputs[0]
                };
                change(input.oid_basis.as_mut().unwrap());
                assert_ne!(original.digest(), changed.digest(), "prior={prior}");
                assert!(!same_proof(&original, &changed), "prior={prior}");
            }
        }
    }

    #[test]
    fn current_files_load_missing_optional_fields_with_defaults() {
        let s = store("defaults");
        fs::create_dir_all(s.file("k").parent().unwrap()).unwrap();
        let file = serde_json::json!({
            "v": PROOF_VERSION,
            "key": "k",
            "proofs": [{"created": 1, "argv": ["x"], "env": {}, "inputs": []}]
        });
        fs::write(s.file("k"), serde_json::to_vec(&file).unwrap()).unwrap();
        let loaded = s.load("k");
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].removed.is_empty());
        assert_eq!(loaded[0].ignore, None);
        assert!(loaded[0].outputs.is_empty());
        assert!(loaded[0].probes.is_empty());
        assert_eq!(loaded[0].priors, None);
        assert!(loaded[0].unplannable.is_empty());
    }

    #[test]
    fn digest_covers_priors_and_unplannable() {
        let base = proof("f:1");
        let mut prior = base.clone();
        prior.priors = Some(vec![Input {
            path: "out".into(),
            id: "a".into(),
            oid: None,
            oid_basis: None,
        }]);
        let mut reason = base.clone();
        reason.unplannable.push("renamed a directory".into());
        for changed in [&prior, &reason] {
            assert_ne!(base.digest(), changed.digest());
            assert!(!same_proof(&base, changed));
        }
        assert_ne!(prior.digest(), reason.digest());
        assert!(!same_proof(&prior, &reason));
    }

    #[test]
    fn digest_ignores_created_and_argv() {
        let a = proof("f:1");
        let mut b = a.clone();
        b.created = 900;
        b.argv = vec!["other".into()];
        assert_eq!(a.digest(), b.digest());
        assert!(same_proof(&a, &b));
        b.removed.push("gone".into());
        assert_ne!(a.digest(), b.digest());
        assert!(!same_proof(&a, &b));
        b = a.clone();
        b.ignore = Some(vec![]);
        assert_ne!(a.digest(), b.digest());
        assert!(!same_proof(&a, &b));
    }

    #[test]
    fn digest_and_equality_cover_the_same_fields() {
        let mut base = proof("f:1");
        base.inputs.push(Input {
            path: "b".into(),
            id: "f:2".into(),
            oid: None,
            oid_basis: None,
        });
        let mut variants = vec![base.clone()];
        let mut v = base.clone();
        v.created += 1;
        variants.push(v);
        let mut v = base.clone();
        v.argv.push("changed".into());
        variants.push(v);
        let mut v = base.clone();
        v.duration_ms = Some(1234);
        variants.push(v);
        let mut v = base.clone();
        v.inputs[0].id = "changed".into();
        variants.push(v);
        let mut v = base.clone();
        v.inputs.reverse();
        variants.push(v);
        let mut v = base.clone();
        v.outputs.push(Input {
            path: "out".into(),
            id: "f:3".into(),
            oid: None,
            oid_basis: None,
        });
        variants.push(v);
        let mut v = base.clone();
        v.removed.push("gone".into());
        variants.push(v);
        let mut v = base.clone();
        v.env.insert("ENV".into(), "hash".into());
        variants.push(v);
        let mut v = base.clone();
        v.probes.insert("probe".into(), "hash".into());
        variants.push(v);
        let mut v = base.clone();
        v.ignore = Some(vec![]);
        variants.push(v);
        let mut v = base.clone();
        v.cwd = None;
        variants.push(v);
        let mut v = base.clone();
        v.cwd = Some("sub".into());
        variants.push(v);
        let mut v = base.clone();
        v.scope = Some("repo".into());
        variants.push(v);
        let mut v = base.clone();
        v.provenance = None;
        variants.push(v);
        let mut v = base.clone();
        v.restore = Some(crate::outputs::Restore {
            v: 1,
            roots: vec!["out".into()],
            manifest: format!("m-{}", "a".repeat(64)),
            entries: 1,
            bytes: 2,
            mac: None,
        });
        assert_eq!(base.core(), v.core());
        assert_ne!(
            base.digest(),
            v.digest(),
            "mutant: restore omitted from digest"
        );
        variants.push(v);
        let mut v = base;
        v.ignore = Some(vec!["x".into()]);
        variants.push(v);
        for a in &variants {
            for b in &variants {
                assert_eq!(same_proof(a, b), a.digest() == b.digest());
            }
        }
        assert_eq!(variants[0].digest(), variants[1].digest());
        assert_eq!(variants[0].digest(), variants[2].digest());
        assert_eq!(variants[0].digest(), variants[3].digest());
        assert_eq!(variants[0].core(), variants[3].core());
        assert!(same_proof(&variants[0], &variants[3]));
        for changed in &variants[4..] {
            assert_ne!(variants[0].digest(), changed.digest());
        }
    }

    #[test]
    fn round_trips_and_keeps_newest_first() {
        let s = store("rt");
        s.save("k", proof("f:1")).unwrap();
        s.save("k", proof("f:2")).unwrap();
        let got = s.load("k");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].inputs[0].id, "f:2");
    }

    #[test]
    fn identical_proofs_are_not_duplicated_and_count_is_capped() {
        let s = store("cap");
        for i in 0..20 {
            s.save("k", proof(&format!("f:{i}"))).unwrap();
        }
        s.save("k", proof("f:19")).unwrap();
        assert_eq!(s.load("k").len(), MAX_PROOFS);
    }

    #[test]
    fn syncing_keeps_identical_inputs_from_distinct_platforms() {
        let a = store("provenance-a");
        let b = store("provenance-b");
        let first = proof("f:1");
        let mut second = first.clone();
        second.provenance.as_mut().unwrap().arch = "other-arch".into();
        let mut legacy = first.clone();
        legacy.provenance = None;
        a.save("k", first).unwrap();
        a.save("k", second).unwrap();
        a.save("k", legacy).unwrap();
        assert_eq!(a.load("k").len(), 3);
        let bytes = a.export("k").unwrap();
        let wire: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(wire["v"], PROOF_VERSION);
        assert_eq!(b.import("k", &bytes).unwrap(), 3);
        assert_eq!(b.import("k", &bytes).unwrap(), 0);
        let platforms = &b.list()[0].platforms;
        assert!(platforms.iter().any(|p| p.contains("other-arch")));
        assert!(platforms.iter().any(|p| p == "unknown"));
        assert_eq!(Store::key_of(&bytes).as_deref(), Some("k"));
        assert_eq!(Store::newest_created(&bytes), Some(1));
    }

    #[test]
    fn legacy_proof_resaves_byte_for_byte_without_duration() {
        let store = store("legacy-duration-bytes");
        let before = br#"{"v":9,"key":"k","proofs":[{"created":1,"argv":["x"],"cwd":null,"scope":null,"provenance":null,"env":{},"inputs":[{"path":"a","id":"f:1","oid":null}],"outputs":[],"removed":[],"ignore":null,"allow_network":null,"priors":[{"path":"prior","id":"f:2","oid":null}],"unplannable":[],"probes":{},"env_excluded":[]}]}"#;
        let old = ProofFile::decode(before).unwrap();
        assert_eq!(old.proofs[0].duration_ms, None);
        store.save("k", old.proofs[0].clone()).unwrap();
        assert_eq!(store.export("k").unwrap(), before);
    }

    #[test]
    fn import_enriches_matching_proofs_without_replacing_known_durations() {
        let local = store("duration-import-local");
        let remote = store("duration-import-remote");
        let original = proof("f:1");
        local.save("k", original.clone()).unwrap();
        let mut recorded = original.clone();
        recorded.created = 2;
        recorded.duration_ms = Some(1234);
        remote.save("k", recorded.clone()).unwrap();
        let bytes = remote.export("k").unwrap();

        let mut pending = vec![original.clone()];
        assert!(merge_import("k", &bytes, &mut pending).unwrap());
        assert_eq!(pending[0].duration_ms, Some(1234));
        assert!(!merge_import("k", &bytes, &mut pending).unwrap());
        assert_eq!(local.import("k", &bytes).unwrap(), 0);
        let loaded = local.load("k");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].created, original.created);
        assert_eq!(loaded[0].duration_ms, Some(1234));
        assert_eq!(loaded[0].digest(), original.digest());

        recorded.duration_ms = Some(0);
        remote.save("k", recorded).unwrap();
        assert_eq!(local.import("k", &remote.export("k").unwrap()).unwrap(), 0);
        assert_eq!(local.load("k")[0].duration_ms, Some(1234));
        remote.save("k", original).unwrap();
        assert_eq!(local.import("k", &remote.export("k").unwrap()).unwrap(), 0);
        assert_eq!(local.load("k")[0].duration_ms, Some(1234));

        local.save("k", proof("f:1")).unwrap();
        let mut zero = proof("f:1");
        zero.duration_ms = Some(0);
        remote.save("k", zero).unwrap();
        assert_eq!(local.import("k", &remote.export("k").unwrap()).unwrap(), 0);
        assert_eq!(local.load("k")[0].duration_ms, Some(0));
    }

    #[test]
    fn older_files_are_cold_on_load_and_import() {
        let old_store = store("legacy-cold");
        let local = store("legacy-import");
        local.save("k", proof("f:local")).unwrap();
        let local_before = local.export("k").unwrap();
        fs::create_dir_all(old_store.file("k").parent().unwrap()).unwrap();

        for version in 0..PROOF_VERSION {
            let mut old_proof = proof("f:old");
            old_proof.inputs[0].oid = Some(format!("sha1:{}", "1".repeat(40)));
            let file = ProofFile {
                v: version,
                key: "k".into(),
                proofs: vec![old_proof],
            };
            let bytes = serde_json::to_vec(&file).unwrap();
            fs::write(old_store.file("k"), &bytes).unwrap();
            assert!(old_store.load("k").is_empty(), "version {version}");
            assert!(old_store.list().is_empty(), "version {version}");
            assert_eq!(Store::key_of(&bytes).as_deref(), Some("k"));
            assert_eq!(local.import("k", &bytes).unwrap(), 0, "version {version}");
            assert_eq!(
                local.export("k").unwrap(),
                local_before,
                "version {version}"
            );
            assert!(local.import("wrong-key", &bytes).is_err());

            old_store.save("k", proof("f:new")).unwrap();
            let saved = old_store.load("k");
            assert_eq!(saved.len(), 1);
            assert_eq!(saved[0].inputs[0].id, "f:new");
            let wire: serde_json::Value =
                serde_json::from_slice(&old_store.export("k").unwrap()).unwrap();
            assert_eq!(wire["v"], PROOF_VERSION);
        }
    }

    #[test]
    fn tracer_fifteen_does_not_make_a_version_four_proof_current() {
        let old_store = store("old-format-new-tracer");
        let mut old = proof("f:old");
        old.provenance.as_mut().unwrap().version = 15;
        let bytes = serde_json::to_vec(&ProofFile {
            v: 4,
            key: "k".into(),
            proofs: vec![old],
        })
        .unwrap();
        fs::create_dir_all(old_store.file("k").parent().unwrap()).unwrap();
        fs::write(old_store.file("k"), &bytes).unwrap();
        assert!(old_store.load("k").is_empty());
        let other = store("old-format-new-tracer-import");
        assert_eq!(other.import("k", &bytes).unwrap(), 0);
    }

    #[test]
    fn relevance_evidence_is_part_of_the_proof_identity() {
        let store = store("environment-relevance-identity");
        let mut first = proof("f:1");
        first.env_relevance = Some(crate::env_relevance::EnvRelevance::default());
        let mut second = first.clone();
        second
            .env_relevance
            .as_mut()
            .unwrap()
            .reasons
            .insert("FOO".into(), "named in file config".into());
        assert_ne!(first.digest(), second.digest());
        store.save("k", first).unwrap();
        store.save("k", second).unwrap();
        assert_eq!(store.load("k").len(), 2);
    }

    #[test]
    fn future_files_are_not_loaded_or_imported() {
        let s = store("future");
        let file = ProofFile {
            v: PROOF_VERSION + 1,
            key: "k".into(),
            proofs: vec![proof("f:1")],
        };
        let bytes = serde_json::to_vec(&file).unwrap();
        fs::create_dir_all(s.file("k").parent().unwrap()).unwrap();
        fs::write(s.file("k"), &bytes).unwrap();
        assert!(s.load("k").is_empty());
        assert!(s.import("k", &bytes).is_err());
    }

    #[test]
    fn garbage_reads_as_no_proof() {
        let s = store("bad");
        s.save("k", proof("f:1")).unwrap();
        fs::write(s.file("k"), b"{not json").unwrap();
        assert!(s.load("k").is_empty());
    }

    #[test]
    fn stat_record_round_trips_and_ignores_foreign_or_corrupt_files() {
        let s = store("stats");
        let files = BTreeMap::from([(
            "src/a".to_string(),
            SeenStat {
                size: 4,
                mtime_s: -1,
                hash: "abc".into(),
                content: true,
            },
        )]);
        s.save_stats("k", &files).unwrap();
        assert_eq!(s.stats_checked("k").unwrap(), files);
        assert!(s.export("k").is_none());
        let path = s.stats_file("k");
        fs::write(&path, b"{not json").unwrap();
        assert!(s.stats_checked("k").unwrap().is_empty());
        fs::write(&path, br#"{"v":2,"key":"k","files":{}}"#).unwrap();
        assert!(s.stats_checked("k").unwrap().is_empty());
        fs::write(&path, br#"{"v":1,"key":"other","files":{}}"#).unwrap();
        assert!(s.stats_checked("k").unwrap().is_empty());
        fs::remove_file(&path).unwrap();
        assert!(s.stats_checked("k").unwrap().is_empty());
    }

    #[test]
    fn retained_on_save_matches_deduplication_and_capacity() {
        let proofs: Vec<_> = (0..8).map(|n| proof(&format!("f:{n}"))).collect();
        let added = proof("f:new");
        let kept: Vec<_> = retained_on_save(&proofs, &added)
            .map(|p| p.inputs[0].id.as_str())
            .collect();
        assert_eq!(kept, ["f:0", "f:1", "f:2", "f:3", "f:4", "f:5", "f:6"]);
        let duplicate = proof("f:3");
        let kept: Vec<_> = retained_on_save(&proofs, &duplicate)
            .map(|p| p.inputs[0].id.as_str())
            .collect();
        assert_eq!(kept, ["f:0", "f:1", "f:2", "f:4", "f:5", "f:6", "f:7"]);
    }

    #[test]
    fn same_key_writers_wait_for_the_proof_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        for action in ["save", "import", "forget"] {
            let s = store(&format!("locked-{action}"));
            s.save("k", proof("f:1")).unwrap();
            let bytes = s.export("k").unwrap();
            let guard = s.lock_key("k").unwrap();
            let dir = s.dir.clone();
            let (started_tx, started_rx) = mpsc::channel();
            let (done_tx, done_rx) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                let other = Store::new(dir);
                started_tx.send(()).unwrap();
                let result = match action {
                    "save" => other.save("k", proof("f:2")),
                    "import" => other.import("k", &bytes).map(|_| ()),
                    "forget" => other.forget("k").map(|_| ()),
                    _ => unreachable!(),
                };
                done_tx.send(result).unwrap();
            });
            started_rx.recv().unwrap();
            assert!(
                done_rx.recv_timeout(Duration::from_millis(200)).is_err(),
                "{action} did not wait for the lock"
            );
            drop(guard);
            done_rx
                .recv_timeout(Duration::from_secs(5))
                .unwrap()
                .unwrap();
            worker.join().unwrap();
            assert!(s.dir.join("locks/k.lock").exists());
        }
    }

    #[test]
    fn different_keys_do_not_share_a_proof_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let s = store("separate-locks");
        let guard = s.lock_key("a").unwrap();
        let dir = s.dir.clone();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            done_tx
                .send(Store::new(dir).save("b", proof("f:1")))
                .unwrap();
        });
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        drop(guard);
        worker.join().unwrap();
    }

    #[test]
    fn keys_with_the_same_sanitized_name_share_a_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let s = store("sanitized-lock");
        let guard = s.lock_key("a/b").unwrap();
        let dir = s.dir.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            done_tx
                .send(Store::new(dir).save("a_b", proof("f:1")))
                .unwrap();
        });
        started_rx.recv().unwrap();
        assert!(done_rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(guard);
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn forget_removes() {
        let s = store("forget");
        s.save("k", proof("f:1")).unwrap();
        assert!(s.forget("k").unwrap());
        assert!(!s.forget("k").unwrap());
    }

    #[test]
    fn excluded_names_round_trip_and_older_files_load_without_them() {
        let s = store("excluded");
        let mut p = proof("f:1");
        p.env_excluded = vec!["CI_COMMIT_SHA".into()];
        s.save("k", p).unwrap();
        assert_eq!(
            s.load("k")[0].env_excluded,
            vec!["CI_COMMIT_SHA".to_string()]
        );
        let older: Proof =
            serde_json::from_str(r#"{"created":1,"argv":["x"],"env":{},"inputs":[]}"#).unwrap();
        assert!(older.env_excluded.is_empty());
    }
}

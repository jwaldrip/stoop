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

use crate::sys::{create_store_dir_all, write_store_file, Stored};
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
    /// Hashed explicit dimensions or canonical matrix for an ordinary command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) command_identity: Option<String>,
    /// Receipt provenance only. Never enters the invocation key or runtime
    /// comparison, so the same work remains reusable in a different run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) actions_source: Option<String>,
    /// The operating system, architecture and tracer that made the observation.
    #[serde(default)]
    pub provenance: Option<Provenance>,
    /// Hashes of the effective environment captured for the run.
    pub env: BTreeMap<String, String>,
    /// The recorded relevance decision and its evidence for newly added names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) env_relevance: Option<crate::env_relevance::EnvRelevance>,
    pub inputs: Vec<Input>,
    /// The Git marker hides the name of a protected read. Keep the refusal
    /// without recording the name or adding it to the comparison.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) collapsed_protected_read: bool,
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
    /// What the command printed, kept as an output. It is not part of the proof's identity: it
    /// records what was written, not what was read or written to disk, and a new recording that
    /// matches an old proof replaces it, log included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<crate::log::LogRef>,
}

/// Transport details travel with this particular shared recording. They do
/// not change the command signature, the local proof or its manifest.
#[derive(Serialize, Deserialize)]
pub(crate) struct SharedProof<P = Proof> {
    v: u32,
    pub proof: P,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoded_argv: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_packs: Option<crate::outputs::OutputPacks>,
}

impl Proof {
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn shared_bytes(
        &self,
        argv: &[std::ffi::OsString],
        output_packs: Option<crate::outputs::OutputPacks>,
    ) -> Vec<u8> {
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
            output_packs,
        })
        .expect("proof serializes")
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn from_shared(bytes: &[u8]) -> Option<SharedProof> {
        let shared: SharedProof = serde_json::from_slice(bytes).ok()?;
        if let Some(packs) = &shared.output_packs {
            if !packs.valid_for(shared.proof.restore.as_ref()?) {
                return None;
            }
        }
        (shared.v == PROOF_VERSION && !shared.proof.has_unverifiable_evidence()).then_some(shared)
    }

    /// A legacy Git marker can stand for a real untracked read. It cannot
    /// establish whether a protected file has changed or disappeared.
    fn has_unverifiable_evidence(&self) -> bool {
        if self.collapsed_protected_read
            || self
                .inputs
                .iter()
                .any(|input| input.id == "a" && crate::capture_guard::protected_input(&input.path))
            || self.protected_dir_outside_inputs()
        {
            return true;
        }
        self.env_relevance.as_ref().is_some_and(|relevance| {
            relevance.runtime_hooks.is_some()
                || relevance.active_runtime_hooks.is_some()
                || relevance.hook_floor.is_none()
                || relevance.hook_enumeration_floor.is_none()
                || relevance
                    .hook_floor
                    .as_ref()
                    .is_some_and(|names| !names.is_empty())
                || relevance.hook_enumeration_floor == Some(true)
                || relevance.hook_floor_legacy
                || relevance.reasons.values().any(|reason| {
                    (reason.starts_with("read through the ") && reason.ends_with(" hook"))
                        || reason == "counted by an earlier runtime hook"
                        || reason == "enumerated through a runtime hook"
                })
        })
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

    // A missing leaf is not enough to repeat a successful create. Git can
    // treat an existing, untracked parent and a missing one identically.
    // Require a real directory at every level, never a link. At publication
    // an ancestor the command changed cannot establish its own prior state.
    pub(crate) fn protected_write_parents_match(&self, root: &Path) -> bool {
        let Some(priors) = &self.priors else {
            return true;
        };
        for prior in priors {
            if prior.id != "n" || !prior.path.contains('/') {
                continue;
            }
            if !crate::capture_guard::protected_input(&prior.path) {
                return false;
            }
            for (end, _) in prior.path.match_indices('/') {
                let parent = &prior.path[..end];
                if priors
                    .binary_search_by(|v| v.path.as_str().cmp(parent))
                    .is_ok()
                    || !fs::symlink_metadata(root.join(parent)).is_ok_and(|m| m.is_dir())
                {
                    return false;
                }
            }
        }
        true
    }

    /// Whether a prior or an output holds a directory by its name and permission bits (`pd:<mode>`). That
    /// kind describes a directory the run looked at, so only an input may hold one: a prior is the state
    /// before a write and an output is something the run wrote, and a name cannot establish either.
    pub(crate) fn protected_dir_outside_inputs(&self) -> bool {
        self.priors
            .iter()
            .flatten()
            .chain(&self.outputs)
            .any(|item| crate::input::protected_dir_mode(&item.id).is_some())
    }

    /// Whether the proof names a path beneath a directory it holds as `pd:<mode>`, in an input, a prior,
    /// an output or a removed path. Such a directory stands for its own name alone: no file, link or name
    /// beneath a protected directory travels with it, and dropping the observation would make the pass
    /// unsafe to reuse, so the proof is not shared at all.
    pub(crate) fn names_beneath_protected_dir(&self) -> bool {
        let held: BTreeSet<&str> = self
            .inputs
            .iter()
            .filter(|input| crate::input::protected_dir_mode(&input.id).is_some())
            .map(|input| input.path.as_str())
            .collect();
        if held.is_empty() {
            return false;
        }
        let beneath = |path: &str| {
            path.match_indices('/')
                .any(|(end, _)| held.contains(&path[..end]))
        };
        self.inputs
            .iter()
            .chain(self.priors.iter().flatten())
            .chain(&self.outputs)
            .any(|item| beneath(&item.path))
            || self.removed.iter().any(|path| beneath(path))
    }

    /// Index each start-state observation once, in the exact wire order.
    fn shared_inputs(&self) -> Option<BTreeMap<(&str, bool), &Input>> {
        // A directory kept by its name is an input and nothing else, and nothing the run saw beneath it
        // is kept with it. A recording that says otherwise is not one this client shares.
        if self.protected_dir_outside_inputs() || self.names_beneath_protected_dir() {
            return None;
        }
        let mut paths = BTreeMap::new();
        for input in self.inputs.iter().chain(self.priors.iter().flatten()) {
            if !crate::input::known_id(&input.id)
                || (crate::input::is_presence(&input.id)
                    && (input.oid.is_some() || input.oid_basis.is_some()))
            {
                return None;
            }
            let key = (input.path.as_str(), input.id.starts_with("dl:"));
            if paths
                .insert(key, input)
                .is_some_and(|old| old.id != input.id)
            {
                return None;
            }
        }
        Some(paths)
    }

    /// Build the indexed start-state pathset. Ambiguous or unknown facts stay local.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn shared_index(&self) -> Option<(crate::pass::Pathset, String)> {
        let paths = self.shared_inputs()?;
        let entries = paths
            .iter()
            .map(|(&(path, listed), input)| crate::pass::PathEntry {
                path: path.to_owned(),
                listed,
                presence: crate::input::is_presence(&input.id),
            })
            .collect::<Vec<_>>();
        let ids = paths
            .iter()
            .map(|(&(path, _), input)| (path, input.id.as_str()))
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
        if let Some(identity) = &self.command_identity {
            let closing = bytes.pop();
            debug_assert_eq!(closing, Some(b']'));
            bytes.extend_from_slice(b",{\"command_identity\":");
            serde_json::to_writer(&mut bytes, identity).expect("command identity serializes");
            bytes.extend_from_slice(b"}]");
        }
        if let Some(source) = &self.actions_source {
            bytes.pop();
            bytes.extend_from_slice(b",{\"actions_source\":");
            serde_json::to_writer(&mut bytes, source).expect("Actions receipt serializes");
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
pub(crate) fn actions_source(repo: &str, run: u64, attempt: u64, job: &str, sha: &str) -> String {
    let bytes = serde_json::to_vec(&("stoop-actions-v1", repo, run, attempt, job, sha))
        .expect("Actions producer fields serialize");
    blake3::hash(&bytes).to_hex().to_string()
}

pub(crate) fn current_actions_source() -> Option<String> {
    use crate::run::env_str;
    if !crate::run::env_switch("GITHUB_ACTIONS", true) {
        return None;
    }
    Some(actions_source(
        &env_str("GITHUB_REPOSITORY")?,
        env_str("GITHUB_RUN_ID")?.parse().ok()?,
        env_str("GITHUB_RUN_ATTEMPT")?.parse().ok()?,
        &env_str("GITHUB_JOB")?,
        &env_str("GITHUB_SHA")?,
    ))
}

/// Hash the canonical list, including directory listing mode.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_id(paths: &[crate::pass::PathEntry]) -> String {
    let bytes = serde_json::to_vec(paths).expect("pathset serializes");
    format!("ps-{}", blake3::hash(&bytes).to_hex())
}

#[cfg_attr(not(unix), allow(dead_code))]
fn content_id(ids: &[(&str, impl Serialize)]) -> String {
    let bytes = serde_json::to_vec(ids).expect("content identities serialize");
    format!("c-{}", blake3::hash(&bytes).to_hex())
}

/// Only these categories may leave the comparison. No paths, identities or OS errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PathsetError {
    InvalidEvidence,
    ParentPath,
    ProtectionMismatch,
    AbsolutePresence,
    ProtectedIdentity,
    PresenceIdentity,
    ListingIdentity,
    AbsenceIdentity,
    MissingIdentity,
    Unreadable,
}

#[cfg(unix)]
impl PathsetError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::InvalidEvidence => {
                "shared input or prior could not be verified (invalid-evidence)"
            }
            Self::ParentPath => "shared input or prior could not be verified (parent-path)",
            Self::ProtectionMismatch => {
                "shared input or prior could not be verified (protected-kind-mismatch)"
            }
            Self::AbsolutePresence => {
                "shared input or prior could not be verified (absolute-presence)"
            }
            Self::ProtectedIdentity => {
                "shared input or prior could not be verified (protected-identity-unavailable)"
            }
            Self::PresenceIdentity => {
                "shared input or prior could not be verified (presence-unavailable)"
            }
            Self::ListingIdentity => {
                "shared input or prior could not be verified (listing-unavailable)"
            }
            Self::AbsenceIdentity => {
                "shared input or prior could not be verified (absence-unavailable)"
            }
            Self::MissingIdentity => {
                "shared input or prior could not be verified (identity-unavailable)"
            }
            Self::Unreadable => "shared input or prior could not be verified (unreadable)",
        }
    }
}

/// The recording's index has already been checked against the candidate. One
/// changed identity rules it out without reading or hashing the remaining files.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_matches(root: &Path, proof: &Proof) -> Result<bool, PathsetError> {
    check_pathset(root, proof, |input, current| input.id == current)
}

/// Only a verified recording tells us how to observe each name. The public
/// pathset cannot distinguish a Git absence marker from a regular file.
fn check_pathset<'a>(
    root: &Path,
    proof: &'a Proof,
    mut matches: impl FnMut(&'a Input, String) -> bool,
) -> Result<bool, PathsetError> {
    let paths = proof.shared_inputs().ok_or(PathsetError::InvalidEvidence)?;
    if !proof.protected_write_parents_match(root) {
        return Err(PathsetError::ProtectedIdentity);
    }
    let ignore = crate::ignore::Ignore::recorded(proof.ignore.as_deref());
    let names = std::sync::OnceLock::new();
    for ((path, _), input) in paths {
        if Path::new(path)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(PathsetError::ParentPath);
        }
        let protected = crate::input::protected_id(&input.id)
            || crate::input::protected_dir_mode(&input.id).is_some();
        if !crate::input::protection_matches(path, &input.id) {
            return Err(PathsetError::ProtectionMismatch);
        }
        let presence = crate::input::is_presence(&input.id);
        if presence && Path::new(path).is_absolute() {
            return Err(PathsetError::AbsolutePresence);
        }
        let Some(id) = crate::input::current_id(root, input, &ignore, &names) else {
            return Err(if protected {
                PathsetError::ProtectedIdentity
            } else if presence {
                PathsetError::PresenceIdentity
            } else if input.id.starts_with("dl:") {
                PathsetError::ListingIdentity
            } else if input.id == "a" {
                PathsetError::AbsenceIdentity
            } else {
                PathsetError::MissingIdentity
            });
        };
        if id == "u" {
            return Err(PathsetError::Unreadable);
        }
        if !matches(input, id) {
            return Ok(false);
        }
    }
    Ok(true)
}

// The view tests need the complete content ID even when this recording differs.
#[cfg(test)]
fn pathset_content(root: &Path, proof: &Proof) -> Result<String, PathsetError> {
    let mut ids = Vec::with_capacity(proof.inputs.len());
    check_pathset(root, proof, |input, id| {
        ids.push((input.path.as_str(), id));
        true
    })?;
    Ok(content_id(&ids))
}

/// How many contents `pathset_view` lists before it settles for the likeliest one.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const MAX_VIEW_VARIANTS: usize = 256;

/// What a lookup can tell about a row from its path list alone, before it spends a download on the row.
/// A view only ever puts a row off or rules it out. A row it lets through still faces `pathset_matches`
/// and every check after it, so a view that is wrong can lose a hit but never grant one.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PathsetView {
    /// Every content the path list can have on this disk now, whatever kinds its recording held.
    Exact(std::collections::BTreeSet<String>),
    /// Too many combinations to list. Try Git absence for untracked names
    /// and the observed file for protected names before other combinations.
    Primary(String),
    /// The Git index could not be read, so nothing is ruled out.
    Unknown,
}

/// What a view says of one row.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admit {
    /// Check the row now.
    Now,
    /// Check the row after every other row.
    Later,
    /// The row cannot match: leave it unread.
    Never,
}

impl PathsetView {
    /// What to do with a row that carries `content`.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn admit(&self, content: &str) -> Admit {
        match self {
            Self::Exact(contents) if contents.contains(content) => Admit::Now,
            Self::Exact(_) => Admit::Never,
            Self::Primary(primary) if primary == content => Admit::Now,
            Self::Primary(_) => Admit::Later,
            Self::Unknown => Admit::Now,
        }
    }
}

/// The view of a path list on this disk. `paths` come from a recording that passed every check before
/// `pathset_content`, never from a blob nothing has vouched for. `abandoned` is asked between entries, and
/// `None` means it said yes. Listings use `ignore`, the current rules as a recording stores them: a
/// recording is only ever accepted under the same rules, and matching them does not depend on their order.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_view(
    root: &Path,
    paths: &[crate::pass::PathEntry],
    ignore: &crate::ignore::Ignore,
    obs: &mut crate::input::Observations,
    abandoned: &dyn Fn() -> bool,
) -> Option<PathsetView> {
    pathset_view_with(root, paths, ignore, obs, abandoned, &mut |_| None)
}

/// `pathset_view` of a checkout that answers `observed` for some entries and this
/// disk for the rest.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn pathset_view_with(
    root: &Path,
    paths: &[crate::pass::PathEntry],
    ignore: &crate::ignore::Ignore,
    obs: &mut crate::input::Observations,
    abandoned: &dyn Fn() -> bool,
    observed: &mut dyn FnMut(&crate::pass::PathEntry) -> Option<String>,
) -> Option<PathsetView> {
    let mut choices: Vec<Vec<String>> = Vec::with_capacity(paths.len());
    let rules = ignore.patterns().join("\n");
    for entry in paths {
        if abandoned() {
            return None;
        }
        if let Some(id) = observed(entry) {
            choices.push(vec![id]);
            continue;
        }
        match obs.ids(root, entry, ignore, &rules) {
            crate::input::EntryIds::Unknown => return Some(PathsetView::Unknown),
            // A failed read of the index leaves an id out for a reason that is not the disk's.
            crate::input::EntryIds::Ids(ids) if ids.is_empty() => {
                return Some(if obs.index_unreadable() {
                    PathsetView::Unknown
                } else {
                    PathsetView::Exact(Default::default())
                });
            }
            crate::input::EntryIds::Ids(ids) => choices.push(ids),
        }
    }
    if obs.index_unreadable() {
        return Some(PathsetView::Unknown);
    }
    let names: Vec<&str> = paths.iter().map(|entry| entry.path.as_str()).collect();
    let variants = choices
        .iter()
        .try_fold(1usize, |all, ids| all.checked_mul(ids.len()))
        .filter(|all| *all <= MAX_VIEW_VARIANTS);
    if variants.is_none() {
        // A protected file can also answer `n` for a previously observed
        // directory. Prefer its file identity, not the missing directory.
        // This only orders downloads: every other combination stays eligible.
        let primary = names
            .iter()
            .copied()
            .zip(&choices)
            .map(|(path, ids)| {
                let id = match ids.as_slice() {
                    [only] => only,
                    _ => ids
                        .iter()
                        .find(|id| *id == "a" || id.starts_with("pf:") || id.starts_with("px:"))?,
                };
                Some((path, id.as_str()))
            })
            .collect::<Option<Vec<_>>>();
        return Some(match primary {
            Some(ids) => PathsetView::Primary(content_id(&ids)),
            None => PathsetView::Unknown,
        });
    }
    let mut contents = std::collections::BTreeSet::new();
    let mut chosen = vec![0usize; choices.len()];
    loop {
        let ids: Vec<(&str, &str)> = names
            .iter()
            .copied()
            .zip(
                choices
                    .iter()
                    .zip(&chosen)
                    .map(|(ids, at)| ids[*at].as_str()),
            )
            .collect();
        contents.insert(content_id(&ids));
        // Step to the next combination, the last entry fastest.
        let mut place = chosen.len();
        loop {
            if place == 0 {
                return Some(PathsetView::Exact(contents));
            }
            place -= 1;
            chosen[place] += 1;
            if chosen[place] < choices[place].len() {
                break;
            }
            chosen[place] = 0;
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ProofFile {
    v: u32,
    key: String,
    proofs: Vec<Proof>,
}

impl ProofFile {
    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut file: Self = serde_json::from_slice(bytes).ok()?;
        file.proofs
            .retain(|proof| !proof.has_unverifiable_evidence());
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
    let mut file: ProofFile = serde_json::from_slice(bytes).map_err(|_| bad())?;
    if file.key != key || file.v > PROOF_VERSION {
        return Err(bad());
    }
    file.proofs
        .retain(|proof| !proof.has_unverifiable_evidence());
    Ok((file.v == PROOF_VERSION).then_some(file))
}

fn merge_imported(proofs: &mut Vec<Proof>, file: ProofFile) -> (usize, bool) {
    let mut added = 0;
    let mut enriched = false;
    for proof in file.proofs {
        if let Some(old) = proofs.iter_mut().find(|old| same_proof(old, &proof)) {
            if old.duration_ms.is_none() && proof.duration_ms.is_some() {
                old.duration_ms = proof.duration_ms;
                enriched = true;
            }
            if old.log.is_none() && proof.log.is_some() {
                old.log = proof.log;
                enriched = true;
            }
        } else {
            proofs.push(proof);
            added += 1;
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
    /// Size of the newest proof's stored log in bytes, when it has one.
    pub log: Option<u64>,
}

/// What a proof file keeps in the outputs store.
#[cfg(unix)]
pub(crate) enum OutputReference<'a> {
    /// The manifest of a captured set of files.
    Manifest(&'a str),
    /// The object that holds a log.
    Log(&'a str),
}

#[cfg(unix)]
fn is_hex_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn is_proof_digest(text: &str) -> bool {
    text.strip_prefix("p-").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

pub struct Store {
    dir: PathBuf,
}

/// What a relay payload kept of a store and what it left out.
#[cfg(unix)]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RelaySelection {
    pub keys: usize,
    pub proofs: usize,
    /// Proofs that ran for less than the minimum.
    pub short: usize,
    /// Proofs the capture guard refused.
    pub secret: usize,
    /// Proofs the capture guard refused because serialized proof text matched a secret.
    pub secret_text: usize,
    /// Proofs the capture guard refused because a recorded input or output path matched a path rule.
    pub secret_path: usize,
    /// The cache entries the kept proofs name: the digest of each set of outputs and of each log.
    /// A job that restores one of these proofs needs the entry, so they travel with the proofs.
    pub contents: std::collections::BTreeSet<String>,
    /// What the path guard refused in those proofs, by observation kind and rule class. Counts
    /// only: no name is kept.
    pub path_counts: crate::guard_diag::Counts,
}

/// What merging a relay payload added to a store.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct RelayMerge {
    pub keys: usize,
    /// Proofs the store did not have.
    pub proofs: usize,
    /// Files and keys refused or past a bound.
    pub refused: usize,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecretRefusal {
    None,
    Text,
    Path,
}

/// What the path guard refuses in a proof, counted by how the proof holds each name and the class
/// of rule that names it. A name is never part of a count. The result is empty exactly when the
/// proof is clean of path refusals: `relay_secret` decides on it.
#[cfg(unix)]
fn path_counts(
    guard: &std::sync::Arc<crate::capture_guard::Guard>,
    proof: &Proof,
) -> crate::guard_diag::Counts {
    use crate::guard_diag::{Counts, Kind, HIDDEN};
    let mut counts = Counts::default();
    if proof.collapsed_protected_read {
        counts.add(Kind::CollapsedParent, HIDDEN);
    }
    for item in &proof.inputs {
        // A directory kept by its name never travels in a relay payload, whatever the allowed paths
        // say about it: the allowance is for a file's bytes, and this kind holds none.
        if crate::input::protected_dir_mode(&item.id).is_some() {
            match crate::capture_guard::path_category(&item.path, false) {
                Some(category) => counts.add_path(Kind::TrackedInput, category),
                None => counts.add(Kind::TrackedInput, HIDDEN),
            }
            continue;
        }
        let Some(category) = guard.path_class(&item.path, false) else {
            continue;
        };
        // Only exact, repository-relative fingerprints can travel. A Git
        // marker, symlink target, protected output or external path cannot.
        if crate::capture_guard::protected_input(&item.path)
            && crate::input::protected_id(&item.id)
            && item.oid.is_none()
            && item.oid_basis.is_none()
        {
            continue;
        }
        let kind = if item.id == "n" {
            Kind::ObservedAbsent
        } else if item.id == "a" {
            Kind::UntrackedMarker
        } else if item.path.starts_with('/') {
            Kind::ExternalInput
        } else {
            Kind::TrackedInput
        };
        counts.add_path(kind, category);
    }
    for item in &proof.outputs {
        if let Some(category) = guard.path_class(&item.path, false) {
            counts.add_path(Kind::Output, category);
        }
    }
    counts
}

/// Whether the guard refuses anything a proof says: its text, or a path it read or wrote.
#[cfg(unix)]
fn relay_secret(
    guard: &std::sync::Arc<crate::capture_guard::Guard>,
    proof: &Proof,
) -> io::Result<SecretRefusal> {
    let text = serde_json::to_vec(proof).map_err(io::Error::other)?;
    if guard
        .scanner("proof")
        .is_some_and(|mut scanner| scanner.feed(&text).is_some())
    {
        return Ok(SecretRefusal::Text);
    }
    if !path_counts(guard, proof).is_empty() {
        return Ok(SecretRefusal::Path);
    }
    Ok(SecretRefusal::None)
}

#[cfg(unix)]
const MAX_RELAY_PROOF_FILE: u64 = 1_073_741_824;

#[cfg(unix)]
fn open_at_checked(
    parent: &File,
    name: &std::ffi::OsStr,
    flags: i32,
    mode: libc::c_uint,
) -> io::Result<File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;

    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid path component"))?;
    // SAFETY: `parent` is a live directory descriptor and `name` is NUL-terminated.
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
    // SAFETY: `fd` is a newly opened owned descriptor.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(unix)]
fn refused_at(proofs_dir: &File, key: &str) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let name = format!("{}.refused", sanitize(key));
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid refusal name"))?;
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `proofs_dir` is a live directory descriptor and `c_name` is NUL-terminated.
    if unsafe {
        libc::fstatat(
            proofs_dir.as_raw_fd(),
            c_name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        Ok(false)
    } else {
        Err(error)
    }
}

#[cfg(unix)]
fn read_proof_file_at(
    proofs_dir: &File,
    name: &std::ffi::OsStr,
    private_root: bool,
) -> io::Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    let file = match open_at_checked(
        proofs_dir,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
        0,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    // SAFETY: geteuid reads the effective user of this process.
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid || (!private_root && meta.mode() & 0o022 != 0) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "proof file is not owned by the effective user or is writable by other users",
        ));
    }
    if meta.len() > MAX_RELAY_PROOF_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof file exceeds the size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RELAY_PROOF_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RELAY_PROOF_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof file exceeds the size limit",
        ));
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
fn proofs_dir_entries(proofs_dir: &File) -> io::Result<Vec<std::ffi::OsString>> {
    use std::ffi::{CStr, OsString};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStringExt;

    // SAFETY: dup returns an owned descriptor passed to fdopendir.
    let duplicate = unsafe { libc::dup(proofs_dir.as_raw_fd()) };
    if duplicate < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duplicate` is a valid directory descriptor.
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        // SAFETY: fdopendir failed so `duplicate` is still owned here.
        unsafe {
            libc::close(duplicate);
        }
        return Err(io::Error::last_os_error());
    }
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` came from fdopendir.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let _guard = DirGuard(stream);
    let mut entries = Vec::new();
    loop {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let errno = unsafe { libc::__errno_location() };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let errno = unsafe { libc::__error() };
        // SAFETY: `errno` is thread-local and `stream` is live.
        let entry = unsafe {
            *errno = 0;
            libc::readdir(stream)
        };
        if entry.is_null() {
            let err = unsafe { *errno };
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err));
            }
            break;
        }
        // SAFETY: `entry` is valid and `d_name` is NUL-terminated.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        entries.push(OsString::from_vec(name.to_vec()));
    }
    entries.sort();
    Ok(entries)
}

#[cfg(unix)]
fn evaluate_relay_proof(
    proof: &Proof,
    min_ms: u64,
    guard: &std::sync::Arc<crate::capture_guard::Guard>,
    selection: &mut RelaySelection,
) -> io::Result<bool> {
    if min_ms > 0 && !proof.duration_ms.is_some_and(|ms| ms >= min_ms) {
        selection.short += 1;
        return Ok(false);
    }
    match relay_secret(guard, proof)? {
        SecretRefusal::Text => {
            selection.secret += 1;
            selection.secret_text += 1;
            return Ok(false);
        }
        SecretRefusal::Path => {
            selection.secret += 1;
            selection.secret_path += 1;
            selection.path_counts.merge(&path_counts(guard, proof));
            return Ok(false);
        }
        SecretRefusal::None => {}
    }
    if let Some(content) = proof.restore.as_ref().and_then(|r| r.content.as_deref()) {
        selection
            .contents
            .insert(content.strip_prefix("o-").unwrap_or(content).to_owned());
    }
    if let Some(content) = proof.log.as_ref().and_then(|log| log.content()) {
        selection.contents.insert(content);
    }
    Ok(true)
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
        && a.command_identity == b.command_identity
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

    pub(crate) fn file(&self, key: &str) -> PathBuf {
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
            match fs::DirBuilder::new().stored(&self.dir).create(&dir) {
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
            options.write(true).create_new(true).stored(&self.dir);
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
        create_store_dir_all(&self.dir, &dir)?;
        let ignore = self.dir.join(".gitignore");
        if !ignore.exists() {
            let _ = write_store_file(&self.dir, &ignore, "*\n");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .stored(&self.dir)
            .open(dir.join(format!("{}.lock", sanitize(key))))?;
        file.lock()?;
        Ok(file)
    }

    /// Bound contention after an expired lookup without following a substituted lock file.
    pub(crate) fn lock_key_until(&self, key: &str, deadline: Instant) -> io::Result<File> {
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;

        let dir = self.dir.join("locks");
        create_store_dir_all(&self.dir, &dir)?;
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .stored(&self.dir);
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
        create_store_dir_all(&self.dir, path.parent().unwrap())?;
        let body =
            serde_json::to_vec(&StatsFileRef { v: 1, key, files }).map_err(io::Error::other)?;
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        write_store_file(&self.dir, &tmp, body)?;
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
        create_store_dir_all(&self.dir, path.parent().unwrap())?;
        let ignore = self.dir.join(".gitignore");
        if !ignore.exists() {
            let _ = write_store_file(&self.dir, &ignore, "*\n");
        }
        let body = serde_json::to_vec(&ProofFile {
            v: PROOF_VERSION,
            key: key.to_string(),
            proofs,
        })
        .map_err(io::Error::other)?;
        let tmp = path.with_extension(format!("tmp{}", std::process::id()));
        write_store_file(&self.dir, &tmp, body)?;
        fs::rename(tmp, path)
    }

    /// Remove only the identity contradicted by a failed command. The caller holds the key lock.
    pub(crate) fn forget_signature_locked(&self, key: &str, signature: &str) -> io::Result<usize> {
        let mut proofs = self.load_checked(key)?;
        let before = proofs.len();
        proofs.retain(|proof| proof.signature(key) != signature);
        let removed = before - proofs.len();
        if removed != 0 {
            if proofs.is_empty() {
                self.forget_checked_locked(key)?;
            } else {
                self.write_proofs(key, proofs)?;
            }
        }
        Ok(removed)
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

    #[cfg(unix)]
    fn open_proofs_dir(&self) -> io::Result<Option<(File, bool)>> {
        use std::ffi::OsStr;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let dir: PathBuf = self.dir.components().collect();
        let root = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&dir)
        {
            Ok(root) => root,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let root_meta = root.metadata()?;
        // SAFETY: geteuid reads the effective user of this process.
        let uid = unsafe { libc::geteuid() };
        if !root_meta.is_dir() || root_meta.uid() != uid || root_meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "proof store is not owned by the effective user or is writable by other users",
            ));
        }
        let private_root = root_meta.mode() & 0o077 == 0;
        let proofs_dir = match open_at_checked(
            &root,
            OsStr::new("proofs"),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        ) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let proofs_meta = proofs_dir.metadata()?;
        if !proofs_meta.is_dir()
            || proofs_meta.uid() != uid
            || (!private_root && proofs_meta.mode() & 0o022 != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "proof directory is not owned by the effective user or is writable by other users",
            ));
        }
        Ok(Some((proofs_dir, private_root)))
    }

    #[cfg(unix)]
    fn write_proofs_private(&self, key: &str, mut proofs: Vec<Proof>) -> io::Result<()> {
        use std::ffi::{CString, OsStr};
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

        proofs.truncate(MAX_PROOFS);
        let dir: PathBuf = self.dir.components().collect();
        let root = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(&dir)
        {
            Ok(root) => root,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                    create_store_dir_all(&dir, parent)?;
                }
                match fs::DirBuilder::new().mode(0o700).create(&dir) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                OpenOptions::new()
                    .read(true)
                    .custom_flags(
                        libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                    .open(&dir)?
            }
            Err(error) => return Err(error),
        };
        let root_meta = root.metadata()?;
        // SAFETY: geteuid reads the effective user of this process.
        let uid = unsafe { libc::geteuid() };
        if !root_meta.is_dir() || root_meta.uid() != uid || root_meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "relay staging directory is unsafe",
            ));
        }
        let proofs_dir = match open_at_checked(
            &root,
            OsStr::new("proofs"),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0,
        ) {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let name = CString::new("proofs").unwrap();
                // SAFETY: `root` is an open directory fd and `name` is NUL-terminated.
                if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(err);
                    }
                }
                open_at_checked(
                    &root,
                    OsStr::new("proofs"),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                    0,
                )?
            }
            Err(error) => return Err(error),
        };
        let proofs_meta = proofs_dir.metadata()?;
        if !proofs_meta.is_dir() || proofs_meta.uid() != uid || proofs_meta.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "relay proofs staging directory is unsafe",
            ));
        }
        let body = serde_json::to_vec(&ProofFile {
            v: PROOF_VERSION,
            key: key.to_string(),
            proofs,
        })
        .map_err(io::Error::other)?;
        let final_name = format!("{}.json", sanitize(key));
        let tmp_name = format!(
            "{}.tmp{}-{}",
            sanitize(key),
            std::process::id(),
            REFUSAL_SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let mut tmp_file = open_at_checked(
            &proofs_dir,
            OsStr::new(&tmp_name),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
            0o600,
        )?;
        let write_result = tmp_file.write_all(&body);
        drop(tmp_file);
        if let Err(error) = write_result {
            if let Ok(c_tmp) = CString::new(tmp_name.as_bytes()) {
                // SAFETY: `proofs_dir` is live and `c_tmp` is NUL-terminated.
                unsafe {
                    libc::unlinkat(proofs_dir.as_raw_fd(), c_tmp.as_ptr(), 0);
                }
            }
            return Err(error);
        }
        let c_tmp = CString::new(tmp_name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid staging name"))?;
        let c_final = CString::new(final_name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid proof filename"))?;
        // SAFETY: `proofs_dir` is live and both CStrings are NUL-terminated.
        if unsafe {
            libc::renameat(
                proofs_dir.as_raw_fd(),
                c_tmp.as_ptr(),
                proofs_dir.as_raw_fd(),
                c_final.as_ptr(),
            )
        } != 0
        {
            let err = io::Error::last_os_error();
            unsafe {
                libc::unlinkat(proofs_dir.as_raw_fd(), c_tmp.as_ptr(), 0);
            }
            return Err(err);
        }
        Ok(())
    }

    /// Copies into `into` the proofs a job on another ref could use to skip: each ran for at least
    /// `min_ms` (where `0` includes instant and unmeasured proofs), and nothing in it is a value or
    /// a path the capture guard refuses. A relay payload is readable by everyone who can read the
    /// repository's artifacts, so a proof that carries a credential-shaped argument or names a secret
    /// file stays behind.
    #[cfg(unix)]
    pub(crate) fn select_for_relay(
        &self,
        into: &Store,
        min_ms: u64,
        guard: &std::sync::Arc<crate::capture_guard::Guard>,
    ) -> io::Result<RelaySelection> {
        let mut selection = RelaySelection::default();
        let Some((proofs_dir, private_root)) = self.open_proofs_dir()? else {
            return Ok(selection);
        };
        for name in proofs_dir_entries(&proofs_dir)? {
            let Some(filename) = name.to_str().filter(|name| name.ends_with(".json")) else {
                continue;
            };
            let Some(bytes) = read_proof_file_at(&proofs_dir, &name, private_root)? else {
                continue;
            };
            let Some(file) = ProofFile::decode(&bytes) else {
                continue;
            };
            if format!("{}.json", sanitize(&file.key)) != filename {
                continue;
            }
            if refused_at(&proofs_dir, &file.key)? {
                continue;
            }
            let mut kept = Vec::new();
            for proof in file.proofs {
                if evaluate_relay_proof(&proof, min_ms, guard, &mut selection)? {
                    kept.push(proof);
                }
            }
            if kept.is_empty() {
                continue;
            }
            selection.keys += 1;
            selection.proofs += kept.len();
            into.write_proofs_private(&file.key, kept)?;
        }
        Ok(selection)
    }

    /// Selects the single stored proof for exact `key` and `digest`, without packing history or
    /// reading unrelated proof files.
    #[cfg(unix)]
    pub(crate) fn select_proof_for_relay(
        &self,
        into: &Store,
        key: &str,
        digest: &str,
        min_ms: u64,
        guard: &std::sync::Arc<crate::capture_guard::Guard>,
    ) -> io::Result<(RelaySelection, Option<Proof>)> {
        use std::ffi::OsStr;

        if !is_proof_digest(digest) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid proof digest",
            ));
        }
        let mut selection = RelaySelection::default();
        let Some((proofs_dir, private_root)) = self.open_proofs_dir()? else {
            return Ok((selection, None));
        };
        if refused_at(&proofs_dir, key)? {
            return Ok((selection, None));
        }
        let filename = format!("{}.json", sanitize(key));
        let Some(bytes) = read_proof_file_at(&proofs_dir, OsStr::new(&filename), private_root)?
        else {
            return Ok((selection, None));
        };
        let Some(file) = ProofFile::decode(&bytes) else {
            return Ok((selection, None));
        };
        if file.key != key {
            return Ok((selection, None));
        }
        let Some(proof) = file
            .proofs
            .into_iter()
            .find(|proof| proof.digest() == digest)
        else {
            return Ok((selection, None));
        };
        if !evaluate_relay_proof(&proof, min_ms, guard, &mut selection)? {
            return Ok((selection, None));
        }
        selection.keys = 1;
        selection.proofs = 1;
        into.write_proofs_private(key, vec![proof.clone()])?;
        Ok((selection, Some(proof)))
    }

    /// Give the next peer candidate one slot even if eight newer, nonmatching
    /// results are already cached. A different replay log can rescue a match
    /// whose local log was evicted. Never clear a local failure marker here.
    pub(crate) fn merge_peer(&self, from: &Path, key: &str) -> io::Result<RelayMerge> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "expected one peer proof");
        let path = Store::new(from.to_path_buf()).file(key);
        let bytes = read_checked(&path)?.ok_or_else(invalid)?;
        let mut file = import_file(key, &bytes)?.ok_or_else(invalid)?;
        if file.proofs.len() != 1 {
            return Err(invalid());
        }
        let candidate = file.proofs.pop().ok_or_else(invalid)?;
        self.merge_candidate(key, candidate)
    }

    /// The caller has checked the managed object's digest, signature and source.
    /// A remote read never clears a local failure, even if it raced the import.
    #[cfg(any(unix, test))]
    pub(crate) fn import_verified(&self, key: &str, proof: Proof) -> io::Result<()> {
        if proof.has_unverifiable_evidence() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unverifiable proof",
            ));
        }
        if self.merge_candidate(key, proof)?.refused != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "command pass refused",
            ));
        }
        Ok(())
    }

    fn merge_candidate(&self, key: &str, candidate: Proof) -> io::Result<RelayMerge> {
        let _guard = self.lock_key(key)?;
        if self.is_refused(key)? {
            return Ok(RelayMerge {
                refused: 1,
                ..RelayMerge::default()
            });
        }
        let mut proofs = self.load_checked(key)?;
        let duplicate = proofs.iter().any(|old| {
            same_proof(old, &candidate)
                && old.actions_source == candidate.actions_source
                && (candidate.shell_identity.is_some() || old.argv == candidate.argv)
                && old.log.as_ref().map(|l| &l.object) == candidate.log.as_ref().map(|l| &l.object)
        });
        if !duplicate {
            // Local saves prepend in arrival order, not timestamp order.
            proofs.sort_by_key(|p| std::cmp::Reverse(p.created));
            proofs.truncate(MAX_PROOFS - 1);
            let position = proofs.partition_point(|p| p.created >= candidate.created);
            proofs.insert(position, candidate);
            self.write_proofs(key, proofs)?;
        }
        Ok(RelayMerge {
            keys: 1,
            proofs: usize::from(!duplicate),
            refused: 0,
        })
    }

    /// Merges the proofs of a relay payload (`from/proofs/*.json`) into this store, newest first
    /// per key. Anything that is not a regular proof file for its own name is refused, and the
    /// payload is bounded, so a hostile artifact can add proofs but nothing else.
    pub(crate) fn merge_relay(&self, from: &Path) -> io::Result<RelayMerge> {
        const MAX_FILES: usize = 4096;
        const MAX_BYTES: u64 = 64 * 1024 * 1024;
        let mut merge = RelayMerge::default();
        let mut total = 0u64;
        let entries = match fs::read_dir(from.join("proofs")) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(merge),
            Err(error) => return Err(error),
        };
        for (index, entry) in entries.enumerate() {
            let entry = entry?;
            if index >= MAX_FILES {
                merge.refused += 1;
                continue;
            }
            let name = entry.file_name();
            let Some(name) = name.to_str().filter(|name| name.ends_with(".json")) else {
                continue;
            };
            let bytes = match read_checked(&entry.path()) {
                Ok(Some(bytes)) => bytes,
                _ => {
                    merge.refused += 1;
                    continue;
                }
            };
            total += bytes.len() as u64;
            let key = Self::key_of(&bytes);
            let Some(key) = key.filter(|key| format!("{}.json", sanitize(key)) == name) else {
                merge.refused += 1;
                continue;
            };
            if total > MAX_BYTES {
                merge.refused += 1;
                continue;
            }
            match self.import(&key, &bytes) {
                Ok(added) => {
                    merge.keys += 1;
                    merge.proofs += added;
                }
                Err(_) => merge.refused += 1,
            }
        }
        Ok(merge)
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

    /// Reports the stored things a proof file keeps alive: each captured set's manifest and each
    /// log's object. Older proof formats contribute no marks, but must still have a valid
    /// envelope. Current proofs use the same decoder as a lookup. Future versions refuse.
    #[cfg(unix)]
    pub(crate) fn visit_output_references(
        bytes: &[u8],
        filename: &str,
        mut mark: impl FnMut(OutputReference<'_>) -> io::Result<()>,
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
            if let Some(restore) = &proof.restore {
                let hash = restore
                    .manifest
                    .strip_prefix("m-")
                    .filter(|hash| is_hex_digest(hash))
                    .ok_or_else(invalid)?;
                mark(OutputReference::Manifest(hash))?;
            }
            if let Some(log) = &proof.log {
                log.validate().map_err(|_| invalid())?;
                if let Some(object) = log.object.as_deref() {
                    mark(OutputReference::Log(object))?;
                }
            }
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
                        log: p.log.as_ref().map(|log| log.size),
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
            command_identity: None,
            actions_source: None,
            provenance: Some(Provenance::overlay()),
            env: BTreeMap::new(),
            collapsed_protected_read: false,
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
            log: None,
        }
    }

    #[test]
    fn contradiction_removes_only_the_same_signature() {
        let store = store("contradicted-signature");
        let a = proof("f:a");
        let b = proof("f:b");
        store.save("key", a.clone()).unwrap();
        store.save("key", b.clone()).unwrap();
        store.save("sibling", b.clone()).unwrap();

        let guard = store.lock_key("key").unwrap();
        assert_eq!(
            store
                .forget_signature_locked("key", &b.signature("key"))
                .unwrap(),
            1
        );
        drop(guard);
        assert_eq!(
            store.load_checked("key").unwrap()[0].signature("key"),
            a.signature("key")
        );
        assert_eq!(store.load_checked("sibling").unwrap().len(), 1);

        let guard = store.lock_key("key").unwrap();
        assert_eq!(
            store
                .forget_signature_locked("key", &a.signature("key"))
                .unwrap(),
            1
        );
        drop(guard);
        assert!(store.load_checked("key").unwrap().is_empty());
        assert_eq!(store.load_checked("sibling").unwrap().len(), 1);
        let _ = fs::remove_dir_all(store.path());
    }

    /// A proof is named by when it was made and what its first input held.
    fn identities(proofs: &[Proof]) -> Vec<(u64, String)> {
        proofs
            .iter()
            .map(|proof| (proof.created, proof.inputs[0].id.clone()))
            .collect()
    }

    #[cfg(unix)]
    fn relay_guard() -> std::sync::Arc<crate::capture_guard::Guard> {
        std::sync::Arc::new(crate::capture_guard::Guard::new(Vec::new(), None, None).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn a_relay_payload_keeps_only_long_proofs_without_secrets() {
        let local = store("relay-select-from");
        let payload = store("relay-select-into");
        let named = |digit: &str| crate::log::LogRef {
            v: 1,
            created: 1,
            object: Some(digit.repeat(64)),
            size: 10,
            bytes: 10,
            elided: 0,
        };
        let mut long = proof("long");
        long.duration_ms = Some(90_000);
        long.log = Some(named("a"));
        long.restore = Some(crate::outputs::Restore {
            v: 1,
            roots: vec!["out".into()],
            manifest: format!("m-{}", "b".repeat(64)),
            entries: 1,
            bytes: 1,
            mac: None,
            content: Some(format!("o-{}", "c".repeat(64))),
            derived: false,
        });
        let mut short = proof("short");
        short.duration_ms = Some(2_000);
        short.log = Some(named("d"));
        let mut unknown = proof("unknown");
        unknown.duration_ms = None;
        let mut leaking = proof("leaking");
        leaking.duration_ms = Some(90_000);
        leaking.argv = vec![
            "deploy".into(),
            "--token".into(),
            format!("ghp_{}", "A".repeat(40)),
        ];
        let mut secret_path = proof("path");
        secret_path.duration_ms = Some(90_000);
        secret_path.inputs[0].path = ".env".into();
        local.save("keeps", long.clone()).unwrap();
        local.save("mixed", short).unwrap();
        local.save("mixed", unknown).unwrap();
        local.save("leaks", leaking).unwrap();
        local.save("secret-path", secret_path).unwrap();

        let selection = local
            .select_for_relay(&payload, 60_000, &relay_guard())
            .unwrap();
        assert_eq!(
            selection,
            RelaySelection {
                keys: 1,
                proofs: 1,
                short: 2,
                secret: 2,
                secret_text: 1,
                secret_path: 1,
                // The set of outputs and the log the kept proof names, and nothing a left-out
                // proof names.
                contents: ["c".repeat(64), crate::log::object_content(&"a".repeat(64))]
                    .into_iter()
                    .collect(),
                path_counts: crate::guard_diag::Counts::parse("tracked-input/env-file=1").unwrap(),
            }
        );
        assert_eq!(identities(&payload.load("keeps")), identities(&[long]));
        for key in ["mixed", "leaks", "secret-path"] {
            assert!(payload.load(key).is_empty(), "{key} must not be relayed");
        }
        // Only proofs are packed: nothing else of the stock store comes along.
        let packed: Vec<_> = fs::read_dir(payload.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            packed
                .iter()
                .all(|name| name == "proofs" || name == ".gitignore"),
            "{packed:?}"
        );
        let _ = fs::remove_dir_all(local.path());
        let _ = fs::remove_dir_all(payload.path());
    }

    #[cfg(unix)]
    #[test]
    fn relay_requires_bound_inputs_and_still_checks_text_and_outputs() {
        let guard = relay_guard();
        let mut p = proof("a");
        p.inputs[0].path = ".npmrc".into();
        assert!(p.has_unverifiable_evidence());
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
        let old_digest = p.digest();
        p.inputs[0].id = "n".into();
        assert_ne!(p.digest(), old_digest);
        assert!(!p.has_unverifiable_evidence());
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::None);

        let source = store("observed-config");
        let payload = store("observed-config-payload");
        source.save("key", p.clone()).unwrap();
        let selection = source.select_for_relay(&payload, 0, &guard).unwrap();
        assert_eq!(selection.proofs, 1);
        assert_eq!(payload.load("key")[0].inputs, p.inputs);
        let _ = fs::remove_dir_all(source.path());
        let _ = fs::remove_dir_all(payload.path());

        p.collapsed_protected_read = true;
        assert!(p.has_unverifiable_evidence());
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
        p.collapsed_protected_read = false;
        p.outputs.push(p.inputs[0].clone());
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
        p.outputs.clear();
        for id in ["f:1", "pf:1", "l:/outside", "d", "pd", "pd:0755", "u"] {
            p.inputs[0].id = id.into();
            assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
        }
        for id in [
            "n".to_owned(),
            format!("pf:{}", "a".repeat(64)),
            format!("px:{}", "b".repeat(64)),
        ] {
            p.inputs[0].id = id;
            for name in ["sub/.npmrc", ".env.private", "src/credentials.ts"] {
                p.inputs[0].path = name.into();
                assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::None);
            }
            for name in ["/other/.npmrc", "../.env", "dir/../.env", "C:/folder/.env"] {
                p.inputs[0].path = name.into();
                assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
            }
        }
        p.inputs[0].path = ".npmrc".into();
        p.argv.push(format!("ghp_{}", "A".repeat(40)));
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Text);
    }

    #[cfg(unix)]
    #[test]
    fn path_counts_say_how_the_proof_held_each_protected_name_and_hold_no_name() {
        use crate::guard_diag::Counts;
        let guard = relay_guard();
        let counts = |p: &Proof| path_counts(&guard, p).render();
        let item = |path: &str, id: &str| Input {
            path: path.into(),
            id: id.into(),
            oid: None,
            oid_basis: None,
        };

        let mut p = proof("a");
        p.inputs = vec![
            item("src/credentials_helper.rs", "f:1"),
            item("tests/fixtures/leaf.pem", "f:2"),
            item("/home/runner/.npmrc", "f:3"),
            item(".env.local", "a"),
            item("package.json", "f:4"),
        ];
        p.outputs = vec![item("out/key.p12", "f:5"), item("out/ok.txt", "f:6")];
        assert_eq!(
            counts(&p),
            "external-input/credential-config=1, output/key-material=1, \
             tracked-input/credentials-name=1, tracked-input/key-material=1, \
             untracked-marker/env-file=1"
        );

        // Only a real negative witness can travel. A Git-only marker cannot.
        let mut p = proof("a");
        p.inputs = vec![item(".env.local", "n"), item("sub/.npmrc", "a")];
        assert_eq!(counts(&p), "untracked-marker/credential-config=1");
        p.inputs[1].id = "n".into();
        assert_eq!(counts(&p), "");
        p.inputs[1].oid = Some("0".repeat(40));
        assert_eq!(counts(&p), "observed-absent/credential-config=1");

        // A protected read the Git marker collapsed keeps no name and so has no class.
        let mut p = proof("a");
        p.collapsed_protected_read = true;
        assert_eq!(counts(&p), "collapsed-parent/hidden=1");

        // The decision and the counts cannot disagree, and a path the user allowed counts nothing.
        let allowed = std::sync::Arc::new(
            crate::capture_guard::Guard::new(Vec::new(), Some("*.pem"), None).unwrap(),
        );
        let mut p = proof("a");
        p.inputs = vec![item("leaf.pem", "f:1")];
        assert_eq!(relay_secret(&guard, &p).unwrap(), SecretRefusal::Path);
        assert_eq!(relay_secret(&allowed, &p).unwrap(), SecretRefusal::None);
        assert_eq!(path_counts(&allowed, &p), Counts::default());

        // A directory kept by its name and bits counts as a tracked input of its class, and no allowed
        // path excuses it.
        let allow_dir = std::sync::Arc::new(
            crate::capture_guard::Guard::new(Vec::new(), Some("credentials-dir"), None).unwrap(),
        );
        let mut p = proof("a");
        p.inputs = vec![
            item("credentials-dir", "pd:0755"),
            item("package.json", "f:1"),
        ];
        assert_eq!(counts(&p), "tracked-input/credentials-name=1");
        assert_eq!(path_counts(&allow_dir, &p), path_counts(&guard, &p));
        assert_eq!(relay_secret(&allow_dir, &p).unwrap(), SecretRefusal::Path);

        // Negative control: no name, not even a fragment, appears in what is rendered.
        let mut p = proof("a");
        p.inputs = vec![
            item("zz-private-name/credentials.json", "f:1"),
            item("zz-private-name/.env", "a"),
            item("zz-private-name/credentials-dir", "pd:0755"),
        ];
        p.outputs = vec![item("zz-private-name/server.key", "f:2")];
        let text = counts(&p);
        assert!(!text.contains("zz") && !text.contains("private"), "{text}");
        assert!(Counts::parse(&text).is_some(), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn relay_zero_minimum_keeps_unmeasured_and_instant_proofs_and_separates_refusal_reasons() {
        let local = store("relay-zero-min-from");
        let payload = store("relay-zero-min-into");
        let mut unmeasured = proof("f:1");
        unmeasured.duration_ms = None;
        let mut instant = proof("f:2");
        instant.duration_ms = Some(0);
        let mut text_secret = proof("f:3");
        text_secret.duration_ms = Some(0);
        text_secret.argv = vec![format!("ghp_{}", "A".repeat(40))];
        let mut path_secret = proof("f:4");
        path_secret.duration_ms = None;
        path_secret.inputs[0].path = ".env".into();

        local.save("unmeasured", unmeasured.clone()).unwrap();
        local.save("instant", instant.clone()).unwrap();
        local.save("text-secret", text_secret).unwrap();
        local.save("path-secret", path_secret).unwrap();

        let selection = local.select_for_relay(&payload, 0, &relay_guard()).unwrap();
        assert_eq!(
            selection,
            RelaySelection {
                keys: 2,
                proofs: 2,
                short: 0,
                secret: 2,
                secret_text: 1,
                secret_path: 1,
                contents: Default::default(),
                path_counts: crate::guard_diag::Counts::parse("tracked-input/env-file=1").unwrap(),
            }
        );
        assert_eq!(
            identities(&payload.load("unmeasured")),
            identities(&[unmeasured])
        );
        assert_eq!(identities(&payload.load("instant")), identities(&[instant]));
        let _ = fs::remove_dir_all(local.path());
        let _ = fs::remove_dir_all(payload.path());
    }

    #[cfg(unix)]
    #[test]
    fn select_proof_for_relay_matches_exact_key_and_digest_without_history_or_substitution() {
        let local = store("relay-selected-from");
        let payload = store("relay-selected-into");
        let named = |digit: &str| crate::log::LogRef {
            v: 1,
            created: 1,
            object: Some(digit.repeat(64)),
            size: 10,
            bytes: 10,
            elided: 0,
        };
        let mut old_history = proof("f:old");
        old_history.created = 10;
        old_history.duration_ms = Some(500);
        let mut target = proof("f:target");
        target.created = 20;
        target.duration_ms = None;
        target.log = Some(named("a"));
        let digest = target.digest();

        local.save("a/b", old_history).unwrap();
        local.save("a/b", target.clone()).unwrap();

        // Sanitized key collision (`a:b` -> `a_b.json`) must not match `a/b`.
        let (collided, picked) = local
            .select_proof_for_relay(&payload, "a:b", &digest, 0, &relay_guard())
            .unwrap();
        assert_eq!(collided, RelaySelection::default());
        assert!(picked.is_none());
        assert!(!payload.path().exists());

        // Non-matching digest under the right key must not match.
        let (missed, picked) = local
            .select_proof_for_relay(
                &payload,
                "a/b",
                &format!("p-{}", "0".repeat(32)),
                0,
                &relay_guard(),
            )
            .unwrap();
        assert_eq!(missed, RelaySelection::default());
        assert!(picked.is_none());

        // Exact key and digest packs only the matching proof (not history).
        let (matched, picked) = local
            .select_proof_for_relay(&payload, "a/b", &digest, 0, &relay_guard())
            .unwrap();
        assert_eq!(matched.keys, 1);
        assert_eq!(matched.proofs, 1);
        assert_eq!(picked.unwrap().digest(), digest);
        let packed = payload.load("a/b");
        assert_eq!(packed.len(), 1);
        assert_eq!(packed[0].digest(), digest);
        let _ = fs::remove_dir_all(payload.path());

        // Two entries with the same digest but different duration/log: newest wins and older
        // cannot substitute when newest is filtered out.
        let mut newest = proof("f:same");
        newest.created = 50;
        newest.duration_ms = Some(100);
        newest.log = Some(named("b"));
        let mut older = proof("f:same");
        older.created = 40;
        older.duration_ms = Some(90_000);
        older.log = Some(named("c"));
        let same_digest = newest.digest();
        let file_bytes = serde_json::to_vec(&ProofFile {
            v: PROOF_VERSION,
            key: "dup".into(),
            proofs: vec![newest, older],
        })
        .unwrap();
        fs::write(local.file("dup"), file_bytes).unwrap();
        let (sel, picked) = local
            .select_proof_for_relay(&payload, "dup", &same_digest, 0, &relay_guard())
            .unwrap();
        assert_eq!(sel.proofs, 1);
        assert_eq!(
            picked.unwrap().log.as_ref().unwrap().object.as_deref(),
            Some("b".repeat(64).as_str())
        );
        let _ = fs::remove_dir_all(payload.path());

        let (filtered, picked) = local
            .select_proof_for_relay(&payload, "dup", &same_digest, 60_000, &relay_guard())
            .unwrap();
        assert_eq!(filtered.proofs, 0);
        assert_eq!(filtered.short, 1);
        assert!(picked.is_none());

        // Symlinked proof file is refused, never followed.
        let outside = local.path().join("outside.json");
        fs::write(&outside, fs::read(local.file("dup")).unwrap()).unwrap();
        let linked = store("relay-selected-linked");
        fs::create_dir_all(linked.file("dup").parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, linked.file("dup")).unwrap();
        assert!(linked
            .select_proof_for_relay(&payload, "dup", &same_digest, 0, &relay_guard())
            .is_err());

        let _ = fs::remove_dir_all(local.path());
        let _ = fs::remove_dir_all(payload.path());
        let _ = fs::remove_dir_all(linked.path());
    }

    #[test]
    fn merging_a_relay_payload_adds_proofs_per_key_and_refuses_misnamed_files() {
        let sender = store("relay-merge-from");
        let receiver = store("relay-merge-into");
        let mut theirs = proof("theirs");
        theirs.created = 50;
        let mut ours = proof("ours");
        ours.created = 10;
        sender.save("same", theirs.clone()).unwrap();
        sender.save("only-theirs", proof("other")).unwrap();
        receiver.save("same", ours.clone()).unwrap();
        // A file whose key does not match its name is a way to plant a proof under another key.
        fs::copy(
            sender.path().join("proofs/only-theirs.json"),
            sender.path().join("proofs/another-name.json"),
        )
        .unwrap();
        fs::write(sender.path().join("proofs/not-json.json"), b"{").unwrap();

        let merged = receiver.merge_relay(sender.path()).unwrap();
        assert_eq!(
            merged,
            RelayMerge {
                keys: 2,
                proofs: 2,
                refused: 2
            }
        );
        assert_eq!(
            identities(&receiver.load("same")),
            identities(&[theirs.clone(), ours.clone()])
        );
        assert_eq!(receiver.load("only-theirs").len(), 1);
        assert!(receiver.load("another-name").is_empty());

        // The same payload again adds nothing.
        let again = receiver.merge_relay(sender.path()).unwrap();
        assert_eq!(again.proofs, 0);
        // A payload with no proofs directory is an empty merge, not an error.
        assert_eq!(
            receiver
                .merge_relay(&sender.path().join("missing"))
                .unwrap(),
            RelayMerge::default()
        );
        let _ = fs::remove_dir_all(sender.path());
        let _ = fs::remove_dir_all(receiver.path());
    }

    #[test]
    fn peer_import_preserves_an_older_replay_candidate_but_never_clears_a_refusal() {
        let sender = store("peer-one-source");
        let receiver = store("peer-one-target");
        let mut other = logged(proof("match"), 'a');
        other.created = 33;
        receiver.save("k", other.clone()).unwrap();
        for i in 1..MAX_PROOFS {
            let mut different = proof(&format!("different-{i}"));
            different.created = 32 - i as u64;
            receiver.save("k", different).unwrap();
        }
        let mut incoming = logged(proof("match"), 'b');
        incoming.created = 1;
        sender.save("k", incoming.clone()).unwrap();
        assert!(receiver.merge_peer(sender.path(), "wrong").is_err());
        assert_eq!(receiver.merge_peer(sender.path(), "k").unwrap().proofs, 1);
        let got = receiver.load("k");
        assert_eq!(got.len(), MAX_PROOFS);
        assert!(got.iter().any(|p| p.log == other.log));
        assert!(got.iter().any(|p| p.log == incoming.log));
        assert_eq!(receiver.merge_peer(sender.path(), "k").unwrap().proofs, 0);
        receiver.mark_refused("k").unwrap();
        assert_eq!(receiver.merge_peer(sender.path(), "k").unwrap().refused, 1);
        assert_eq!(
            receiver.import_verified("k", incoming).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(receiver.is_refused("k").unwrap());
        sender.save("k", proof("additional")).unwrap();
        assert!(receiver.merge_peer(sender.path(), "k").is_err());
        let _ = fs::remove_dir_all(sender.path());
        let _ = fs::remove_dir_all(receiver.path());
    }

    #[test]
    fn shared_identifiers_bind_inputs_and_exclude_result_details() {
        let root = std::env::temp_dir().join(format!("stoop-shared-index-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a"), b"one").unwrap();
        let id = crate::input::identify(&root.join("a"), true, false).unwrap();
        let original = proof(&id);
        let (_, content) = original.shared_index().unwrap();
        assert_eq!(pathset_content(&root, &original).unwrap(), content);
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
        assert_ne!(pathset_content(&root, &original).unwrap(), content);
        let mut invalid = original.clone();
        invalid.inputs[0].path = "../outside".into();
        assert_eq!(
            pathset_content(&root, &invalid),
            Err(PathsetError::ParentPath)
        );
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
    #[cfg(unix)]
    #[test]
    fn shared_index_uses_the_recorded_git_view_for_listings_and_absence() {
        let root = std::env::temp_dir().join(format!("stoop-view-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("lib");
        fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            assert!(std::process::Command::new("git")
                .current_dir(&root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .status()
                .unwrap()
                .success());
        };
        git(&["init", "-q"]);
        fs::write(root.join(".git/info/exclude"), "/lib/generated\n/a/file\n").unwrap();
        fs::write(dir.join("tracked"), b"one").unwrap();
        fs::write(dir.join("excluded"), b"two").unwrap();
        git(&["add", "--", "lib"]);
        let mut pass = proof("a");
        pass.ignore = Some(vec!["lib/excluded".into()]);
        let ignore = crate::ignore::Ignore::recorded(pass.ignore.as_deref());
        let tracked = crate::input::TrackedNames::read(&root).unwrap();
        let listing = tracked.listing_id(&root, &dir, &ignore).unwrap();
        pass.inputs.push(Input {
            path: "lib".into(),
            id: listing,
            oid: None,
            oid_basis: None,
        });
        let (_, content) = pass.shared_index().unwrap();
        fs::create_dir(root.join("a")).unwrap();
        fs::write(dir.join("generated"), b"local build").unwrap();
        assert_ne!(
            crate::input::identify(&dir, true, true).as_deref(),
            Some(pass.inputs[1].id.as_str())
        );
        assert!(crate::input::verify_with(&root, &pass.inputs, true, &ignore).is_empty());
        assert_eq!(pathset_content(&root, &pass).unwrap(), content);

        fs::write(root.join("a/file"), b"now tracked").unwrap();
        git(&["add", "-f", "--", "a/file"]);
        assert_ne!(pathset_content(&root, &pass).unwrap(), content);
        git(&["rm", "--cached", "-q", "--", "a/file"]);
        assert_eq!(pathset_content(&root, &pass).unwrap(), content);
        git(&["add", "-f", "--", "lib/generated"]);
        assert_ne!(pathset_content(&root, &pass).unwrap(), content);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn presence_pathset_replays_only_clean_tracked_nonempty_files() {
        use std::process::Command;

        let root =
            std::env::temp_dir().join(format!("stoop-presence-pathset-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .current_dir(&root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["init", "-q"]);
        fs::write(root.join("a"), b"first").unwrap();
        git(&["add", "--", "a"]);

        let original = proof(crate::input::presence_id(false));
        let (set, content) = original.shared_index().unwrap();
        assert!(set.paths[0].presence);
        assert_eq!(pathset_content(&root, &original).unwrap(), content);

        fs::write(root.join("a"), b"second").unwrap();
        assert_ne!(pathset_content(&root, &original).unwrap(), content);
        git(&["add", "--", "a"]);
        assert_eq!(pathset_content(&root, &original).unwrap(), content);

        fs::write(root.join("a"), b"").unwrap();
        git(&["add", "--", "a"]);
        assert_ne!(pathset_content(&root, &original).unwrap(), content);
        fs::write(root.join("a"), b"third").unwrap();
        git(&["add", "--", "a"]);
        git(&["rm", "--cached", "-q", "--", "a"]);
        // Untracked and not ignored, it is still listed, with no index entry to witness it.
        assert_eq!(
            pathset_content(&root, &original),
            Err(PathsetError::PresenceIdentity)
        );
        fs::write(root.join(".git/info/exclude"), "/a\n").unwrap();
        assert_ne!(pathset_content(&root, &original).unwrap(), content);
        fs::remove_file(root.join("a")).unwrap();
        assert_ne!(pathset_content(&root, &original).unwrap(), content);

        let mut invalid = original;
        invalid.inputs[0].oid = Some("unexpected".into());
        assert_eq!(
            pathset_content(&root, &invalid),
            Err(PathsetError::InvalidEvidence)
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn shared_input_refusals_distinguish_missing_evidence_from_a_changed_identity() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("stoop-refusal-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join(".env.private")).unwrap();
        symlink("cycle", root.join("cycle")).unwrap();
        let current = |path: &str, id: &str| {
            let mut p = proof(id);
            p.inputs[0].path = path.into();
            pathset_content(&root, &p)
        };
        assert_eq!(
            current(".env.private", "d"),
            Err(PathsetError::ProtectionMismatch)
        );
        assert_eq!(
            current(".env.private", "n"),
            Err(PathsetError::ProtectedIdentity)
        );
        assert_eq!(
            current("/not-relative", "fp"),
            Err(PathsetError::AbsolutePresence)
        );
        assert_eq!(
            current("unindexed", "fp"),
            Err(PathsetError::PresenceIdentity)
        );
        assert_eq!(
            current("cycle/file", "f:prior"),
            Err(PathsetError::Unreadable)
        );
        fs::remove_dir(root.join(".env.private")).unwrap();
        let absent = current(".env.private", "n").unwrap();
        fs::write(root.join(".env.private"), b"changed").unwrap();
        assert_ne!(current(".env.private", "n").unwrap(), absent);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    fn held_input(path: &str, id: &str) -> Input {
        Input {
            path: path.into(),
            id: id.into(),
            oid: None,
            oid_basis: None,
        }
    }

    #[cfg(unix)]
    fn held_proof(inputs: Vec<Input>) -> Proof {
        let mut p = proof("a");
        p.inputs = inputs;
        p
    }

    #[cfg(unix)]
    #[test]
    fn a_changed_input_stops_the_scan_before_an_unreadable_prior() {
        let root = ViewFixture::new("changed-before-prior");
        let path = root.root.join("a");
        fs::write(&path, b"before").unwrap();
        let id = crate::input::identify(&path, true, false).unwrap();
        let mut recording = proof(&id);
        std::os::unix::fs::symlink("z", root.root.join("z")).unwrap();
        recording.priors = Some(vec![held_input("z/file", &id)]);
        assert_eq!(
            pathset_matches(&root.root, &recording),
            Err(PathsetError::Unreadable)
        );
        fs::write(path, b"after").unwrap();
        assert_eq!(pathset_matches(&root.root, &recording), Ok(false));
    }

    #[cfg(unix)]
    #[test]
    fn a_protected_name_directory_is_shared_by_name_and_bits_and_refused_in_every_other_shape() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir().join(format!("stoop-pd-shared-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in [
            "credentials-fixture",
            "fixtures/credentials-fixture",
            "plain-dir",
            ".aws",
            ".ssh/credentials-fixture",
            ".docker/config.json",
        ] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let recording = |path: &str, id: &str| {
            let mut p = proof(id);
            p.inputs[0].path = path.into();
            p
        };
        let current = |path: &str, id: &str| pathset_content(&root, &recording(path, id));

        // A real directory is held by its name and bits, at any depth.
        for path in ["credentials-fixture", "fixtures/credentials-fixture"] {
            let held = recording(path, "pd:0755");
            let (set, content) = held.shared_index().unwrap();
            assert!(!set.paths[0].listed);
            assert_eq!(pathset_content(&root, &held).unwrap(), content, "{path}");
            // A pass that holds one is not turned away as unverifiable evidence.
            let argv = [std::ffi::OsString::from("x")];
            assert!(Proof::from_shared(&held.shared_bytes(&argv, None)).is_some());
        }

        // The protected-kind check is one predicate. `pd:<mode>` needs a protected name that no
        // directory rule protects, and a plain `d` or a listing on a protected name is still refused.
        let listing = format!("dl:{}", "c".repeat(64));
        for (path, id) in [
            ("plain-dir", "pd:0755"),
            (".aws", "pd:0755"),
            (".ssh/credentials-fixture", "pd:0755"),
            (".docker/config.json", "pd:0755"),
            (".GIT/credentials-fixture", "pd:0755"),
            ("credentials-fixture", "d"),
            ("credentials-fixture", listing.as_str()),
        ] {
            assert_eq!(
                current(path, id),
                Err(PathsetError::ProtectionMismatch),
                "{path} {id}"
            );
        }
        // A bare or misspelled kind is no kind at all, so nothing is compared.
        for id in ["pd", "pd:755", "pd:0758", "PD:0755", "pd:0755 "] {
            assert_eq!(
                current("credentials-fixture", id),
                Err(PathsetError::InvalidEvidence),
                "{id}"
            );
            assert!(recording("credentials-fixture", id)
                .shared_index()
                .is_none());
        }

        // The permission bits are part of what is held. Another mode is another content, and the
        // recorded one holds again once it is back.
        let held = recording("credentials-fixture", "pd:0755");
        let (_, content) = held.shared_index().unwrap();
        let chmod = |bits: u32| {
            fs::set_permissions(
                root.join("credentials-fixture"),
                fs::Permissions::from_mode(bits),
            )
            .unwrap()
        };
        for bits in [0o700, 0o775, 0o555, 0o1755] {
            chmod(bits);
            assert_ne!(pathset_content(&root, &held).unwrap(), content, "{bits:o}");
        }
        chmod(0o700);
        let tight = recording("credentials-fixture", "pd:0700");
        let (_, tight_content) = tight.shared_index().unwrap();
        assert_eq!(pathset_content(&root, &tight).unwrap(), tight_content);
        assert_ne!(tight_content, content);
        chmod(0o755);
        assert_eq!(pathset_content(&root, &held).unwrap(), content);

        // What the disk holds decides the rest. A missing level, or a plain file where the directory
        // was, is not the recorded content and is the same absence. A link at any level cannot be
        // verified at all.
        fs::remove_dir(root.join("credentials-fixture")).unwrap();
        let absent = pathset_content(&root, &held).unwrap();
        assert_ne!(absent, content);
        fs::write(root.join("credentials-fixture"), b"bytes").unwrap();
        assert_eq!(pathset_content(&root, &held).unwrap(), absent);
        fs::remove_file(root.join("credentials-fixture")).unwrap();
        symlink(
            "fixtures/credentials-fixture",
            root.join("credentials-fixture"),
        )
        .unwrap();
        assert_eq!(
            pathset_content(&root, &held),
            Err(PathsetError::ProtectedIdentity)
        );
        fs::remove_file(root.join("credentials-fixture")).unwrap();
        fs::create_dir(root.join("credentials-fixture")).unwrap();
        chmod(0o755);
        assert_eq!(pathset_content(&root, &held).unwrap(), content);

        let nested = recording("fixtures/credentials-fixture", "pd:0755");
        let (_, content) = nested.shared_index().unwrap();
        fs::rename(root.join("fixtures"), root.join("moved")).unwrap();
        assert_ne!(pathset_content(&root, &nested).unwrap(), content);
        symlink("moved", root.join("fixtures")).unwrap();
        assert!(root.join("fixtures/credentials-fixture").is_dir());
        assert_eq!(
            pathset_content(&root, &nested),
            Err(PathsetError::ProtectedIdentity)
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// A directory held by its name is something the run looked at, so only an input can hold one. A
    /// prior is the state before a write and an output is something the run wrote, and a name cannot
    /// establish either.
    #[cfg(unix)]
    #[test]
    fn a_directory_held_by_name_is_an_input_and_nothing_else() {
        let argv = [std::ffi::OsString::from("x")];
        let held = held_proof(vec![held_input("credentials-fixture", "pd:0755")]);
        assert!(!held.protected_dir_outside_inputs());
        assert!(!held.has_unverifiable_evidence());
        assert!(held.shared_index().is_some());
        assert!(Proof::from_shared(&held.shared_bytes(&argv, None)).is_some());
        let file = |proof: &Proof| {
            serde_json::to_vec(&ProofFile {
                v: PROOF_VERSION,
                key: "key".into(),
                proofs: vec![proof.clone()],
            })
            .unwrap()
        };
        assert_eq!(ProofFile::decode(&file(&held)).unwrap().proofs.len(), 1);
        assert_eq!(
            import_file("key", &file(&held))
                .unwrap()
                .unwrap()
                .proofs
                .len(),
            1
        );

        for place in ["prior", "output"] {
            let mut p = held.clone();
            let item = held_input("credentials-elsewhere", "pd:0755");
            match place {
                "prior" => p.priors = Some(vec![item]),
                _ => p.outputs = vec![item],
            }
            assert!(p.protected_dir_outside_inputs(), "{place}");
            assert!(p.has_unverifiable_evidence(), "{place}");
            assert!(p.shared_index().is_none(), "{place}");
            assert_eq!(
                pathset_content(Path::new("/"), &p),
                Err(PathsetError::InvalidEvidence),
                "{place}"
            );
            assert!(
                Proof::from_shared(&p.shared_bytes(&argv, None)).is_none(),
                "{place}"
            );
            // A stored or imported file loses it, and keeps the proofs that do not hold one.
            assert!(ProofFile::decode(&file(&p)).unwrap().proofs.is_empty());
            assert!(import_file("key", &file(&p))
                .unwrap()
                .unwrap()
                .proofs
                .is_empty());
        }
    }

    /// A directory held by its name stands for its own name alone. Nothing the proof names beneath it
    /// travels with it, and dropping a name would make the pass unsafe to reuse, so the proof is not
    /// shared at all. The names beside it, around it and above it are unaffected.
    #[cfg(unix)]
    #[test]
    fn nothing_beneath_a_directory_held_by_name_travels_with_it() {
        let argv = [std::ffi::OsString::from("x")];
        let dir = held_input("deps/credentials-fixture", "pd:0755");
        let beneath = [
            "deps/credentials-fixture/child",
            "deps/credentials-fixture/a/b/c",
        ];
        let kinds = ["f:1", "x:1", "l:elsewhere", "d", "a", "n", "dl:listing"];
        for path in beneath {
            for id in kinds {
                // As an input of its own.
                let p = held_proof(vec![dir.clone(), held_input(path, id)]);
                assert!(p.names_beneath_protected_dir(), "{path} {id}");
                assert!(p.shared_index().is_none(), "{path} {id}");
                assert_eq!(
                    pathset_content(Path::new("/"), &p),
                    Err(PathsetError::InvalidEvidence),
                    "{path} {id}"
                );
                // As a prior, an output or a removed path.
                for place in ["prior", "output", "removed"] {
                    let mut p = held_proof(vec![dir.clone()]);
                    match place {
                        "prior" => p.priors = Some(vec![held_input(path, id)]),
                        "output" => p.outputs = vec![held_input(path, id)],
                        _ => p.removed = vec![path.to_owned()],
                    }
                    assert!(p.names_beneath_protected_dir(), "{place} {path} {id}");
                    assert!(p.shared_index().is_none(), "{place} {path} {id}");
                }
            }
        }

        // Beside it, around it and above it, and a name that only starts like it, hold nothing back.
        let around = held_proof(vec![
            dir.clone(),
            held_input("deps", "a"),
            held_input("deps/credentials-fixture-two", "d"),
            held_input("deps/credentials-fixture-two/child", "f:1"),
            held_input("deps/credentials-fixtur", "d"),
            held_input("deps/other/credentials-fixture", "d"),
            held_input("credentials-fixture/deps", "d"),
            held_input("package.json", "f:2"),
        ]);
        assert!(!around.names_beneath_protected_dir());
        assert!(around.shared_index().is_some());
        assert!(Proof::from_shared(&around.shared_bytes(&argv, None)).is_some());

        // The shape of a dependency tree no Git tracks: the tree is held by its topmost untracked
        // name, the directory by its name and bits, and nothing sits beneath the directory.
        let tree = held_proof(vec![
            held_input("deps", "a"),
            held_input("deps/pkg/credentials-dir", "pd:0755"),
            held_input("package.json", "f:1"),
        ]);
        assert!(!tree.names_beneath_protected_dir());
        assert!(tree.shared_index().is_some());
        assert!(Proof::from_shared(&tree.shared_bytes(&argv, None)).is_some());
    }

    /// One path is one observation. The recorder never keeps two for the same key, so a recording that
    /// holds a directory by name beside another observation of that key is not one it made.
    #[cfg(unix)]
    #[test]
    fn a_directory_held_by_name_cannot_share_its_key_with_another_observation() {
        let name = "credentials-fixture";
        for other in ["a", "d", "n", "f:1", "pd:0700"] {
            for first in [true, false] {
                let mut inputs = vec![held_input(name, "pd:0755"), held_input(name, other)];
                if !first {
                    inputs.reverse();
                }
                assert!(
                    held_proof(inputs).shared_index().is_none(),
                    "{other} {first}"
                );
            }
        }
        // The same observation twice is one.
        let twice = held_proof(vec![
            held_input(name, "pd:0755"),
            held_input(name, "pd:0755"),
        ]);
        assert!(twice.shared_index().is_some());
    }

    /// The allowed paths excuse a file's bytes. A directory held by its name has none, so no allowance
    /// lets it travel in a relay payload.
    #[cfg(unix)]
    #[test]
    fn a_directory_held_by_name_never_travels_in_a_relay_payload() {
        let guard = relay_guard();
        let allowed = std::sync::Arc::new(
            crate::capture_guard::Guard::new(Vec::new(), Some("credentials-fixture"), None)
                .unwrap(),
        );
        // The allowance is real: it lets a file of that name through.
        let file = held_proof(vec![held_input("credentials-fixture", "f:1")]);
        assert_eq!(relay_secret(&guard, &file).unwrap(), SecretRefusal::Path);
        assert_eq!(relay_secret(&allowed, &file).unwrap(), SecretRefusal::None);

        let dir = held_proof(vec![held_input("credentials-fixture", "pd:0755")]);
        for guard in [&guard, &allowed] {
            assert_eq!(relay_secret(guard, &dir).unwrap(), SecretRefusal::Path);
            assert_eq!(
                path_counts(guard, &dir).render(),
                "tracked-input/credentials-name=1"
            );
        }

        let local = store("relay-pd-from");
        let payload = store("relay-pd-into");
        local.save("file", file.clone()).unwrap();
        local.save("dir", dir).unwrap();
        let selection = local.select_for_relay(&payload, 0, &allowed).unwrap();
        assert_eq!(selection.proofs, 1);
        assert_eq!(selection.secret_path, 1);
        assert_eq!(payload.load("file").len(), 1);
        assert!(payload.load("dir").is_empty());
        let _ = fs::remove_dir_all(local.path());
        let _ = fs::remove_dir_all(payload.path());
    }

    #[test]
    fn a_legacy_protected_prior_is_not_a_witnessed_absence() {
        let root = store("protected-prior");
        fs::create_dir_all(root.path()).unwrap();
        let mut recording = proof("a");
        let mut prior = recording.inputs[0].clone();
        prior.path = "fixture.key".into();
        for id in ["a".to_owned(), "d".into(), format!("f:{}", "f".repeat(64))] {
            prior.id = id;
            recording.priors = Some(vec![prior.clone()]);
            assert_eq!(
                pathset_content(root.path(), &recording),
                Err(PathsetError::ProtectionMismatch)
            );
        }
        prior.id = "n".into();
        recording.priors = Some(vec![prior]);
        let (_, content) = recording.shared_index().unwrap();
        assert_eq!(pathset_content(root.path(), &recording).unwrap(), content);
        fs::write(root.path().join("fixture.key"), b"appeared").unwrap();
        assert_ne!(pathset_content(root.path(), &recording).unwrap(), content);
        fs::remove_dir_all(root.path()).unwrap();
    }

    #[test]
    fn old_pathsets_keep_their_canonical_serialization() {
        let old = br#"[{"path":"src/a","listed":false}]"#;
        let entries: Vec<crate::pass::PathEntry> = serde_json::from_slice(old).unwrap();
        assert!(!entries[0].presence);
        assert_eq!(serde_json::to_vec(&entries).unwrap(), old);
        assert_eq!(
            pathset_id(&entries),
            format!("ps-{}", blake3::hash(old).to_hex())
        );

        let mut presence = entries;
        presence[0].presence = true;
        assert_ne!(
            pathset_id(&presence),
            format!("ps-{}", blake3::hash(old).to_hex())
        );
    }

    #[test]
    fn legacy_runtime_evidence_misses_and_a_fresh_proof_is_stored() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/overlay/legacy-shim-proof.json"
        ))
        .unwrap();
        for evidence in [
            "runtime_hooks",
            "active_runtime_hooks",
            "hook_floor",
            "hook_enumeration_floor",
            "hook_floor_legacy",
            "reason",
            "missing_floor",
            "missing_enumeration",
        ] {
            let mut file = fixture.clone();
            let relevance = file["proofs"][0]["env_relevance"].as_object_mut().unwrap();
            relevance.insert("reasons".into(), serde_json::json!({}));
            relevance.remove("runtime_hooks");
            relevance.remove("active_runtime_hooks");
            relevance.insert("hook_floor".into(), serde_json::json!([]));
            relevance.insert("hook_enumeration_floor".into(), serde_json::json!(false));
            match evidence {
                "runtime_hooks" => {
                    relevance.insert(evidence.into(), serde_json::json!({"node": 1}));
                }
                "active_runtime_hooks" => {
                    relevance.insert(evidence.into(), serde_json::json!(["node"]));
                }
                "hook_floor" => {
                    relevance.insert(evidence.into(), serde_json::json!(["NODE_OPTIONS"]));
                }
                "hook_enumeration_floor" | "hook_floor_legacy" => {
                    relevance.insert(evidence.into(), serde_json::json!(true));
                }
                "reason" => {
                    relevance.insert(
                        "reasons".into(),
                        serde_json::json!({"NODE_OPTIONS": "read through the node hook"}),
                    );
                }
                "missing_floor" => {
                    relevance.remove("hook_floor");
                }
                "missing_enumeration" => {
                    relevance.remove("hook_enumeration_floor");
                }
                _ => unreachable!(),
            }
            let bytes = serde_json::to_vec(&file).unwrap();
            let store = store(&format!("legacy-{evidence}"));
            let path = store.file("legacy");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, &bytes).unwrap();
            assert!(
                store.load_checked("legacy").unwrap().is_empty(),
                "{evidence}: a legacy proof was treated as a candidate"
            );
            let mut imported = Vec::new();
            assert!(!merge_import("legacy", &bytes, &mut imported).unwrap());
            assert!(imported.is_empty());
            let shared = serde_json::json!({"v": PROOF_VERSION, "proof": file["proofs"][0]});
            assert!(Proof::from_shared(&serde_json::to_vec(&shared).unwrap()).is_none());

            let fresh: Proof =
                serde_json::from_str(include_str!("../tests/fixtures/overlay/golden-proof.json"))
                    .unwrap();
            store.save("legacy", fresh.clone()).unwrap();
            let saved = store.load_checked("legacy").unwrap();
            assert_eq!(saved.len(), 1);
            assert_eq!(saved[0].digest(), fresh.digest());
            fs::remove_dir_all(store.path()).unwrap();
        }
    }

    #[test]
    fn shared_blob_requires_the_current_proof_version() {
        let original = proof("a");
        let bytes = original.shared_bytes(&[std::ffi::OsString::from("x")], None);
        assert!(Proof::from_shared(&bytes).is_some());
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(value.get("output_packs").is_none());
        let mut no_restore = value.clone();
        no_restore["output_packs"] = serde_json::json!({
            "limit": 32, "packs": [{"members": 1, "hash": "a".repeat(64)}]
        });
        assert!(Proof::from_shared(&serde_json::to_vec(&no_restore).unwrap()).is_none());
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

    /// A Git checkout holding one of everything an entry of a path list can be, and a directory outside it.
    #[cfg(unix)]
    struct ViewFixture {
        base: PathBuf,
        root: PathBuf,
        outside: PathBuf,
    }

    #[cfg(unix)]
    impl ViewFixture {
        fn new(name: &str) -> Self {
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::{symlink, PermissionsExt};

            let base =
                std::env::temp_dir().join(format!("stoop-view-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let fixture = Self {
                root: base.join("root"),
                outside: base.join("outside"),
                base,
            };
            for dir in ["lib", "bare", "credentials-fixture"] {
                fs::create_dir_all(fixture.root.join(dir)).unwrap();
            }
            fs::create_dir_all(&fixture.outside).unwrap();
            fixture.git(&["init", "-q"]);
            // The names these tests call ambiguous are the ones Git ignores, so it does not list them.
            fs::write(
                fixture.root.join(".git/info/exclude"),
                "/untracked.txt\n/lib/local.txt\n/bare/\n/link\n/.npmrc\n/loose*\n",
            )
            .unwrap();
            for (path, bytes) in [
                ("tracked.txt", "tracked"),
                ("clean.txt", "clean"),
                ("tool.sh", "#!/bin/sh\n"),
                ("lib/a.txt", "a"),
                ("lib/b.txt", "b"),
            ] {
                fs::write(fixture.root.join(path), bytes).unwrap();
            }
            fs::set_permissions(
                fixture.root.join("tool.sh"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            fixture.git(&[
                "add",
                "--",
                "tracked.txt",
                "clean.txt",
                "tool.sh",
                "lib/a.txt",
                "lib/b.txt",
            ]);
            for (path, bytes) in [
                ("untracked.txt", "untracked"),
                ("lib/local.txt", "local"),
                ("bare/inner.txt", "inner"),
                (".npmrc", "registry=x"),
            ] {
                fs::write(fixture.root.join(path), bytes).unwrap();
            }
            symlink("tracked.txt", fixture.root.join("link")).unwrap();
            let fifo =
                std::ffi::CString::new(fixture.root.join("fifo").as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
            fs::write(fixture.outside.join("file"), b"outside").unwrap();
            fixture
        }

        fn git(&self, args: &[&str]) {
            let output = std::process::Command::new("git")
                .current_dir(&self.root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        fn paths(&self) -> Vec<String> {
            let mut paths: Vec<String> = [
                "tracked.txt",
                "clean.txt",
                "tool.sh",
                "lib",
                "lib/a.txt",
                "lib/local.txt",
                "bare",
                "bare/inner.txt",
                "untracked.txt",
                "absent.txt",
                "link",
                "fifo",
                ".npmrc",
                ".env.private",
                "credentials-fixture",
                "../outside-the-root",
            ]
            .map(String::from)
            .to_vec();
            for name in ["file", "missing"] {
                paths.push(self.outside.join(name).to_string_lossy().into_owned());
            }
            paths
        }

        /// A recording whose only input is `path`, held as `kind`.
        fn recording(&self, path: &str, kind: &str) -> Proof {
            let mut recording = proof(kind);
            recording.inputs[0].path = path.into();
            recording
        }
    }

    #[cfg(unix)]
    impl Drop for ViewFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    /// Every kind a recording can hold an input as, whatever its name.
    #[cfg(unix)]
    fn recorded_kinds() -> Vec<String> {
        let hex = "ab".repeat(32);
        let mut kinds: Vec<String> = ["a", "d", "u", "n", "fp", "xp", "pd", "pd:0755"]
            .map(String::from)
            .to_vec();
        kinds.extend([
            format!("f:{hex}"),
            format!("x:{hex}"),
            "l:tracked.txt".into(),
            format!("dl:{hex}"),
            format!("pf:{hex}"),
            format!("px:{hex}"),
        ]);
        kinds
    }

    #[cfg(unix)]
    fn view_of(
        root: &Path,
        recording: &Proof,
        obs: &mut crate::input::Observations,
    ) -> Option<PathsetView> {
        let (pathset, _) = recording.shared_index()?;
        let ignore = crate::ignore::Ignore::recorded(recording.ignore.as_deref());
        Some(pathset_view(root, &pathset.paths, &ignore, obs, &|| false).unwrap())
    }

    /// Asserts the view admits `current`, and lists it when the view lists contents.
    #[cfg(unix)]
    fn assert_admitted(view: &PathsetView, current: &str, what: &str) {
        assert_ne!(view.admit(current), Admit::Never, "{what}: {view:?}");
        if let PathsetView::Exact(contents) = view {
            assert!(contents.contains(current), "{what}: {contents:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_view_admits_every_content_pathset_content_accepts() {
        let fixture = ViewFixture::new("single");
        let mut obs = crate::input::Observations::new();
        let mut accepted = 0;
        let mut views: BTreeMap<String, PathsetView> = BTreeMap::new();
        for path in fixture.paths() {
            for kind in recorded_kinds() {
                let recording = fixture.recording(&path, &kind);
                let Some((pathset, recorded)) = recording.shared_index() else {
                    continue;
                };
                let Ok(current) = pathset_content(&fixture.root, &recording) else {
                    continue;
                };
                assert_eq!(
                    pathset_matches(&fixture.root, &recording),
                    Ok(current == recorded),
                    "{path} held as {kind}"
                );
                let view = views
                    .entry(pathset.id.clone())
                    .or_insert_with(|| view_of(&fixture.root, &recording, &mut obs).unwrap());
                assert_admitted(view, &current, &format!("{path} held as {kind}"));
                accepted += 1;
            }
        }
        // Every entry that can be read at all was read, as more than one kind where it admits more.
        assert!(accepted >= 40, "only {accepted} recordings were accepted");
    }

    #[cfg(unix)]
    #[test]
    fn a_view_lists_the_contents_each_entry_admits_and_no_more() {
        let fixture = ViewFixture::new("exact");
        let mut obs = crate::input::Observations::new();
        let hex = "ab".repeat(32);
        let size = |path: &str, kind: &str, obs: &mut crate::input::Observations| match view_of(
            &fixture.root,
            &fixture.recording(path, kind),
            obs,
        )
        .unwrap()
        {
            PathsetView::Exact(contents) => contents.len(),
            other => panic!("{path}: {other:?}"),
        };
        let plain = format!("f:{hex}");
        let listing = format!("dl:{hex}");
        // A name Git does not track and that is there was recorded as absent or by its bytes.
        for path in ["untracked.txt", "bare", "link", "lib/local.txt"] {
            assert_eq!(size(path, &plain, &mut obs), 2, "{path}");
        }
        // A file replacing a witnessed directory has both a file ID and the walk's missing ID.
        assert_eq!(size(".npmrc", "n", &mut obs), 2);
        for path in ["tracked.txt", "tool.sh", "absent.txt", "lib/a.txt"] {
            assert_eq!(size(path, &plain, &mut obs), 1, "{path}");
        }
        assert_eq!(size("lib", &listing, &mut obs), 1);
        assert_eq!(size("clean.txt", "fp", &mut obs), 1);
        assert_eq!(size(".env.private", "n", &mut obs), 1);
        for (path, kind) in [
            ("fifo", &plain),
            ("../outside-the-root", &plain),
            (".npmrc", &listing),
        ] {
            assert_eq!(size(path, kind, &mut obs), 0, "{path} held as {kind}");
        }
        let outside = fixture.outside.join("file").to_string_lossy().into_owned();
        assert_eq!(size(&outside, "fp", &mut obs), 0);
        assert_eq!(size(&outside, &plain, &mut obs), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_protected_name_is_decided_only_where_the_disk_settles_it() {
        use crate::input::{entry_ids, EntryIds};
        use std::os::unix::fs::symlink;

        let fixture = ViewFixture::new("protected");
        symlink("tracked.txt", fixture.root.join(".env.linked")).unwrap();
        let ignore = crate::ignore::Ignore::recorded(None);
        let mut obs = crate::input::Observations::new();
        let mut ids = |path: &str| {
            let entry = crate::pass::PathEntry {
                path: path.into(),
                listed: false,
                presence: false,
            };
            entry_ids(&fixture.root, &entry, &ignore, &mut obs)
        };
        // A change of permissions alone must invalidate the old candidate.
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o755, 0o700] {
            fs::set_permissions(
                fixture.root.join("credentials-fixture"),
                fs::Permissions::from_mode(mode),
            )
            .unwrap();
            let EntryIds::Ids(found) = ids("credentials-fixture") else {
                panic!("a protected directory was left undecided");
            };
            assert_eq!(found, [crate::input::protected_dir_id(mode)]);
        }
        // A protected file's own ID and the missing-directory ID are both possible.
        assert!(
            matches!(ids(".npmrc"), EntryIds::Ids(ids) if ids.len() == 2 && ids[0] == "n" && ids[1].starts_with("pf:"))
        );
        assert!(matches!(ids(".env.private"), EntryIds::Ids(ids) if ids == ["n"]));
        // A link at a protected name is not decided here.
        assert!(matches!(ids(".env.linked"), EntryIds::Unknown));
        symlink(".", fixture.root.join("alias")).unwrap();
        assert!(matches!(
            ids("alias/credentials-fixture"),
            EntryIds::Unknown
        ));
        let mut recording = fixture.recording(".env.linked", "n");
        assert!(matches!(
            view_of(
                &fixture.root,
                &recording,
                &mut crate::input::Observations::new()
            ),
            Some(PathsetView::Unknown)
        ));
        // A protected name flagged as a listing or as presence is refused, whatever is there.
        recording.inputs[0].path = ".npmrc".into();
        recording.inputs[0].id = format!("dl:{}", "ab".repeat(32));
        assert!(matches!(
            view_of(&fixture.root, &recording, &mut crate::input::Observations::new()),
            Some(PathsetView::Exact(contents)) if contents.is_empty()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_view_covers_multi_entry_recordings_in_order() {
        let fixture = ViewFixture::new("multi");
        let mut obs = crate::input::Observations::new();
        let mut pool: Vec<(String, String)> = Vec::new();
        for path in fixture.paths() {
            for kind in recorded_kinds() {
                let recording = fixture.recording(&path, &kind);
                if recording.shared_index().is_some()
                    && pathset_content(&fixture.root, &recording).is_ok()
                {
                    pool.push((path.clone(), kind));
                }
            }
        }
        assert!(pool.len() >= 40, "{} readable recordings", pool.len());
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut roll = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        let mut checked = 0;
        for _ in 0..120 {
            let mut chosen: Vec<&(String, String)> = Vec::new();
            for _ in 0..1 + roll(6) {
                let entry = &pool[roll(pool.len())];
                if chosen.iter().all(|other| other.0 != entry.0) {
                    chosen.push(entry);
                }
            }
            let mut recording = proof("a");
            recording.inputs = chosen
                .iter()
                .map(|(path, kind)| Input {
                    path: path.clone(),
                    id: kind.clone(),
                    oid: None,
                    oid_basis: None,
                })
                .collect();
            let Some((pathset, recorded)) = recording.shared_index() else {
                continue;
            };
            let Ok(current) = pathset_content(&fixture.root, &recording) else {
                continue;
            };
            assert_eq!(
                pathset_matches(&fixture.root, &recording),
                Ok(current == recorded)
            );
            let ignore = crate::ignore::Ignore::recorded(recording.ignore.as_deref());
            let view =
                pathset_view(&fixture.root, &pathset.paths, &ignore, &mut obs, &|| false).unwrap();
            // The inputs were given in no particular order. The view lists the entries as the
            // content does: by path.
            assert_admitted(&view, &current, &format!("{:?}", pathset.paths));
            checked += 1;
        }
        assert!(
            checked >= 60,
            "only {checked} multi-entry recordings were checked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_views_contents_are_the_hashes_a_recording_would_carry() {
        let fixture = ViewFixture::new("hash");
        let hex = "ab".repeat(32);
        let mut recording = proof("a");
        recording.inputs = ["tracked.txt", "untracked.txt", "bare", "absent.txt"]
            .map(|path| Input {
                path: path.into(),
                id: format!("f:{hex}"),
                oid: None,
                oid_basis: None,
            })
            .to_vec();
        let (pathset, _) = recording.shared_index().unwrap();
        let view = view_of(
            &fixture.root,
            &recording,
            &mut crate::input::Observations::new(),
        )
        .unwrap();
        let PathsetView::Exact(contents) = view else {
            panic!("{view:?}");
        };
        // Two names are ambiguous: untracked.txt and bare are each `a` or what they hold.
        let held = |path: &str| {
            let id = crate::input::identify(&fixture.root.join(path), true, false).unwrap();
            (path.to_owned(), id)
        };
        let mut expected = std::collections::BTreeSet::new();
        for untracked in ["a", "x"] {
            for bare in ["a", "y"] {
                let ids: Vec<(String, String)> = pathset
                    .paths
                    .iter()
                    .map(|entry| match entry.path.as_str() {
                        "untracked.txt" if untracked == "a" => {
                            ("untracked.txt".to_owned(), "a".to_owned())
                        }
                        "bare" if bare == "a" => ("bare".to_owned(), "a".to_owned()),
                        path => held(path),
                    })
                    .collect();
                let ids: Vec<(&str, &str)> =
                    ids.iter().map(|(p, i)| (p.as_str(), i.as_str())).collect();
                expected.insert(content_id(&ids));
            }
        }
        assert_eq!(contents, expected);
        assert_eq!(contents.len(), 4);
    }

    #[cfg(unix)]
    #[test]
    fn more_than_eight_ambiguous_entries_settle_for_the_absent_content() {
        let fixture = ViewFixture::new("primary");
        let hex = "ab".repeat(32);
        for n in 0..9 {
            fs::write(fixture.root.join(format!("loose{n}")), format!("loose {n}")).unwrap();
        }
        let recording = |count: usize, kind: &str| {
            let mut recording = proof("a");
            recording.inputs = (0..count)
                .map(|n| Input {
                    path: format!("loose{n}"),
                    id: kind.into(),
                    oid: None,
                    oid_basis: None,
                })
                .collect();
            recording
        };
        // Eight ambiguous entries are listed: every combination of absent and held.
        let eight = recording(8, "a");
        let view = view_of(
            &fixture.root,
            &eight,
            &mut crate::input::Observations::new(),
        )
        .unwrap();
        let PathsetView::Exact(contents) = &view else {
            panic!("{view:?}");
        };
        assert_eq!(contents.len(), MAX_VIEW_VARIANTS);
        assert_admitted(
            &view,
            &pathset_content(&fixture.root, &eight).unwrap(),
            "eight absent",
        );
        assert_admitted(
            &view,
            &pathset_content(&fixture.root, &recording(8, &format!("f:{hex}"))).unwrap(),
            "eight held",
        );
        // Nine are not. The view settles for the content a recording of all of them absent has.
        let nine = recording(9, "a");
        let all_absent = pathset_content(&fixture.root, &nine).unwrap();
        let view = view_of(&fixture.root, &nine, &mut crate::input::Observations::new()).unwrap();
        assert_eq!(view, PathsetView::Primary(all_absent.clone()));
        assert_eq!(view.admit(&all_absent), Admit::Now);
        let held = pathset_content(&fixture.root, &recording(9, &format!("f:{hex}"))).unwrap();
        assert_ne!(held, all_absent);
        assert_eq!(view.admit(&held), Admit::Later);
    }

    #[cfg(unix)]
    #[test]
    fn the_order_and_repeats_of_the_ignore_rules_do_not_change_a_listing() {
        let fixture = ViewFixture::new("ignore");
        let mut recording = proof("a");
        recording.ignore = Some(vec!["lib/a.txt".into(), "lib/b.txt".into()]);
        let tracked = crate::input::TrackedNames::read(&fixture.root).unwrap();
        let listing = tracked
            .listing_id(
                &fixture.root,
                &fixture.root.join("lib"),
                &crate::ignore::Ignore::recorded(recording.ignore.as_deref()),
            )
            .unwrap();
        recording.inputs[0].path = "lib".into();
        recording.inputs[0].id = listing;
        let (pathset, content) = recording.shared_index().unwrap();
        assert_eq!(pathset_content(&fixture.root, &recording).unwrap(), content);
        let view = |rules: &[&str]| {
            let rules: Vec<String> = rules.iter().map(|rule| (*rule).to_owned()).collect();
            let ignore = crate::ignore::Ignore::recorded(Some(rules.as_slice()));
            pathset_view(
                &fixture.root,
                &pathset.paths,
                &ignore,
                &mut crate::input::Observations::new(),
                &|| false,
            )
            .unwrap()
        };
        for rules in [
            ["lib/a.txt", "lib/b.txt"].as_slice(),
            &["lib/b.txt", "lib/a.txt"],
            &["lib/b.txt", "lib/a.txt", "lib/b.txt", "lib/a.txt"],
        ] {
            assert_eq!(view(rules).admit(&content), Admit::Now, "{rules:?}");
        }
        // A different set lists different names, so the recording's content is not one of them.
        assert_eq!(view(&["lib/a.txt"]).admit(&content), Admit::Never);
        assert_eq!(view(&[]).admit(&content), Admit::Never);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_git_index_rules_nothing_out_and_an_abandoned_view_is_none() {
        let fixture = ViewFixture::new("index");
        let recording = fixture.recording("untracked.txt", "a");
        let (pathset, content) = recording.shared_index().unwrap();
        let ignore = crate::ignore::Ignore::recorded(None);
        let view = |root: &Path, abandoned: bool| {
            pathset_view(
                root,
                &pathset.paths,
                &ignore,
                &mut crate::input::Observations::new(),
                &|| abandoned,
            )
        };
        assert!(matches!(
            view(&fixture.root, false),
            Some(PathsetView::Exact(_))
        ));
        assert_eq!(view(&fixture.root, true), None);
        fs::write(fixture.root.join(".git/index"), b"not an index").unwrap();
        let broken = view(&fixture.root, false).unwrap();
        assert_eq!(broken, PathsetView::Unknown);
        assert_eq!(broken.admit(&content), Admit::Now);
        assert_eq!(broken.admit("c-unrelated"), Admit::Now);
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
            content: None,
            derived: false,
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
            content: None,
            derived: false,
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

    fn logged(proof: Proof, object: char) -> Proof {
        Proof {
            log: Some(crate::log::LogRef {
                v: 1,
                created: 5,
                object: Some(object.to_string().repeat(64)),
                size: 9,
                bytes: 20,
                elided: 0,
            }),
            ..proof
        }
    }

    #[test]
    fn the_log_is_not_part_of_the_proof_identity() {
        let plain = proof("f:1");
        let one = logged(proof("f:1"), 'a');
        let two = logged(proof("f:1"), 'b');
        assert!(same_proof(&plain, &one));
        assert!(same_proof(&one, &two));
        assert_eq!(plain.digest(), one.digest());
        assert_eq!(plain.core(), two.core());
        // The control: the identity does move for what the proof does cover.
        let mut other = proof("f:1");
        other
            .unplannable
            .push(crate::log::LOG_UNPLANNABLE.to_owned());
        assert_ne!(plain.digest(), other.digest());
        assert!(!same_proof(&plain, &other));
    }

    #[test]
    fn a_new_recording_replaces_a_matching_proof_and_its_log() {
        let store = store("log-replaced");
        store.save("k", logged(proof("f:1"), 'a')).unwrap();
        store.save("k", logged(proof("f:1"), 'b')).unwrap();
        let loaded = store.load("k");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].log.as_ref().unwrap().object, Some("b".repeat(64)));
        // A recording made without a log (a terminal run) replaces it too: a proof describes the
        // latest run, and a run that requires a log will run once and record it again.
        store.save("k", proof("f:1")).unwrap();
        assert_eq!(store.load("k")[0].log, None);
    }

    #[test]
    fn an_import_gives_its_log_to_a_matching_proof_that_has_none_and_never_takes_one_away() {
        let local = store("log-import-local");
        let remote = store("log-import-remote");
        local.save("k", proof("f:1")).unwrap();
        remote.save("k", logged(proof("f:1"), 'a')).unwrap();
        let bytes = remote.export("k").unwrap();
        let mut pending = vec![proof("f:1")];
        assert!(merge_import("k", &bytes, &mut pending).unwrap());
        assert_eq!(
            pending[0].log.as_ref().unwrap().object,
            Some("a".repeat(64))
        );
        assert!(!merge_import("k", &bytes, &mut pending).unwrap());
        assert_eq!(local.import("k", &bytes).unwrap(), 0);
        assert!(local.load("k")[0].log.is_some());

        // The control: a proof that has a log keeps it when the remote copy has another.
        let other = store("log-import-other");
        other.save("k", logged(proof("f:1"), 'b')).unwrap();
        assert_eq!(local.import("k", &other.export("k").unwrap()).unwrap(), 0);
        assert_eq!(
            local.load("k")[0].log.as_ref().unwrap().object,
            Some("a".repeat(64))
        );
        // And a proof with no log, imported, does not erase the one held.
        let bare = store("log-import-bare");
        bare.save("k", proof("f:1")).unwrap();
        assert_eq!(local.import("k", &bare.export("k").unwrap()).unwrap(), 0);
        assert!(local.load("k")[0].log.is_some());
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
        first.env_relevance = Some(crate::env_relevance::EnvRelevance {
            hook_floor: Some(Default::default()),
            hook_enumeration_floor: Some(false),
            ..Default::default()
        });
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

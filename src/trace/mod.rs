//! Observing what a command reads and writes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
#[cfg(unix)]
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// What the run did with a path it looked at.
#[derive(Clone, Copy, Default)]
pub struct Touch {
    /// Its entries were listed (getdents).
    pub listed: bool,
    /// The run looked at what the path holds: opened it for reading, executed it, or ran
    /// stat, access or readlink on it. Decides whether a write must record content.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub read: bool,
    /// The run opened this path for content or executed it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub content: bool,
    /// The overlay read this link with readlink, which does not follow it. Its target is recorded
    /// only where a process follows the link, through that target's own lookups and reads.
    pub readlinked: bool,
}
use serde::{Deserialize, Serialize};

pub const UNAVAILABLE: &str =
    "the overlay observer needs Linux, macOS, or Windows build 26100 or later";
pub(crate) mod identity;
pub(crate) mod version;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Provenance {
    pub os: String,
    pub arch: String,
    pub tracer: String,
    pub version: u32,
    /// Overlay contract 2 leaves network traffic, time and randomness untracked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<u32>,
}

impl Provenance {
    /// The observe-only overlay records access through its selected roots.
    pub fn overlay() -> Self {
        Self {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            tracer: if cfg!(windows) {
                "overlay-smb"
            } else {
                "overlay-nfs"
            }
            .into(),
            version: version::OVERLAY_VERSION,
            contract: Some(2),
        }
    }
    /// Accept overlay proofs produced by any frontend with the same contract.
    pub fn is_overlay_match(&self) -> bool {
        self.os == std::env::consts::OS
            && self.arch == std::env::consts::ARCH
            && self.tracer.starts_with("overlay-")
            && self.version == version::OVERLAY_VERSION
            && self.contract == Some(2)
    }
}

/// Evidence captured while a Unix runtime-hook session is active.
#[cfg(unix)]
#[derive(Default)]
pub(crate) struct ShimActivity {
    pub destructive_paths: HashSet<PathBuf>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub destructive_inodes: HashSet<(u64, u64)>,
    pub event_writes: HashMap<OsString, HashSet<(u64, u64)>>,
    pub uncertain: bool,
}

/// How a traced command's root process finished.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExitKind {
    /// The root's completion was not observed to be an ordinary exit: killed by a signal the
    /// tracer could not tell from its own, never reaped, or its exec failed.
    #[default]
    Unknown,
    /// The root called `exit` after a successful exec, so its status is its own code.
    Exited,
    /// The root was killed by a signal.
    Signaled,
}

#[derive(Default)]
pub struct Trace {
    /// Every path the process tree looked at, lexically resolved.
    pub touched: HashMap<PathBuf, Touch>,
    /// The process tree opened procfs environ or executed an environment-dump utility.
    pub reads_full_environment: bool,
    /// Runtime hook evidence for this launch, absent when no hook ran.
    pub(crate) shim: Option<crate::shim::Evidence>,
    /// Hooks actually injected into the traced launch, whether or not they emitted events.
    pub(crate) shim_runtimes: Vec<&'static str>,
    /// Kernel evidence about changes to the active runtime-hook scratch tree.
    #[cfg(unix)]
    pub(crate) shim_activity: Option<ShimActivity>,
    /// Scratch tree proven safe to omit from persistent write targets.
    pub(crate) shim_verified_root: Option<PathBuf>,
    /// All named write targets, including ignored and outside paths.
    pub file_command_writes: HashSet<PathBuf>,
    /// First observations are present only for Linux runs with a recording scope.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub seen: Option<HashMap<PathBuf, identity::Observation>>,
    /// First getdents observations.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub listings: HashMap<PathBuf, identity::ListSeen>,
    /// Paths hidden from an overlay directory listing, in host filesystem coordinates.
    pub(crate) overlay_hidden: HashSet<PathBuf>,
    /// Hash of the active overlay view, absent for syscall observers.
    pub(crate) overlay_view: Option<String>,
    /// Overlay frontend used for provenance, or the platform default when absent.
    pub(crate) overlay_frontend: Option<&'static str>,
    /// Canonical export roots used to scope runtime-hook evidence.
    pub(crate) overlay_roots: Vec<PathBuf>,
    /// Paths and inodes that the run may have modified.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub footprint: identity::Footprint,
    /// Direct writable opens whose content prior was bound to a confirmed read.
    pub bound_priors: BTreeSet<String>,
    /// Paths the run wrote, renamed, removed or created, as the run named them.
    /// These are outputs, not inputs.
    pub written: HashSet<PathBuf>,
    /// Directories the run created. Everything below one is an output too.
    pub created_dirs: Vec<PathBuf>,
    /// Reasons the observation may be incomplete. A run with any is never recorded.
    pub unsound: Vec<String>,
    /// Exit status of the command (128 + signal when killed).
    pub status: i32,
    /// How the root finished. `status` alone cannot say: a normal exit with code 130 and a
    /// kill by signal 2 both report 130.
    pub exit_kind: ExitKind,
    /// Each in-scope physical path the run wrote, to its key.
    pub keys: HashMap<PathBuf, String>,
    /// State of each in-scope key before the run first wrote it.
    pub priors: BTreeMap<String, String>,
    /// The shared pre-run attribute snapshot, absent when Git evidence is unsafe.
    pub oid_epoch: Option<Arc<crate::oid_attrs::Epoch>>,
    /// Unit tests can construct synthetic traces without ever starting a command.
    #[cfg(test)]
    pub(crate) oid_epoch_captured: bool,
    /// Git attributes or repository metadata may have changed during the run.
    pub oid_attrs_changed: bool,
    /// Reasons the planner cannot replay this run (at most 16, deduplicated). Not fatal.
    pub unplannable: Vec<String>,
}

impl Trace {
    pub fn is_output(&self, p: &Path) -> bool {
        self.written.contains(p) || self.created_dirs.iter().any(|d| p.starts_with(d))
    }
}

//! Observing what a command reads and writes.

use crate::ignore::Ignore;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Where the tracer records what the run's writes replace: repository paths under `root`.
/// Keys are relative to `real_root`, the canonical path of `root`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct Scope<'a> {
    pub root: &'a Path,
    pub real_root: PathBuf,
    pub ignore: &'a Ignore,
    /// Attribute evidence observed once before the traced command starts.
    pub oid_epoch: Option<Arc<crate::oid_attrs::Epoch>>,
    /// Observe descriptor offsets for the whole-command cache guard only.
    pub observe_reads: bool,
    /// Raw repository-relative paths whose changed contents need read evidence.
    pub consumption_candidates: Option<&'a HashSet<String>>,
    /// Observe unit-only sources that cannot be represented by a file trace.
    pub unit_floor: bool,
}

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
const TRACER: &str = "ptrace-seccomp";
pub(crate) mod identity;
pub(crate) mod version;
use version::TRACER_VERSION;

/// Whether this process records. On Linux that is the host. On macOS it is an opt-in
/// (`STOOP_MACOS_TRACE=dtrace`): DTrace needs root and, on a developer Mac, a changed
/// System Integrity Protection setting. Whether DTrace answers is decided when a run starts.
pub fn supported() -> bool {
    #[cfg(target_os = "macos")]
    if macos::requested() {
        // A recorded proof is trusted only where the tracer that made it can still run.
        return macos::capability().is_ok();
    }
    cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
}

/// The tracer a proof recorded here would name, and its version.
fn current_tracer() -> (String, u32) {
    #[cfg(target_os = "macos")]
    if macos::requested() {
        return (macos::tracer_name(), macos::TRACER_VERSION);
    }
    (TRACER.to_owned(), TRACER_VERSION)
}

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
    pub fn current() -> Self {
        let (tracer, version) = current_tracer();
        Self {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            tracer,
            version,
            contract: None,
        }
    }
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

    #[cfg(target_os = "macos")]
    pub fn dtrace() -> Self {
        Self {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            tracer: macos::tracer_name(),
            version: macos::TRACER_VERSION,
            contract: None,
        }
    }

    pub fn is_current(&self) -> bool {
        let (tracer, version) = current_tracer();
        supported()
            && self.os == std::env::consts::OS
            && self.arch == std::env::consts::ARCH
            && self.tracer == tracer
            && self.contract.is_none()
            && self.version == version
    }
}
/// One successful exec, linked to the process image that launched it.
/// This bounded, in-memory observation is diagnostic only and is never part of a proof.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct ExecEvent {
    pub parent: Option<usize>,
    pub requested: PathBuf,
    pub argv: Vec<OsString>,
    pub executable: PathBuf,
    pub effective_argv: Vec<OsString>,
    pub cwd: PathBuf,
}

/// The destination stat at a successful rename exit, verified against the source at entry.
#[allow(dead_code)] // Removed with the tracers in Z1 commit 3.
#[derive(Clone, Debug)]
pub struct AtomicLanding {
    pub stat: identity::FileStat,
}
/// Checkout identity captured immediately before a traced launch.
#[allow(dead_code)] // Removed with the tracers in Z1 commit 3.
#[derive(Clone, Debug)]
pub(crate) struct SocketRootSnapshot {
    pub(crate) path: PathBuf,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[allow(dead_code)] // Removed with the tracers in Z1 commit 3.
impl SocketRootSnapshot {
    pub(crate) fn capture(root: &Path) -> Option<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let path = std::fs::canonicalize(root).ok()?;
            let named = std::fs::metadata(root).ok()?;
            let physical = std::fs::metadata(&path).ok()?;
            if !named.is_dir() || (named.dev(), named.ino()) != (physical.dev(), physical.ino()) {
                return None;
            }
            Some(Self {
                path,
                dev: named.dev(),
                ino: named.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = root;
            None
        }
    }

    pub(crate) fn still_names(&self, root: &Path) -> bool {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            std::fs::canonicalize(root).is_ok_and(|path| path == self.path)
                && std::fs::metadata(root).is_ok_and(|metadata| {
                    metadata.is_dir() && (metadata.dev(), metadata.ino()) == (self.dev, self.ino)
                })
        }
        #[cfg(not(unix))]
        {
            let _ = root;
            false
        }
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
#[allow(dead_code)] // Tracer-only fields are removed in Z1 commit 3.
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
    /// Unix socket names observed absent at connect exit, independent of ignore rules.
    pub socket_absences: BTreeSet<PathBuf>,
    pub(crate) socket_root_snapshot: Option<SocketRootSnapshot>,
    /// File versions whose descriptor offsets provide whole-file read evidence.
    pub consumed: HashSet<identity::FileStat>,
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
    /// Transient verified atomic replacements, keyed by the destination's existing proof key.
    pub atomic_landings: BTreeMap<String, AtomicLanding>,
    /// Direct writable opens whose content prior was bound to a confirmed read.
    pub bound_priors: BTreeSet<String>,
    /// Repository symlinks whose targets passed through a proc magic link at entry.
    pub magic_links: HashSet<PathBuf>,
    /// Paths the run wrote, renamed, removed or created, as the run named them.
    /// These are outputs, not inputs.
    pub written: HashSet<PathBuf>,
    /// Directories the run created. Everything below one is an output too.
    pub created_dirs: Vec<PathBuf>,
    /// Reasons the observation may be incomplete. A run with any is never recorded.
    pub unsound: Vec<String>,
    /// Unit-only reasons a launch cannot be used as proof.
    #[allow(dead_code)]
    pub unit_refusals: Vec<String>,
    /// Raw outside lookups containing `..` that failed while a unit ran.
    #[allow(dead_code)]
    pub dotdot_misses: Vec<String>,
    /// Missing outside referents reached through a final symlink in a unit launch, with the original link.
    #[allow(dead_code)]
    pub link_misses: BTreeMap<PathBuf, PathBuf>,
    /// Exit status of the command (128 + signal when killed).
    pub status: i32,
    /// How the root finished. `status` alone cannot say: a normal exit with code 130 and a
    /// kill by signal 2 both report 130.
    pub exit_kind: ExitKind,
    /// Each in-scope physical path the run wrote, to its key.
    pub keys: HashMap<PathBuf, String>,
    /// State of each in-scope key before the run first wrote it.
    pub priors: BTreeMap<String, String>,
    /// Blob ids captured in the same read as each content prior.
    pub prior_oids: BTreeMap<String, String>,
    /// Attribute state under which each content prior's blob id was calculated.
    pub prior_oid_bases: BTreeMap<String, crate::oid_attrs::OidBasis>,
    /// The shared pre-run attribute snapshot, absent when Git evidence is unsafe.
    pub oid_epoch: Option<Arc<crate::oid_attrs::Epoch>>,
    /// Unit tests can construct synthetic traces without ever starting a command.
    #[cfg(test)]
    pub(crate) oid_epoch_captured: bool,
    /// Git attributes or repository metadata may have changed during the run.
    pub oid_attrs_changed: bool,
    /// Reasons the planner cannot replay this run (at most 16, deduplicated). Not fatal.
    pub unplannable: Vec<String>,
    /// Successful execs, present only for an ordinary, traced `stoop run`.
    pub execs: Option<Vec<ExecEvent>>,
}

impl Trace {
    pub fn is_output(&self, p: &Path) -> bool {
        self.written.contains(p) || self.created_dirs.iter().any(|d| p.starts_with(d))
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod linux;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub use linux::run;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use linux::run_with_shim;

#[cfg(target_os = "macos")]
#[allow(dead_code)] // Removed with the tracers in Z1 commit 3.
pub(crate) mod macos;

/// macOS records through DTrace when asked to, and otherwise has no tracer.
#[cfg(target_os = "macos")]
pub fn run(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
    _observe_execs: bool,
) -> std::io::Result<Trace> {
    if macos::requested() {
        return macos::record(argv, cwd, allow_network, scope);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        UNAVAILABLE,
    ))
}

#[cfg(target_os = "macos")]
pub(crate) fn run_with_shim(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
    _observe_execs: bool,
    events: &Path,
) -> std::io::Result<Trace> {
    if macos::requested() {
        return macos::record_with_shim(argv, cwd, allow_network, scope, events);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        UNAVAILABLE,
    ))
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub(crate) fn run_with_shim(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
    observe_execs: bool,
    _events: &Path,
) -> std::io::Result<Trace> {
    run(argv, cwd, allow_network, scope, observe_execs)
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
pub fn run(
    _argv: &[std::ffi::OsString],
    _cwd: &Path,
    _allow_network: bool,
    _scope: Option<&Scope<'_>>,
    _observe_execs: bool,
) -> std::io::Result<Trace> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        UNAVAILABLE,
    ))
}

#[cfg(all(
    test,
    not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
mod tests {
    use super::*;

    #[test]
    fn a_linux_proof_is_never_current_where_tracing_is_unavailable() {
        let linux = Provenance {
            os: "linux".into(),
            arch: "x86_64".into(),
            tracer: TRACER.into(),
            version: TRACER_VERSION,
            contract: None,
        };
        assert!(!linux.is_current());
        assert!(!Provenance::current().is_current());
    }
}

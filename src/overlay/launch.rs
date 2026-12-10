//! Platform launchers mount a started Host-backed server for one command.
//!
//! A launcher arms an independent watchdog before mounting anything. On every exit path,
//! including process death, the watchdog stops the command tree and removes every mount in
//! reverse order. It is disarmed only after teardown has been confirmed. Failure to confirm
//! teardown vetoes proof creation. Reads outside the observed roots remain untracked.

use std::ffi::OsString;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::Running;

/// One mounted export. The index is the export number passed to `Host::root`.
#[derive(Clone, Debug)]
pub struct ObservedRoot {
    pub path: PathBuf,
    pub export: u32,
}

/// How the command receives its standard streams.
#[derive(Clone, Copy, Debug)]
pub enum StdioMode {
    Inherit,
    Null,
}

/// Inputs to a platform launcher. The first root is the checkout.
#[derive(Clone, Debug)]
pub struct LaunchSpec {
    pub argv: Vec<OsString>,
    /// Environment overrides; `None` removes a variable from the inherited environment.
    pub env: Vec<(OsString, Option<OsString>)>,
    pub cwd: PathBuf,
    pub roots: Vec<ObservedRoot>,
    pub hidden_paths: Vec<PathBuf>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
}

/// Runs the command through a started server, then confirms all mounts are gone.
///
/// Errors before the child starts may permit fallback to another observer. An error after
/// the child starts must never cause the command to be run a second time. Implementations
/// must also distinguish a teardown failure so callers can veto recording.
pub trait Launcher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        server: &mut dyn Running,
    ) -> Result<ExitStatus, LaunchError>;
}

#[derive(Debug)]
pub struct LaunchError {
    pub source: io::Error,
    pub child_started: bool,
    pub teardown_failed: bool,
    /// Completed child status, retained even if teardown failed.
    pub status: Option<ExitStatus>,
}

/// A command's own spawn failure must go directly to the plain execution path,
/// without trying other overlay tiers.
pub(crate) const COMMAND_START_FAILED: &str = "command failed to start: ";

/// Eight healthy Linux checks across x86 and ARM on all four tiers measured
/// 0.34 to 0.66 ms. This limit leaves more than 15,000 times that maximum.
pub(crate) const MOUNT_CHECK_LIMIT: Duration = Duration::from_millis(10_000);

/// The name looked up under each root by the mount check. Any answer proves the server is
/// there, so the name is not expected to exist.
pub(crate) const MOUNT_CHECK_NAME: &str = ".stoop/.mount-check";

/// The outcome of the mount check.
pub(crate) enum MountCheck {
    Answered(Duration),
    TimedOut(Duration),
    Failed(io::Error),
}

/// Stats each root and looks up `MOUNT_CHECK_NAME` under it, on a worker thread, and waits
/// at most `limit`. A server that stops answering blocks the worker, not the caller. The
/// caller then reports the tier unavailable, and its process exits or unmounts the root,
/// which ends the worker.
pub(crate) fn check_mounts(roots: Vec<PathBuf>, limit: Duration) -> MountCheck {
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("overlay-mount-check".into())
        .spawn(move || {
            let result = roots.iter().try_for_each(|root| {
                std::fs::metadata(root)?;
                match std::fs::symlink_metadata(root.join(MOUNT_CHECK_NAME)) {
                    Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
                    _ => Ok(()),
                }
            });
            let _ = sender.send(result);
        });
    if let Err(error) = spawned {
        return MountCheck::Failed(error);
    }
    match receiver.recv_timeout(limit) {
        Ok(Ok(())) => MountCheck::Answered(started.elapsed()),
        Ok(Err(error)) => MountCheck::Failed(error),
        Err(RecvTimeoutError::Timeout) => MountCheck::TimedOut(limit),
        Err(RecvTimeoutError::Disconnected) => {
            MountCheck::Failed(io::Error::other("mount check stopped"))
        }
    }
}

/// The check as a launcher reports it: the elapsed time when it passed, else the reason.
pub(crate) fn mount_check_result(check: MountCheck) -> io::Result<Duration> {
    match check {
        MountCheck::Answered(elapsed) => Ok(elapsed),
        MountCheck::TimedOut(limit) => Err(io::Error::other(format!(
            "mount did not answer within {} ms",
            limit.as_millis()
        ))),
        MountCheck::Failed(error) => Err(io::Error::other(format!("mount check failed: {error}"))),
    }
}

/// The prefix of a reason that refuses the proof while the command keeps its status. The
/// launcher uses it for a refusal it chose, such as a process that outlived the command.
pub(crate) const NOT_RECORDED: &str = "not recorded: ";

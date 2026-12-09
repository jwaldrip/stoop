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

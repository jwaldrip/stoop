//! Small platform helpers that behave the same on Unix and Windows.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitStatus;

/// A private top-level directory with an engine-safe mount name.
#[cfg(unix)]
pub(crate) struct CheckScratch(pub std::path::PathBuf);

#[cfg(unix)]
impl CheckScratch {
    pub fn new() -> Result<Self, String> {
        use std::os::unix::ffi::OsStringExt;
        let mut template = b"/tmp/stoop-check-XXXXXX\0".to_vec();
        // SAFETY: writable, NUL-terminated template with six trailing Xs.
        if unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) }.is_null() {
            return Err(format!(
                "create check directory: {}",
                std::io::Error::last_os_error()
            ));
        }
        template.pop();
        let mut dir = Self(std::ffi::OsString::from_vec(template).into());
        dir.0 = dir.0.canonicalize().map_err(|e| e.to_string())?;
        Ok(dir)
    }
}

#[cfg(unix)]
impl Drop for CheckScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Files stoop creates for its own use are private to the user where the platform has modes.
pub trait Private {
    /// Owner read and write only on Unix. Windows has no mode bits, so nothing changes there.
    fn private(&mut self) -> &mut Self;
}

impl Private for OpenOptions {
    fn private(&mut self) -> &mut Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            self.mode(0o600)
        }
        #[cfg(windows)]
        {
            self
        }
    }
}

/// Whether the user made the store at `store` one that other users write to.
fn shared(store: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(store).is_ok_and(|metadata| metadata.mode() & 0o022 != 0)
    }
    #[cfg(windows)]
    {
        let _ = store;
        false
    }
}

/// What stoop creates in the proof store at `store`. Stoop refuses a store other users can
/// write, so what it creates is not group- or world-writable, whatever the umask: CircleCI's
/// machine images and Ubuntu desktops run with umask 0002. Who may read it is still the umask's
/// decision, and so is everything in a store the user already shared.
pub trait Stored {
    /// At most `0644` for a file and `0755` for a directory on Unix. Nothing on Windows.
    fn stored(&mut self, store: &Path) -> &mut Self;
}

impl Stored for OpenOptions {
    fn stored(&mut self, store: &Path) -> &mut Self {
        #[cfg(unix)]
        if !shared(store) {
            use std::os::unix::fs::OpenOptionsExt;
            self.mode(0o644);
        }
        #[cfg(windows)]
        let _ = shared(store);
        self
    }
}

impl Stored for DirBuilder {
    fn stored(&mut self, store: &Path) -> &mut Self {
        #[cfg(unix)]
        if !shared(store) {
            use std::os::unix::fs::DirBuilderExt;
            self.mode(0o755);
        }
        #[cfg(windows)]
        let _ = shared(store);
        self
    }
}

/// [`std::fs::create_dir_all`] for `path`, the store at `store` or a directory in it.
pub fn create_store_dir_all(store: &Path, path: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).stored(store).create(path)
}

/// [`std::fs::write`] for a file in the store at `store`.
pub fn write_store_file(store: &Path, path: &Path, bytes: impl AsRef<[u8]>) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .stored(store)
        .open(path)?
        .write_all(bytes.as_ref())
}

/// The exit code stoop reports for a finished command: its own code, or 128 plus the signal
/// that killed it. Windows has no signals; a process that dies with an NTSTATUS such as
/// `0xC0000005` already carries it as its exit code.
pub fn exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        128 + status.signal().unwrap_or(0)
    }
    #[cfg(not(unix))]
    {
        1
    }
}

/// How a finished command ended. A normal exit keeps its own code, however high; only a kill by
/// a signal is `Signaled`. Windows has no signals.
pub fn exit_kind(status: ExitStatus) -> crate::trace::ExitKind {
    if status.code().is_some() {
        crate::trace::ExitKind::Exited
    } else {
        crate::trace::ExitKind::Signaled
    }
}

/// The `bash` a `stoop sh` step runs under. On Unix, the one the shell finds. Windows searches
/// System32 before `PATH`, where `bash.exe` is the WSL launcher and runs nothing without a
/// distribution installed, so look through `PATH` ourselves and skip Windows' own copies. Only
/// absolute `PATH` entries count: an empty or relative entry would pick a `bash.exe` out of the
/// working directory. When none is found the bare name is used, and Windows resolves it, which
/// can be the WSL launcher.
pub fn bash() -> std::ffi::OsString {
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            if !dir.is_absolute() {
                continue;
            }
            let lower = dir.to_string_lossy().to_ascii_lowercase();
            if lower.contains("\\windows\\system32") || lower.contains("\\windowsapps") {
                continue;
            }
            let candidate = dir.join("bash.exe");
            if candidate.is_file() {
                return candidate.into_os_string();
            }
        }
    }
    std::ffi::OsString::from("bash")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Command;

    fn finished(script: &str) -> ExitStatus {
        Command::new("sh").args(["-c", script]).status().unwrap()
    }

    #[test]
    fn a_high_exit_code_is_a_normal_exit_and_a_signal_is_not() {
        for code in [1, 127, 128, 130, 200, 255] {
            let status = finished(&format!("exit {code}"));
            assert_eq!(exit_code(status), code);
            assert_eq!(exit_kind(status), crate::trace::ExitKind::Exited, "{code}");
        }
        let killed = finished("kill -INT $$");
        assert_eq!(exit_code(killed), 128 + libc::SIGINT);
        assert_eq!(exit_kind(killed), crate::trace::ExitKind::Signaled);
    }
}

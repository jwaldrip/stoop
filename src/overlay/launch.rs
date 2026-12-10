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
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn unix_socket_path_limit() -> usize {
    // SAFETY: zero is a valid initial representation of sockaddr_un.
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_path.len() - 1
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn socket_directory(
    temp: Option<&std::path::Path>,
    name: &str,
    socket: &str,
    limit: usize,
) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;

    let directory = temp
        .unwrap_or_else(|| std::path::Path::new("/tmp"))
        .join(name);
    if directory.as_os_str().as_bytes().len() + 1 + socket.len() <= limit {
        directory
    } else {
        std::path::Path::new("/tmp").join(name)
    }
}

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

/// Healthy Linux checks across x86 and ARM on all four tiers measured 0.32 to
/// 1.51 ms. This limit leaves more than 6,600 times that maximum.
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
pub(crate) const CHECKOUT_BUSY: &str = "the checkout is still in use after the command ended";

/// File descriptors the command would inherit from this process.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn inherited_descriptors() -> io::Result<Vec<i32>> {
    #[cfg(target_os = "linux")]
    let candidates: Vec<i32> = std::fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            let name = entry?.file_name();
            name.to_str()
                .and_then(|name| name.parse().ok())
                .ok_or_else(|| io::Error::other("invalid descriptor entry"))
        })
        .collect::<io::Result<_>>()?;

    #[cfg(target_os = "macos")]
    let candidates: Vec<i32> = {
        let pid = unsafe { libc::getpid() };
        let bytes =
            unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if bytes <= 0 {
            return Err(io::Error::last_os_error());
        }
        let mut capacity = bytes as usize / std::mem::size_of::<libc::proc_fdinfo>() + 32;
        loop {
            let mut entries = vec![
                libc::proc_fdinfo {
                    proc_fd: 0,
                    proc_fdtype: 0
                };
                capacity
            ];
            let bytes = i32::try_from(entries.len() * std::mem::size_of::<libc::proc_fdinfo>())
                .map_err(|_| io::Error::other("descriptor table too large"))?;
            let got = unsafe {
                libc::proc_pidinfo(
                    pid,
                    libc::PROC_PIDLISTFDS,
                    0,
                    entries.as_mut_ptr().cast(),
                    bytes,
                )
            };
            if got <= 0 {
                return Err(io::Error::last_os_error());
            }
            if got < bytes {
                entries.truncate(got as usize / std::mem::size_of::<libc::proc_fdinfo>());
                break entries.into_iter().map(|entry| entry.proc_fd).collect();
            }
            capacity *= 2;
        }
    };

    let mut inherited = vec![0, 1, 2];
    for fd in candidates.into_iter().filter(|&fd| fd > 2) {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
            inherited.push(fd);
        } else if flags < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBADF) {
                return Err(error);
            }
        }
    }
    inherited.sort_unstable();
    inherited.dedup();
    Ok(inherited)
}

#[cfg(target_os = "linux")]
pub(crate) struct StartupDescriptor {
    pub(crate) target: i32,
    pub(crate) source: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
pub(crate) struct StartupDescriptors {
    pub(crate) count: usize,
    pub(crate) entries: Vec<StartupDescriptor>,
}

/// Snapshot caller-owned descriptors before stoop opens any of its own. The
/// duplicates preserve the open file descriptions and remain close-on-exec.
#[cfg(target_os = "linux")]
pub(crate) fn startup_descriptors() -> io::Result<&'static StartupDescriptors> {
    use std::os::fd::FromRawFd;
    static SNAPSHOT: std::sync::LazyLock<Result<StartupDescriptors, String>> =
        std::sync::LazyLock::new(|| {
            let fds = inherited_descriptors()
                .map_err(|error| error.to_string())?
                .into_iter()
                .filter(|fd| *fd > 2)
                .collect::<Vec<_>>();
            let count = fds.len();
            let mut entries = Vec::new();
            if count <= 1024 {
                for target in fds {
                    let source = unsafe { libc::fcntl(target, libc::F_DUPFD_CLOEXEC, 3) };
                    if source < 0 {
                        return Err(format!(
                            "cannot snapshot descriptor {target}: {}",
                            io::Error::last_os_error()
                        ));
                    }
                    entries.push(StartupDescriptor {
                        target,
                        source: unsafe { std::os::fd::OwnedFd::from_raw_fd(source) },
                    });
                }
            }
            Ok(StartupDescriptors { count, entries })
        });
    match &*SNAPSHOT {
        Ok(snapshot) => Ok(snapshot),
        Err(message) => Err(io::Error::other(message.clone())),
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::inherited_descriptors;
    use super::socket_directory;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    const SOCKETS: [(&str, &str); 2] = [
        ("stoop-linux-0123456789abcdef0123456789abcdef", "control"),
        ("stoop-0123456789abcdef01234567", "nfs"),
    ];

    fn temp_for_length(length: usize, name: &str, socket: &str) -> PathBuf {
        let suffix = format!("/{name}/{socket}");
        PathBuf::from(format!("/{}", "x".repeat(length - suffix.len() - 1)))
    }

    #[test]
    fn socket_directory_keeps_fitting_tmpdir() {
        for limit in 80..=128 {
            for (name, socket) in SOCKETS {
                let temp = temp_for_length(limit - 1, name, socket);
                let expected = temp.join(name);
                assert_eq!(
                    expected.join(socket).as_os_str().as_bytes().len(),
                    limit - 1
                );
                assert_eq!(socket_directory(Some(&temp), name, socket, limit), expected);
            }
        }
    }

    #[test]
    fn socket_directory_keeps_tmpdir_at_limit() {
        for limit in 80..=128 {
            for (name, socket) in SOCKETS {
                let temp = temp_for_length(limit, name, socket);
                let expected = temp.join(name);
                assert_eq!(expected.join(socket).as_os_str().as_bytes().len(), limit);
                assert_eq!(socket_directory(Some(&temp), name, socket, limit), expected);
            }
        }
    }

    #[test]
    fn socket_directory_falls_back_one_byte_over_limit() {
        for limit in 80..=128 {
            for (name, socket) in SOCKETS {
                let temp = temp_for_length(limit + 1, name, socket);
                assert_eq!(
                    temp.join(name).join(socket).as_os_str().as_bytes().len(),
                    limit + 1
                );
                assert_eq!(
                    socket_directory(Some(&temp), name, socket, limit),
                    Path::new("/tmp").join(name)
                );
            }
        }
    }

    #[test]
    fn socket_directory_defaults_to_tmp_when_unset() {
        for limit in 80..=128 {
            for (name, socket) in SOCKETS {
                assert_eq!(
                    socket_directory(None, name, socket, limit),
                    Path::new("/tmp").join(name)
                );
            }
        }
    }

    #[test]
    fn socket_directory_measures_bytes_not_characters() {
        let temp = PathBuf::from(format!("/{}", "é".repeat(40)));
        for (name, socket) in SOCKETS {
            let length = temp.join(name).join(socket).as_os_str().as_bytes().len();
            assert_eq!(
                socket_directory(Some(&temp), name, socket, length - 1),
                Path::new("/tmp").join(name)
            );
        }
    }

    #[test]
    fn inherited_descriptors_distinguish_close_on_exec() {
        let source = std::fs::File::open("/dev/null").unwrap();
        let open = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, 100) };
        let closed = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100) };
        assert!(open >= 0 && closed >= 0);
        let _open = unsafe { OwnedFd::from_raw_fd(open) };
        let _closed = unsafe { OwnedFd::from_raw_fd(closed) };
        let fds = inherited_descriptors().unwrap();
        assert!(
            fds.contains(&open),
            "a descriptor the command inherits was missed"
        );
        assert!(
            !fds.contains(&closed),
            "a close-on-exec descriptor was included"
        );
    }
}

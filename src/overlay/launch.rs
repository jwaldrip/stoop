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

/// An exclusive claim on one overlay root, held for as long as this value lives.
///
/// A flock belongs to the open file description, not to the descriptor, so every process that
/// holds a copy of the descriptor holds the lock. `O_CLOEXEC` closes the copy when a child
/// execs, but a child that another thread of this process has forked and not yet exec'd holds a
/// copy for that span. Closing the owner's descriptor alone would leave the root locked until
/// that child execs, and a descriptor that did reach a long-lived child would keep it locked for
/// the child's life. An explicit `LOCK_UN` releases the lock on the description whoever holds a
/// copy of it, so the owner's drop is what ends the claim.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug)]
pub(crate) struct RootLock(std::fs::File);

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl RootLock {
    /// Takes the lock on `file` without waiting. A lock someone else holds is `WouldBlock`, and
    /// `file` is closed again.
    pub(crate) fn try_lock(file: std::fs::File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        loop {
            // SAFETY: the descriptor is open for as long as `file` is.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(Self(file));
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Drop for RootLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: the descriptor is open for as long as `self` is. Unlocking a lock this value
        // holds cannot fail in a way that matters: the descriptor closes right after either way.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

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

/// Checks whether caller-owned descriptors are safe to interrupt and replay under a peer stop.
#[cfg(target_os = "linux")]
pub(crate) fn peer_stop_inputs() -> Result<(), String> {
    let snapshot = startup_descriptors()
        .map_err(|error| format!("startup descriptors unavailable: {error}"))?;
    check_peer_stop_descriptors(0, snapshot)
}

#[cfg(target_os = "linux")]
fn check_peer_stop_descriptors(stdin_fd: i32, snapshot: &StartupDescriptors) -> Result<(), String> {
    use std::os::fd::AsRawFd;

    if snapshot.count != snapshot.entries.len() {
        return Err(format!(
            "{} inherited descriptors exceed the forwarding limit of {}",
            snapshot.count,
            snapshot.entries.len()
        ));
    }
    classify_peer_stop_fd(stdin_fd, stdin_fd, true, false, |fd| {
        std::fs::read_link(format!("/proc/self/fd/{fd}"))
    })?;
    for entry in &snapshot.entries {
        classify_peer_stop_fd(entry.target, entry.source.as_raw_fd(), false, true, |fd| {
            std::fs::read_link(format!("/proc/self/fd/{fd}"))
        })?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
fn classify_peer_stop_fd(
    label_fd: i32,
    inspect_fd: i32,
    allow_cloexec: bool,
    reject_writable: bool,
    readlink: impl FnOnce(i32) -> io::Result<PathBuf>,
) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;

    let fd_flags = unsafe { libc::fcntl(inspect_fd, libc::F_GETFD) };
    if fd_flags < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EBADF) {
            return Ok(());
        }
        return Err(format!("fd {label_fd}: fcntl F_GETFD failed: {err}"));
    }
    if allow_cloexec && fd_flags & libc::FD_CLOEXEC != 0 {
        return Ok(());
    }

    let status_flags = unsafe { libc::fcntl(inspect_fd, libc::F_GETFL) };
    if status_flags < 0 {
        return Err(format!(
            "fd {label_fd}: fcntl F_GETFL failed: {}",
            io::Error::last_os_error()
        ));
    }
    if status_flags & libc::O_PATH != 0 {
        return Err(format!("fd {label_fd}: O_PATH descriptor"));
    }
    let accmode = status_flags & libc::O_ACCMODE;
    if reject_writable && accmode != libc::O_RDONLY {
        return Err(format!("fd {label_fd}: writable descriptor"));
    }

    let mut stat = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstat(inspect_fd, stat.as_mut_ptr()) } != 0 {
        return Err(format!(
            "fd {label_fd}: fstat failed: {}",
            io::Error::last_os_error()
        ));
    }
    let stat = unsafe { stat.assume_init() };
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFCHR => {
            let major = libc::major(stat.st_rdev) as u32;
            let minor = libc::minor(stat.st_rdev) as u32;
            if (major, minor) == (1, 3) || (major, minor) == (1, 5) {
                Ok(())
            } else {
                Err(format!("fd {label_fd}: character device {major}:{minor}"))
            }
        }
        libc::S_IFIFO => {
            if accmode != libc::O_RDONLY {
                return Err(format!("fd {label_fd}: writable pipe or FIFO"));
            }
            let target = readlink(inspect_fd)
                .map_err(|err| format!("fd {label_fd}: cannot inspect pipe target: {err}"))?;
            if !target.as_os_str().as_bytes().starts_with(b"pipe:") {
                return Err(format!("fd {label_fd}: named FIFO"));
            }
            let mut poll = libc::pollfd {
                fd: inspect_fd,
                events: libc::POLLIN,
                revents: 0,
            };
            loop {
                let rc = unsafe { libc::poll(&mut poll, 1, 0) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(format!("fd {label_fd}: poll failed: {err}"));
                }
                break;
            }
            if poll.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
                return Err(format!("fd {label_fd}: pipe error state"));
            }
            if poll.revents & libc::POLLHUP == 0 {
                return Err(format!("fd {label_fd}: pipe with a writer"));
            }
            if poll.revents & libc::POLLIN != 0 {
                return Err(format!("fd {label_fd}: pipe has unread bytes"));
            }
            let mut unread: libc::c_int = 0;
            if unsafe { libc::ioctl(inspect_fd, libc::FIONREAD, &mut unread) } < 0 {
                return Err(format!(
                    "fd {label_fd}: ioctl FIONREAD failed: {}",
                    io::Error::last_os_error()
                ));
            }
            if unread != 0 {
                return Err(format!("fd {label_fd}: pipe has unread bytes"));
            }
            Ok(())
        }
        libc::S_IFREG => Err(format!("fd {label_fd}: regular file")),
        libc::S_IFSOCK => Err(format!("fd {label_fd}: socket")),
        libc::S_IFDIR => Err(format!("fd {label_fd}: directory")),
        libc::S_IFLNK => Err(format!("fd {label_fd}: symlink")),
        libc::S_IFBLK => Err(format!("fd {label_fd}: block device")),
        _ => Err(format!("fd {label_fd}: unsupported descriptor type")),
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::inherited_descriptors;
    use super::socket_directory;
    use super::RootLock;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread::JoinHandle;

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

    static NEXT_LOCK_FILE: AtomicU64 = AtomicU64::new(0);

    /// A lock file in a directory of its own.
    struct LockFile(PathBuf);

    impl LockFile {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "stoop-root-lock-{}-{}",
                std::process::id(),
                NEXT_LOCK_FILE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&directory).unwrap();
            Self(directory.join("lock"))
        }

        /// Every call is a new open file description, as another process would have.
        fn open(&self) -> File {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&self.0)
                .unwrap()
        }

        fn lock(&self) -> io::Result<RootLock> {
            RootLock::try_lock(self.open())
        }

        /// The same claim as a bare flock: only closing every copy of the descriptor releases it.
        fn bare(&self) -> io::Result<File> {
            let file = self.open();
            // SAFETY: the descriptor is open for as long as `file` is.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(file)
        }
    }

    impl Drop for LockFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    fn close_on_exec_pipe() -> (RawFd, RawFd) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        for fd in fds {
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        (fds[0], fds[1])
    }

    /// A child process held between `fork` and `exec`, where it has a copy of every descriptor
    /// this process had open when it forked. A process another thread forks looks like this for a
    /// moment; the hold makes that moment last until `release`.
    struct ForkedChild {
        go: RawFd,
        thread: Option<JoinHandle<io::Result<std::process::ExitStatus>>>,
    }

    impl ForkedChild {
        fn hold() -> Self {
            let (ready_read, ready_write) = close_on_exec_pipe();
            let (go_read, go_write) = close_on_exec_pipe();
            let mut command = Command::new("/usr/bin/true");
            // SAFETY: the closure calls only close, write and read, which are safe between fork
            // and exec.
            unsafe {
                command.pre_exec(move || {
                    libc::close(ready_read);
                    libc::close(go_write);
                    let byte = 1u8;
                    libc::write(ready_write, (&byte as *const u8).cast(), 1);
                    let mut wait = 0u8;
                    libc::read(go_read, (&mut wait as *mut u8).cast(), 1);
                    Ok(())
                });
            }
            let thread = std::thread::spawn(move || command.status());
            let mut poll = libc::pollfd {
                fd: ready_read,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut poll, 1, 10_000) };
            unsafe {
                libc::close(ready_read);
                libc::close(ready_write);
                libc::close(go_read);
            }
            assert_eq!(
                ready, 1,
                "the child never reached the point between fork and exec"
            );
            Self {
                go: go_write,
                thread: Some(thread),
            }
        }

        /// Lets the child exec, which closes its copies, and waits for it to finish.
        fn release(mut self) {
            self.finish();
        }

        fn finish(&mut self) {
            if let Some(thread) = self.thread.take() {
                let byte = 1u8;
                unsafe {
                    libc::write(self.go, (&byte as *const u8).cast(), 1);
                    libc::close(self.go);
                }
                assert!(thread.join().unwrap().unwrap().success());
            }
        }
    }

    impl Drop for ForkedChild {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                self.finish();
            }
        }
    }

    /// A long-lived child that was handed `fd` across exec, as a descriptor that lost its
    /// close-on-exec flag would be.
    struct Inheritor(Child);

    impl Inheritor {
        fn spawn(fd: RawFd) -> Self {
            let mut command = Command::new("/bin/sleep");
            command.arg("60");
            // SAFETY: the closure calls only fcntl, which is safe between fork and exec.
            unsafe {
                command.pre_exec(move || {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            Self(command.spawn().unwrap())
        }
    }

    impl Drop for Inheritor {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn a_lock_is_exclusive_until_its_owner_drops() {
        let file = LockFile::new();
        let lock = file.lock().unwrap();
        assert_eq!(file.lock().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(lock);
        file.lock().unwrap();
    }

    #[test]
    fn a_process_forked_while_the_lock_is_held_does_not_keep_it_past_the_owners_drop() {
        // Control: a bare flock outlives the owner's close for as long as a forked process holds
        // its copy of the descriptor, so the hold below does stand in for the real race.
        let bare = LockFile::new();
        let held = bare.bare().unwrap();
        let child = ForkedChild::hold();
        drop(held);
        assert_eq!(
            bare.bare().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "the forked process was meant to hold the bare lock"
        );
        child.release();

        let file = LockFile::new();
        let lock = file.lock().unwrap();
        let child = ForkedChild::hold();
        drop(lock);
        let again = file.lock();
        child.release();
        again.expect("a process forked while the lock was held kept it after its owner dropped it");
    }

    #[test]
    fn a_child_that_inherited_the_descriptor_does_not_keep_the_lock_past_the_owners_drop() {
        // Control: the same inheritance keeps a bare flock for as long as the child lives.
        let bare = LockFile::new();
        let held = bare.bare().unwrap();
        let _bare_child = Inheritor::spawn(held.as_raw_fd());
        drop(held);
        assert_eq!(
            bare.bare().unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "the child was meant to hold the bare lock"
        );

        let file = LockFile::new();
        let lock = file.lock().unwrap();
        let _child = Inheritor::spawn(lock.0.as_raw_fd());
        drop(lock);
        file.lock().expect(
            "a child that inherited the descriptor kept the lock after its owner dropped it",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn peer_stop_inputs_classifies_descriptors_and_snapshot_limits() {
        use super::{
            check_peer_stop_descriptors, classify_peer_stop_fd, StartupDescriptor,
            StartupDescriptors,
        };
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        // Other tests fork with every descriptor in this process. Such a
        // child could keep a pipe writer alive after this test drops it.
        const ISOLATED: &str = "STOOP_TEST_PEER_FDS";
        if std::env::var_os(ISOLATED).is_none() {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "overlay::launch::tests::peer_stop_inputs_classifies_descriptors_and_snapshot_limits"])
                .env(ISOLATED, "1")
                .output()
                .unwrap();
            assert!(
                out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
                "{out:?}"
            );
            return;
        }
        let readlink = |fd: i32| std::fs::read_link(format!("/proc/self/fd/{fd}"));
        // File::open sets CLOEXEC. A descriptor acting as stdin must survive
        // exec for the classifier to inspect what the child would inherit.
        let inherited = |file: &File| {
            let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD, 3) };
            assert!(fd >= 3);
            unsafe { OwnedFd::from_raw_fd(fd) }
        };

        // Safe character devices: /dev/null and /dev/zero (including O_RDWR on stdin).
        let dev_null_ro = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            classify_peer_stop_fd(
                0,
                inherited(&dev_null_ro).as_raw_fd(),
                true,
                false,
                readlink
            ),
            Ok(())
        );
        assert_eq!(
            classify_peer_stop_fd(5, dev_null_ro.as_raw_fd(), false, true, readlink),
            Ok(())
        );
        let dev_null_rw = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .unwrap();
        assert_eq!(
            classify_peer_stop_fd(
                0,
                inherited(&dev_null_rw).as_raw_fd(),
                true,
                false,
                readlink
            ),
            Ok(())
        );
        assert!(
            classify_peer_stop_fd(5, dev_null_rw.as_raw_fd(), false, true, readlink)
                .unwrap_err()
                .contains("writable")
        );

        let dev_zero_ro = std::fs::File::open("/dev/zero").unwrap();
        assert_eq!(
            classify_peer_stop_fd(
                0,
                inherited(&dev_zero_ro).as_raw_fd(),
                true,
                false,
                readlink
            ),
            Ok(())
        );
        assert_eq!(
            classify_peer_stop_fd(6, dev_zero_ro.as_raw_fd(), false, true, readlink),
            Ok(())
        );

        let dev_urandom = std::fs::File::open("/dev/urandom").unwrap();
        assert!(classify_peer_stop_fd(
            0,
            inherited(&dev_urandom).as_raw_fd(),
            true,
            false,
            readlink
        )
        .unwrap_err()
        .contains("character device"));

        // Closed descriptor (-1 -> EBADF).
        assert_eq!(classify_peer_stop_fd(0, -1, true, false, readlink), Ok(()));

        // Regular file: refused unless close-on-exec on stdin.
        let dir = std::env::temp_dir().join(format!("stoop-peer-inputs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let file_path = dir.join("input.txt");
        std::fs::write(&file_path, b"hello").unwrap();
        let file_cloexec = std::fs::File::open(&file_path).unwrap();
        assert_eq!(
            classify_peer_stop_fd(0, file_cloexec.as_raw_fd(), true, false, readlink),
            Ok(())
        );
        assert!(
            classify_peer_stop_fd(5, file_cloexec.as_raw_fd(), false, true, readlink)
                .unwrap_err()
                .contains("regular file")
        );
        let non_cloexec = inherited(&file_cloexec);
        assert!(
            classify_peer_stop_fd(0, non_cloexec.as_raw_fd(), true, false, readlink)
                .unwrap_err()
                .contains("regular file")
        );

        // Anonymous pipes: open writer -> refused; hung-up empty -> safe; hung-up with byte -> refused.
        let (r_open, w_open) = close_on_exec_pipe();
        let r_open = unsafe { OwnedFd::from_raw_fd(r_open) };
        let w_open = unsafe { OwnedFd::from_raw_fd(w_open) };
        assert!(
            classify_peer_stop_fd(0, r_open.as_raw_fd(), false, false, readlink)
                .unwrap_err()
                .contains("pipe with a writer")
        );
        drop(w_open);
        assert_eq!(
            classify_peer_stop_fd(0, r_open.as_raw_fd(), false, false, readlink),
            Ok(())
        );
        assert_eq!(
            classify_peer_stop_fd(7, r_open.as_raw_fd(), false, true, readlink),
            Ok(())
        );

        let (r_byte, w_byte) = close_on_exec_pipe();
        let r_byte = unsafe { OwnedFd::from_raw_fd(r_byte) };
        let mut w_file = unsafe { File::from_raw_fd(w_byte) };
        w_file.write_all(b"x").unwrap();
        drop(w_file);
        assert!(
            classify_peer_stop_fd(0, r_byte.as_raw_fd(), false, false, readlink)
                .unwrap_err()
                .contains("unread bytes")
        );

        // Socketpair: refused.
        let (sock_a, _sock_b) = UnixStream::pair().unwrap();
        assert!(
            classify_peer_stop_fd(0, sock_a.as_raw_fd(), false, false, readlink)
                .unwrap_err()
                .contains("socket")
        );

        // Named FIFO: refused even when hung up and empty.
        let fifo_path = dir.join("named.fifo");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let fifo_r_fd = unsafe {
            libc::open(
                fifo_c.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(fifo_r_fd >= 0);
        let fifo_r = unsafe { OwnedFd::from_raw_fd(fifo_r_fd) };
        let fifo_w_fd = unsafe {
            libc::open(
                fifo_c.as_ptr(),
                libc::O_WRONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        assert!(fifo_w_fd >= 0);
        unsafe { libc::close(fifo_w_fd) };
        assert!(
            classify_peer_stop_fd(0, fifo_r.as_raw_fd(), false, false, readlink)
                .unwrap_err()
                .contains("named FIFO")
        );

        // Snapshot count exceeding entries is refused; safe snapshot passes.
        let over_limit = StartupDescriptors {
            count: 1025,
            entries: Vec::new(),
        };
        assert!(
            check_peer_stop_descriptors(dev_null_rw.as_raw_fd(), &over_limit)
                .unwrap_err()
                .contains("exceed")
        );

        let dup_null = unsafe { libc::fcntl(dev_null_ro.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        assert!(dup_null >= 3);
        let safe_snapshot = StartupDescriptors {
            count: 1,
            entries: vec![StartupDescriptor {
                target: 5,
                source: unsafe { OwnedFd::from_raw_fd(dup_null) },
            }],
        };
        assert_eq!(
            check_peer_stop_descriptors(dev_null_rw.as_raw_fd(), &safe_snapshot),
            Ok(())
        );

        let dup_file = unsafe { libc::fcntl(file_cloexec.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        assert!(dup_file >= 3);
        let file_snapshot = StartupDescriptors {
            count: 1,
            entries: vec![StartupDescriptor {
                target: 5,
                source: unsafe { OwnedFd::from_raw_fd(dup_file) },
            }],
        };
        assert!(
            check_peer_stop_descriptors(dev_null_rw.as_raw_fd(), &file_snapshot)
                .unwrap_err()
                .contains("regular file")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

//! macOS mount and command supervision for the overlay observer.
//!
//! The guard is a separate process: the filesystem server lives in the invoking
//! process, while the guard watches its control socket and owns mount cleanup.

#![cfg(target_os = "macos")]

use std::ffi::{OsStr, OsString};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

static COMMAND_GROUP: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(signal: i32) {
    PENDING_SIGNAL.store(signal, Ordering::Relaxed);
    let group = COMMAND_GROUP.load(Ordering::Relaxed);
    if group > 0 {
        unsafe { libc::kill(-group, signal) };
    }
}

struct SignalGuard {
    previous: [(i32, libc::sigaction); 3],
}

impl SignalGuard {
    fn install() -> io::Result<Self> {
        let mut previous = Vec::new();
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = forward_signal as *const () as usize;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            let mut old = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut old) } != 0 {
                for (number, saved) in previous {
                    unsafe { libc::sigaction(number, &saved, std::ptr::null_mut()) };
                }
                return Err(io::Error::last_os_error());
            }
            previous.push((signal, old));
        }
        Ok(Self {
            previous: previous
                .try_into()
                .map_err(|_| io::Error::other("signal setup failed"))?,
        })
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        COMMAND_GROUP.store(0, Ordering::Relaxed);
        PENDING_SIGNAL.store(0, Ordering::Relaxed);
        for (signal, old) in &self.previous {
            unsafe { libc::sigaction(*signal, old, std::ptr::null_mut()) };
        }
    }
}

use super::launch::{LaunchError, LaunchSpec, Launcher, StdioMode};
use super::{Bind, Running};

pub(crate) struct MacLauncher;

// Lock files must remain in place: unlinking a locked inode lets another process
// create and lock a different inode for the same root.
fn lock_roots(roots: &[PathBuf]) -> io::Result<Vec<std::fs::File>> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    let uid = unsafe { libc::geteuid() };
    let directory = PathBuf::from(format!("/tmp/stoop-overlay-locks-{uid}"));
    match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = std::fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("overlay lock directory is not private"));
    }

    let mut paths = roots.to_vec();
    paths.sort_unstable();
    paths.dedup();
    let mut locks = Vec::with_capacity(paths.len());
    for root in paths {
        let name = blake3::hash(root.as_os_str().as_bytes())
            .to_hex()
            .to_string();
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(directory.join(name))?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.uid() != uid || metadata.nlink() != 1 {
            return Err(io::Error::other("invalid overlay root lock"));
        }
        loop {
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(io::Error::new(
                error.kind(),
                format!("cannot lock overlay root {}: {error}", root.display()),
            ));
        }
        locks.push(file);
    }
    Ok(locks)
}

fn stream(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Inherit => Stdio::inherit(),
        StdioMode::Null => Stdio::null(),
    }
}

impl Launcher for MacLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        server: &mut dyn Running,
    ) -> Result<ExitStatus, LaunchError> {
        let fail = |source, child_started, teardown_failed, status| LaunchError {
            source,
            child_started,
            teardown_failed,
            status,
        };
        let Bind::UnixSocket(socket) = &server.endpoint().bind else {
            return Err(fail(
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "macOS NFS requires a Unix socket",
                ),
                false,
                false,
                None,
            ));
        };
        if spec.argv.is_empty() || spec.roots.is_empty() {
            return Err(fail(
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing command or observed root",
                ),
                false,
                false,
                None,
            ));
        }
        let _signals = SignalGuard::install().map_err(|e| fail(e, false, false, None))?;
        let (control, child_control) =
            UnixStream::pair().map_err(|e| fail(e, false, false, None))?;
        let fd = child_control.as_raw_fd();
        let mut guard =
            Command::new(std::env::current_exe().map_err(|e| fail(e, false, false, None))?);
        guard
            .arg("__overlay_guard")
            .arg(fd.to_string())
            .arg(socket)
            .arg(&server.endpoint().secret)
            .arg(spec.roots.len().to_string());
        for root in &spec.roots {
            let path =
                std::fs::canonicalize(&root.path).map_err(|e| fail(e, false, false, None))?;
            guard.arg(root.export.to_string()).arg(path);
        }
        guard
            .arg(&spec.cwd)
            .arg(&spec.argv[0])
            .args(&spec.argv[1..]);
        for (name, value) in &spec.env {
            match value {
                Some(value) => {
                    guard.env(name, value);
                }
                None => {
                    guard.env_remove(name);
                }
            }
        }
        guard
            .stdin(stream(spec.stdin))
            .stdout(stream(spec.stdout))
            .stderr(stream(spec.stderr));
        // Only the guard receives this descriptor. EOF means the invoking process died.
        unsafe {
            guard.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut intermediate = guard.spawn().map_err(|e| fail(e, false, false, None))?;
        drop(child_control);
        let _ = intermediate.wait();
        let reader = control
            .try_clone()
            .map_err(|e| fail(e, false, false, None))?;
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let mut started = false;
        let mut status = None;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    return Err(fail(
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "overlay watchdog exited without confirming teardown",
                        ),
                        started,
                        true,
                        status,
                    ))
                }
                Err(e) => return Err(fail(e, started, true, status)),
                Ok(_) => {}
            }
            if line == "started\n" {
                started = true;
                continue;
            }
            if let Some(raw) = line.strip_prefix("pid ") {
                if let Ok(pid) = raw.trim().parse::<i32>() {
                    COMMAND_GROUP.store(pid, Ordering::Relaxed);
                    let signal = PENDING_SIGNAL.swap(0, Ordering::Relaxed);
                    if signal != 0 {
                        unsafe { libc::kill(-pid, signal) };
                    }
                }
                continue;
            }
            if line == "not_started\n" {
                started = false;
                continue;
            }
            if let Some(raw) = line.strip_prefix("status ") {
                status = raw.trim().parse::<i32>().ok().map(ExitStatus::from_raw);
                continue;
            }
            if line == "done\n" {
                return status.ok_or_else(|| {
                    fail(
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "overlay watchdog omitted command status",
                        ),
                        started,
                        false,
                        None,
                    )
                });
            }
            if let Some(reason) = line.strip_prefix("error ") {
                return Err(fail(
                    io::Error::other(reason.trim().to_owned()),
                    started,
                    false,
                    status,
                ));
            }
            if let Some(reason) = line.strip_prefix("teardown ") {
                return Err(fail(
                    io::Error::other(reason.trim().to_owned()),
                    started,
                    true,
                    status,
                ));
            }
        }
    }
}

/// Entered before stoop starts threads or installs application state.
pub(crate) fn guard_main(args: &[OsString]) -> i32 {
    match guard(args) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

fn arg<'a>(args: &'a [OsString], index: &mut usize) -> io::Result<&'a OsStr> {
    let value = args
        .get(*index)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "incomplete guard arguments"))?;
    *index += 1;
    Ok(value)
}

fn guard(args: &[OsString]) -> io::Result<()> {
    let mut index = 0;
    let fd: i32 = arg(args, &mut index)?
        .to_string_lossy()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid control descriptor"))?;
    let socket = PathBuf::from(arg(args, &mut index)?);
    let secret = arg(args, &mut index)?.to_string_lossy().into_owned();
    let count: usize = arg(args, &mut index)?
        .to_string_lossy()
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid root count"))?;
    let mut roots = Vec::with_capacity(count);
    for _ in 0..count {
        let export: u32 = arg(args, &mut index)?
            .to_string_lossy()
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid export"))?;
        let path = PathBuf::from(arg(args, &mut index)?);
        roots.push((export, path));
    }
    let cwd = PathBuf::from(arg(args, &mut index)?);
    let argv = &args[index..];
    if argv.is_empty() || roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "missing guard command or roots",
        ));
    }
    // The intermediate exits immediately; the detached grandchild retains the control socket.
    unsafe {
        let first = libc::fork();
        if first < 0 {
            return Err(io::Error::last_os_error());
        }
        if first > 0 {
            libc::_exit(0);
        }
        if libc::setsid() < 0 {
            libc::_exit(1);
        }
        let second = libc::fork();
        if second < 0 {
            libc::_exit(1);
        }
        if second > 0 {
            libc::_exit(0);
        }
    }
    let mut control = unsafe { UnixStream::from_raw_fd(fd) };
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    control.set_nonblocking(true)?;
    let root_paths: Vec<_> = roots.iter().map(|(_, path)| path.clone()).collect();
    let _locks = match lock_roots(&root_paths) {
        Ok(locks) => locks,
        Err(error) => {
            let _ = writeln!(control, "error {error}");
            return Ok(());
        }
    };
    let mut mounted = Vec::new();
    let mut command_status = None;
    let mut failure = None;
    let debug = std::env::var_os("STOOP_DEBUG").is_some();
    for (export, root) in &roots {
        if debug {
            eprintln!("stoop: overlay mounting {}", root.display());
        }
        let source = format!("<{}>:{}{}{}", socket.display(), secret, "/", export);
        let options = format!("vers=3,port={},mountport={},locallocks,nobrowse,nordirplus,intr,rwsize=1048576,noatime", socket.display(), socket.display());
        let mut child = match Command::new("/sbin/mount_nfs")
            .arg("-o")
            .arg(options)
            .arg(source)
            .arg(root)
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                failure = Some(e.to_string());
                break;
            }
        };
        let result = wait_child(&mut child, &control, Duration::from_secs(15), false);
        if debug {
            eprintln!("stoop: overlay mount helper returned");
        }
        // A mount may have succeeded even when the helper died before reporting it.
        let reported_mounted = matches!(&result, Ok(Some(status)) if status.success());
        mounted.push((root.clone(), reported_mounted));
        match result {
            Ok(Some(status)) if status.success() => {}
            Ok(Some(status)) => {
                failure = Some(format!("mount exited {status}"));
                break;
            }
            Ok(None) => {
                failure = Some("owner exited during mount".into());
                break;
            }
            Err(e) => {
                failure = Some(e.to_string());
                break;
            }
        }
    }
    if failure.is_none() {
        let may_start = match owner_alive(&control) {
            Ok(true) => match control.write_all(b"started\n") {
                Ok(()) => true,
                Err(e) => {
                    failure = Some(e.to_string());
                    false
                }
            },
            Ok(false) => {
                failure = Some("owner exited before command".into());
                false
            }
            Err(e) => {
                failure = Some(e.to_string());
                false
            }
        };
        if may_start {
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]).current_dir(cwd).process_group(0);
            // THROWAWAY, never committed: the same test delay the fixed guard has.
            eprintln!("stoop: overlay starting command");
            if let Some(millis) = std::env::var("STOOP_TEST_OVERLAY_SPAWN_DELAY_MS")
                .ok()
                .and_then(|value| value.parse().ok())
            {
                std::thread::sleep(Duration::from_millis(millis));
            }
            match command.spawn() {
                Ok(mut child) => {
                    let _ = writeln!(control, "pid {}", child.id());
                    match wait_child(&mut child, &control, Duration::MAX, true) {
                        Ok(Some(status)) => {
                            command_status = Some(status);
                            let _ = writeln!(control, "status {}", status.into_raw());
                        }
                        Ok(None) => failure = Some("owner exited during command".into()),
                        Err(e) => failure = Some(e.to_string()),
                    }
                }
                Err(e) => {
                    let _ = control.write_all(b"not_started\n");
                    failure = Some(e.to_string());
                }
            }
        }
    }
    if debug {
        eprintln!("stoop: overlay unmounting");
    }
    let mut teardown_failed = false;
    for (root, reported_mounted) in mounted.iter().rev() {
        if let Err(e) = unmount(root, &socket, *reported_mounted) {
            teardown_failed = true;
            let _ = writeln!(control, "teardown {e}");
        }
    }
    if !owner_alive(&control).unwrap_or(false) {
        let _ = std::fs::remove_file(&socket);
        if let Some(directory) = socket.parent() {
            let _ = std::fs::remove_dir(directory);
        }
    }
    if !teardown_failed {
        if let Some(reason) = failure {
            let _ = writeln!(control, "error {reason}");
        } else if command_status.is_some() {
            let _ = control.write_all(b"done\n");
        }
    }
    Ok(())
}

fn owner_alive(control: &UnixStream) -> io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd: control.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut pollfd, 1, 0) };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    if pollfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
        return Ok(false);
    }
    if pollfd.revents & libc::POLLIN != 0 {
        let mut byte = 0u8;
        let received = unsafe {
            libc::recv(
                control.as_raw_fd(),
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if received == 0 {
            return Ok(false);
        }
        if received < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock {
                return Err(error);
            }
        }
    }
    Ok(true)
}

fn wait_child(
    child: &mut std::process::Child,
    control: &UnixStream,
    timeout: Duration,
    process_group: bool,
) -> io::Result<Option<ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if !owner_alive(control)? || start.elapsed() >= timeout {
            if process_group {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
            }
            let _ = child.kill();
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[derive(Debug, PartialEq, Eq)]
enum MountPosition {
    Absent,
    Top,
    Covered,
}

fn mount_position(entries: &[libc::statfs], root: &Path, socket: &Path) -> MountPosition {
    use std::os::unix::ffi::OsStrExt;

    let mut prefix = Vec::with_capacity(socket.as_os_str().as_bytes().len() + 3);
    prefix.push(b'<');
    prefix.extend_from_slice(socket.as_os_str().as_bytes());
    prefix.extend_from_slice(b">:");
    let mut found = false;
    let mut top_is_ours = false;
    // Darwin returns the mount list oldest first, so the last match is on top.
    for entry in entries {
        let target = unsafe { std::ffi::CStr::from_ptr(entry.f_mntonname.as_ptr()) }.to_bytes();
        if target != root.as_os_str().as_bytes() {
            continue;
        }
        let from = unsafe { std::ffi::CStr::from_ptr(entry.f_mntfromname.as_ptr()) }.to_bytes();
        top_is_ours = from.starts_with(&prefix);
        found |= top_is_ours;
    }
    match (found, top_is_ours) {
        (false, _) => MountPosition::Absent,
        (true, true) => MountPosition::Top,
        (true, false) => MountPosition::Covered,
    }
}

/// macOS 15 has no fd-based unmount. A foreign mount at the same root can race
/// the mount-table check and the path-based unmount.
fn unmount(root: &Path, socket: &Path, expected: bool) -> io::Result<()> {
    // Never send an I/O request through a dead mount to identify it.
    let mut attempted = false;
    for _ in 0..5 {
        match mount_position(&mount_table()?, root, socket) {
            MountPosition::Absent if expected && !attempted => {
                return Err(io::Error::other(format!(
                    "overlay mount at {} disappeared before teardown",
                    root.display()
                )));
            }
            MountPosition::Absent => return Ok(()),
            MountPosition::Covered => {
                return Err(io::Error::other(format!(
                    "overlay mount at {} is covered by another mount",
                    root.display()
                )));
            }
            MountPosition::Top => {}
        }
        let _ = Command::new("/sbin/umount").arg("-f").arg(root).status();
        attempted = true;
        std::thread::sleep(Duration::from_millis(100));
    }
    match mount_position(&mount_table()?, root, socket) {
        MountPosition::Absent => Ok(()),
        _ => Err(io::Error::other("overlay mount remains after teardown")),
    }
}

fn mount_table() -> io::Result<Vec<libc::statfs>> {
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut wanted = count as usize + 16;
    loop {
        let mut entries = Vec::<libc::statfs>::with_capacity(wanted);
        let capacity = entries.capacity();
        let size = capacity
            .checked_mul(std::mem::size_of::<libc::statfs>())
            .and_then(|n| i32::try_from(n).ok())
            .ok_or_else(|| io::Error::other("mount table too large"))?;
        let got = unsafe { libc::getfsstat(entries.as_mut_ptr(), size, libc::MNT_NOWAIT) };
        if got < 0 {
            return Err(io::Error::last_os_error());
        }
        if got as usize >= capacity {
            wanted = capacity
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("mount table too large"))?;
            continue;
        }
        unsafe { entries.set_len(got as usize) };
        return Ok(entries);
    }
}

/// Repair dead stoop mounts without opening anything below a mounted root.
pub(crate) fn cleanup_stale() -> io::Result<()> {
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let temp = std::env::temp_dir();
    let uid = unsafe { libc::geteuid() };
    let mut mounts: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for entry in mount_table()? {
        if entry.f_owner != uid {
            continue;
        }
        let from = unsafe { std::ffi::CStr::from_ptr(entry.f_mntfromname.as_ptr()) }.to_bytes();
        let Some(end) = from.windows(2).position(|pair| pair == b">:") else {
            continue;
        };
        let Some(socket) = from.get(1..end).filter(|_| from.first() == Some(&b'<')) else {
            continue;
        };
        let socket = PathBuf::from(OsStr::from_bytes(socket));
        let Some(dir) = socket.parent() else { continue };
        let Some(name) = dir.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if dir.parent() != Some(temp.as_path())
            || socket.file_name() != Some(OsStr::new("nfs"))
            || !name
                .strip_prefix("stoop-")
                .is_some_and(|s| s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(dir) else {
            continue;
        };
        if !meta.is_dir() || meta.uid() != uid {
            continue;
        }
        let target = unsafe { std::ffi::CStr::from_ptr(entry.f_mntonname.as_ptr()) }.to_bytes();
        mounts
            .entry(socket)
            .or_default()
            .push(PathBuf::from(OsStr::from_bytes(target)));
    }

    for (socket, roots) in mounts {
        let dead = || match UnixStream::connect(&socket) {
            Ok(_) => Ok(false),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                Ok(true)
            }
            Err(error) => Err(error),
        };
        if !dead()? {
            continue;
        }
        let _locks = match lock_roots(&roots) {
            Ok(locks) => locks,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        };
        if !dead()? {
            continue;
        }
        for root in roots.iter().rev() {
            unmount(root, &socket, true)?;
        }
        let _ = std::fs::remove_file(&socket);
        if let Some(dir) = socket.parent() {
            let _ = std::fs::remove_dir(dir);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(target: &str, source: &str) -> libc::statfs {
        let mut entry: libc::statfs = unsafe { std::mem::zeroed() };
        for (slot, byte) in entry.f_mntonname.iter_mut().zip(target.bytes()) {
            *slot = byte as libc::c_char;
        }
        for (slot, byte) in entry.f_mntfromname.iter_mut().zip(source.bytes()) {
            *slot = byte as libc::c_char;
        }
        entry
    }

    #[test]
    fn only_the_topmost_matching_mount_is_owned() {
        let root = Path::new("/root");
        let socket = Path::new("/tmp/our-nfs");
        let ours = || entry("/root", "</tmp/our-nfs>:/secret/0");
        let foreign = || entry("/root", "</tmp/our-nfs-other>:/secret/0");
        assert_eq!(mount_position(&[], root, socket), MountPosition::Absent);
        assert_eq!(
            mount_position(&[foreign()], root, socket),
            MountPosition::Absent
        );
        assert_eq!(
            mount_position(&[foreign(), ours()], root, socket),
            MountPosition::Top
        );
        assert_eq!(
            mount_position(&[ours(), foreign()], root, socket),
            MountPosition::Covered
        );
        assert_eq!(
            mount_position(&[ours(), entry("/other", "foreign")], root, socket),
            MountPosition::Top
        );
    }

    #[test]
    fn a_reported_mount_must_still_exist_at_teardown() {
        let root = Path::new("/stoop-unmounted-test-root");
        let socket = Path::new("/tmp/stoop-test-socket");
        assert!(unmount(root, socket, true)
            .unwrap_err()
            .to_string()
            .contains("disappeared before teardown"));
        assert!(unmount(root, socket, false).is_ok());
    }

    #[test]
    fn root_locks_are_exclusive_and_released_on_drop() {
        let root = PathBuf::from(format!("/stoop-lock-test-{}", std::process::id()));
        let locks = lock_roots(std::slice::from_ref(&root)).unwrap();
        assert_eq!(
            lock_roots(std::slice::from_ref(&root)).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let other = root.with_extension("other");
        drop(lock_roots(&[other]).unwrap());
        drop(locks);
        drop(lock_roots(&[root]).unwrap());
    }
}

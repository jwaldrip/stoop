//! The guard owns mount locks and remains the command's parent until teardown.

use std::collections::{HashMap, HashSet};
#[cfg(feature = "fault-injection")]
use std::ffi::OsStr;
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use super::{marker, read_message, write_message, Finished, Report, Request, CONTROL_TIMEOUT};
use crate::overlay::launch::RootLock;

const MOUNT_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_MS: i32 = 50;

static GUARD_SIGNALS: AtomicU32 = AtomicU32::new(0);
static GUARD_FIRST_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn remember_signal(signal: i32) {
    let _ = GUARD_FIRST_SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
    GUARD_SIGNALS.fetch_or(super::signal_bit(signal), Ordering::SeqCst);
}

fn install_signals() -> io::Result<()> {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { libc::sigemptyset(&mut mask) };
    for signal in super::FORWARDED_SIGNALS {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = remember_signal as *const () as usize;
        unsafe {
            libc::sigfillset(&mut action.sa_mask);
            libc::sigaddset(&mut mask, signal);
            if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    if unsafe { libc::sigprocmask(libc::SIG_UNBLOCK, &mask, std::ptr::null_mut()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct MountInfo {
    id: u64,
    parent: u64,
    path: PathBuf,
    filesystem: Vec<u8>,
    source: Vec<u8>,
    uid: Option<u32>,
}

fn decode_mount_field(field: &[u8]) -> io::Result<Vec<u8>> {
    let mut result = Vec::with_capacity(field.len());
    let mut index = 0;
    while index < field.len() {
        if field[index] != b'\\' {
            result.push(field[index]);
            index += 1;
            continue;
        }
        if index + 3 >= field.len()
            || !field[index + 1..index + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid mountinfo escape",
            ));
        }
        let value = ((field[index + 1] - b'0') as u16) * 64
            + ((field[index + 2] - b'0') as u16) * 8
            + (field[index + 3] - b'0') as u16;
        if value > u8::MAX as u16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "mountinfo escape out of range",
            ));
        }
        result.push(value as u8);
        index += 4;
    }
    Ok(result)
}

fn number<T: std::str::FromStr>(bytes: &[u8]) -> io::Result<T> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid mountinfo number"))
}

fn parse_mountinfo(input: &[u8]) -> io::Result<Vec<MountInfo>> {
    let mut result = Vec::new();
    for line in input.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let fields: Vec<_> = line.split(|b| *b == b' ').collect();
        let separator = fields
            .iter()
            .position(|field| *field == b"-")
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing mountinfo separator")
            })?;
        if separator < 6 || fields.len() < separator + 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short mountinfo record",
            ));
        }
        let uid = fields[separator + 3]
            .split(|b| *b == b',')
            .find_map(|option| option.strip_prefix(b"user_id="))
            .map(number)
            .transpose()?;
        result.push(MountInfo {
            id: number(fields[0])?,
            parent: number(fields[1])?,
            path: PathBuf::from(OsString::from_vec(decode_mount_field(fields[4])?)),
            filesystem: decode_mount_field(fields[separator + 1])?,
            source: decode_mount_field(fields[separator + 2])?,
            uid,
        });
    }
    Ok(result)
}

fn mountinfo() -> io::Result<Vec<MountInfo>> {
    parse_mountinfo(&fs::read("/proc/self/mountinfo")?)
}

fn owned_mount(entry: &MountInfo, uid: u32) -> bool {
    entry.filesystem == b"fuse.stoop" && entry.source == b"stoop" && entry.uid == Some(uid)
}

fn topmost(entries: &[MountInfo], id: u64, path: &Path, uid: u32) -> bool {
    entries
        .iter()
        .any(|entry| entry.id == id && entry.path == path && owned_mount(entry, uid))
        && !entries
            .iter()
            .any(|entry| entry.parent == id && entry.path == path)
}

fn mount_present(entries: &[MountInfo], id: u64) -> bool {
    entries.iter().any(|entry| entry.id == id)
}

fn lock_directory() -> io::Result<PathBuf> {
    let uid = unsafe { libc::getuid() };
    let path = PathBuf::from(format!("/tmp/stoop-fuse-locks-{uid}"));
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe FUSE lock directory",
        ));
    }
    Ok(path)
}

fn lock_at(directory: &Path, root: &Path) -> io::Result<RootLock> {
    let name = blake3::hash(root.as_os_str().as_bytes())
        .to_hex()
        .to_string();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(directory.join(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != unsafe { libc::getuid() } || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe FUSE root lock",
        ));
    }
    RootLock::try_lock(file)
}

fn root_locks(roots: &[PathBuf]) -> io::Result<Vec<RootLock>> {
    let directory = lock_directory()?;
    let mut order: Vec<_> = roots.iter().collect();
    order.sort();
    if order.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "duplicate FUSE root",
        ));
    }
    order
        .into_iter()
        .map(|root| lock_at(&directory, root))
        .collect()
}

fn owner_state(control: &UnixStream, cancel: bool) -> io::Result<()> {
    if cancel && GUARD_SIGNALS.load(Ordering::SeqCst) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "FUSE setup interrupted by signal",
        ));
    }
    let mut byte = 0u8;
    let result = unsafe {
        libc::recv(
            control.as_raw_fd(),
            (&mut byte as *mut u8).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if result == 0 {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "FUSE owner disconnected",
        ));
    }
    if result < 0 {
        let error = io::Error::last_os_error();
        if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            return Ok(());
        }
        return Err(error);
    }
    if cancel && byte == b'X' {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "FUSE setup cancelled",
        ));
    }
    Ok(())
}

fn poll_fd(fd: RawFd, timeout: i32) -> io::Result<i16> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLHUP | libc::POLLERR,
        revents: 0,
    };
    loop {
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
        if rc >= 0 {
            return Ok(pfd.revents);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn wait_child(
    child: &mut Child,
    timeout: Duration,
    control: Option<&UnixStream>,
) -> io::Result<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(control) = control {
            owner_state(control, true)?;
        }
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "FUSE helper did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(POLL_MS as u64));
    }
}

fn stop_helper(child: &mut Child) -> io::Result<()> {
    if child.try_wait()?.is_none() {
        match child.kill() {
            Ok(()) => (),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => (),
            Err(error) => return Err(error),
        }
    }
    wait_child(child, CLEANUP_TIMEOUT, None).map(|_| ())
}

// Resolve and open the helper before covering any PATH entry with FUSE.
fn open_fusermount() -> io::Result<File> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join("fusermount3");
        let Ok(name) = CString::new(candidate.as_os_str().as_bytes()) else {
            continue;
        };
        if unsafe { libc::access(name.as_ptr(), libc::X_OK) } != 0 {
            continue;
        }
        if let Ok(file) = File::open(&candidate) {
            if file.metadata()?.is_file() {
                return Ok(file);
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "fusermount3 not found",
    ))
}

fn helper_command(binary: &File) -> Command {
    Command::new(format!("/proc/self/fd/{}", binary.as_raw_fd()))
}

fn unmount(
    binary: &File,
    id: u64,
    root: &Path,
    uid: u32,
    control: Option<&UnixStream>,
) -> io::Result<()> {
    let entries = mountinfo()?;
    if !topmost(&entries, id, root, uid) {
        return Err(io::Error::other("FUSE mount changed or is covered"));
    }
    let mut child = helper_command(binary)
        .args(["-u", "-z", "--"])
        .arg(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let status = match wait_child(&mut child, CLEANUP_TIMEOUT, control) {
        Ok(status) => status,
        Err(error) => {
            if stop_helper(&mut child).is_err() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "FUSE unmount helper could not be reaped",
                ));
            }
            return Err(error);
        }
    };
    if !status.success() {
        return Err(io::Error::other("fusermount3 could not unmount FUSE root"));
    }
    if mount_present(&mountinfo()?, id) {
        return Err(io::Error::other("FUSE mount still present after unmount"));
    }
    Ok(())
}

fn stop_probe(pid: i32) -> io::Result<()> {
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    if rc != 0 && io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "FUSE stat probe could not be killed",
        ));
    }
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        let mut status = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            return Ok(());
        }
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("FUSE stat probe could not be reaped: {error}"),
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "FUSE stat probe could not be reaped",
            ));
        }
        std::thread::sleep(Duration::from_millis(POLL_MS as u64));
    }
}

// Probe in a child so an unresponsive live FUSE connection cannot hang startup.
fn stat_errno(root: &Path, control: Option<&UnixStream>) -> io::Result<Option<i32>> {
    let path = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in FUSE root"))?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let code = if unsafe { libc::stat(path.as_ptr(), &mut stat) } == 0 {
            0
        } else {
            unsafe { *libc::__errno_location() }.clamp(1, 255)
        };
        unsafe { libc::_exit(code) }
    }
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        if let Some(control) = control {
            if let Err(error) = owner_state(control, true) {
                stop_probe(pid)?;
                return Err(error);
            }
        }
        let mut status = 0;
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            if !libc::WIFEXITED(status) {
                return Err(io::Error::other("FUSE stat probe terminated"));
            }
            let code = libc::WEXITSTATUS(status);
            return Ok(if code == 0 { None } else { Some(code) });
        }
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("FUSE stat probe state is unknown: {error}"),
            ));
        }
        if Instant::now() >= deadline {
            stop_probe(pid)?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "FUSE stat probe did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(POLL_MS as u64));
    }
}

fn stale_at(binary: &File, root: &Path, uid: u32, control: &UnixStream) -> io::Result<()> {
    let entries = mountinfo()?;
    let candidates: Vec<_> = entries
        .iter()
        .filter(|entry| entry.path == root && owned_mount(entry, uid))
        .collect();
    if candidates.is_empty() {
        return Ok(());
    }
    if candidates.len() != 1 || !topmost(&entries, candidates[0].id, root, uid) {
        return Err(io::Error::other(
            "existing FUSE mount is covered or ambiguous",
        ));
    }
    if stat_errno(root, Some(control))? != Some(libc::ENOTCONN) {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "existing FUSE mount is connected",
        ));
    }
    unmount(binary, candidates[0].id, root, uid, Some(control))
}

pub(super) fn cleanup_stale() -> io::Result<()> {
    let uid = unsafe { libc::getuid() };
    let directory = lock_directory()?;
    let entries = mountinfo()?;
    let mut paths: Vec<_> = entries
        .iter()
        .filter(|entry| owned_mount(entry, uid))
        .map(|entry| entry.path.clone())
        .collect();
    paths.sort();
    paths.dedup();
    for root in paths {
        let _lock = match lock_at(&directory, &root) {
            Ok(lock) => lock,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(error),
        };
        let current = mountinfo()?;
        let candidates: Vec<_> = current
            .iter()
            .filter(|entry| entry.path == root && owned_mount(entry, uid))
            .collect();
        if candidates.len() != 1 || !topmost(&current, candidates[0].id, &root, uid) {
            continue;
        }
        if stat_errno(&root, None)? == Some(libc::ENOTCONN) {
            unmount(&open_fusermount()?, candidates[0].id, &root, uid, None)?;
        }
    }
    Ok(())
}

struct Mounted {
    id: u64,
    root: PathBuf,
    comm: UnixStream,
    helper: Child,
}

fn new_mount(
    entries: &[MountInfo],
    before: &HashSet<u64>,
    root: &Path,
    uid: u32,
) -> io::Result<Option<u64>> {
    let found: Vec<_> = entries
        .iter()
        .filter(|entry| {
            entry.path == root && !before.contains(&entry.id) && owned_mount(entry, uid)
        })
        .collect();
    match found.as_slice() {
        [] => Ok(None),
        [entry] if topmost(entries, entry.id, root, uid) => Ok(Some(entry.id)),
        _ => Err(io::Error::other("new FUSE mount is covered or ambiguous")),
    }
}

fn spawn_mount(binary: &File, root: &Path) -> io::Result<(Child, UnixStream)> {
    let (comm, child_comm) = UnixStream::pair()?;
    let fd = child_comm.as_raw_fd();
    let mut command = helper_command(binary);
    command
        .args([
            "-o",
            "fsname=stoop,subtype=stoop,default_permissions,auto_unmount",
            "--",
        ])
        .arg(root)
        .env("_FUSE_COMMFD", fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn()?;
    drop(child_comm);
    Ok((child, comm))
}

fn receive_mount_fd(
    control: &UnixStream,
    child: &mut Child,
    comm: &UnixStream,
) -> io::Result<OwnedFd> {
    let deadline = Instant::now() + MOUNT_TIMEOUT;
    loop {
        owner_state(control, true)?;
        let events = poll_fd(comm.as_raw_fd(), POLL_MS)?;
        if events & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            return super::super::fdpass::receive_fusermount_fd(comm).map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidData {
                    io::Error::new(
                        error.kind(),
                        format!("fusermount3 could not mount FUSE: {error}"),
                    )
                } else {
                    error
                }
            });
        }
        if child.try_wait()?.is_some() {
            return Err(io::Error::other(
                "fusermount3 could not mount FUSE: helper exited before sending its descriptor",
            ));
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fusermount3 did not send its descriptor",
            ));
        }
    }
}

fn mount_one(
    control: &mut UnixStream,
    binary: &File,
    root: &Path,
    mounts: &mut Vec<Mounted>,
    uid: u32,
    uncertain: &mut bool,
) -> io::Result<()> {
    owner_state(control, true)?;
    if let Err(error) = stale_at(binary, root, uid, control) {
        if error.kind() == io::ErrorKind::TimedOut {
            *uncertain = true;
        }
        return Err(error);
    }
    let before: HashSet<_> = mountinfo()?.into_iter().map(|entry| entry.id).collect();
    let (mut helper, comm) = spawn_mount(binary, root)?;
    let received = receive_mount_fd(control, &mut helper, &comm);
    if received.is_err() && stop_helper(&mut helper).is_err() {
        *uncertain = true;
    }
    let candidate = match mountinfo().and_then(|entries| new_mount(&entries, &before, root, uid)) {
        Ok(candidate) => candidate,
        Err(error) => {
            *uncertain = true;
            let _ = stop_helper(&mut helper);
            return Err(error);
        }
    };
    if let Some(id) = candidate {
        mounts.push(Mounted {
            id,
            root: root.to_path_buf(),
            comm,
            helper,
        });
    } else {
        if received.is_ok() {
            *uncertain = true;
        }
        let _ = stop_helper(&mut helper);
        return received.and_then(|_| {
            Err(io::Error::other(
                "fusermount3 sent a descriptor without a mount",
            ))
        });
    }
    let fd = received?;
    if mounts.last_mut().unwrap().helper.try_wait()?.is_some() {
        return Err(io::Error::other("fusermount3 auto-unmount helper exited"));
    }
    owner_state(control, true)?;
    control.write_all(b"M")?;
    super::super::fdpass::send_fd(control, fd.as_raw_fd())?;
    Ok(())
}

fn teardown(binary: &File, mounts: &mut Vec<Mounted>, uid: u32) -> io::Result<()> {
    let mut error = None;
    while let Some(mut mount) = mounts.pop() {
        let result = unmount(binary, mount.id, &mount.root, uid, None);
        if let Err(e) = result {
            error.get_or_insert(e);
        }
        // Stop the auto-unmounter before closing its socket, including if a foreign
        // mount now covers ours. It must not unmount a replacement by pathname.
        if let Err(e) = stop_helper(&mut mount.helper) {
            error.get_or_insert(e);
        }
        drop(mount.comm);
        match mountinfo() {
            Ok(entries) if !mount_present(&entries, mount.id) => (),
            Ok(_) => {
                error.get_or_insert_with(|| io::Error::other("FUSE mount remains after teardown"));
            }
            Err(e) => {
                error.get_or_insert(e);
            }
        }
    }
    error.map_or(Ok(()), Err)
}

#[derive(Clone, Copy, Debug)]
struct Process {
    pid: i32,
    parent: i32,
    start: u64,
    state: u8,
}

fn process(pid: i32) -> io::Result<Process> {
    let data = fs::read(format!("/proc/{pid}/stat"))?;
    let end = data
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid process stat"))?;
    let fields: Vec<_> = data[end + 1..]
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .collect();
    if fields.len() < 20 || fields[0].len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short process stat",
        ));
    }
    Ok(Process {
        pid,
        state: fields[0][0],
        parent: number(fields[1])?,
        start: number(fields[19])?,
    })
}

fn processes() -> io::Result<HashMap<i32, Process>> {
    let mut result = HashMap::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        match process(pid) {
            Ok(p) => {
                result.insert(pid, p);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(result)
}

fn descendants(
    all: &HashMap<i32, Process>,
    guard: i32,
    helpers: &HashSet<(i32, u64)>,
) -> Vec<Process> {
    let mut included = HashSet::from([guard]);
    let mut excluded: HashSet<i32> = helpers
        .iter()
        .filter_map(|(pid, start)| {
            all.get(pid)
                .filter(|process| process.start == *start)
                .map(|_| *pid)
        })
        .collect();
    loop {
        let previous = (included.len(), excluded.len());
        for p in all.values() {
            if excluded.contains(&p.parent) {
                excluded.insert(p.pid);
            } else if included.contains(&p.parent) && !excluded.contains(&p.pid) {
                included.insert(p.pid);
            }
        }
        if previous == (included.len(), excluded.len()) {
            break;
        }
    }
    included.remove(&guard);
    included
        .into_iter()
        .filter_map(|pid| all.get(&pid).copied())
        .collect()
}

fn kill_process(p: Process) -> io::Result<()> {
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, p.pid, 0) as i32 };
    if raw < 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(())
        } else {
            Err(error)
        };
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    match process(p.pid) {
        Ok(current) if current.start == p.start => (),
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            libc::SIGKILL,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
    }
    Ok(())
}

fn kill_descendants(
    helpers: &HashSet<(i32, u64)>,
    primary: i32,
    primary_status: &mut Option<i32>,
) -> io::Result<()> {
    let guard = std::process::id() as i32;
    let deadline = Instant::now() + CLEANUP_TIMEOUT;
    loop {
        let all = processes()?;
        let children = descendants(&all, guard, helpers);
        if children.is_empty() {
            return Ok(());
        }
        for child in children {
            if child.state != b'Z' {
                kill_process(child)?;
            }
            if child.parent == guard {
                let mut raw = 0;
                let result = unsafe { libc::waitpid(child.pid, &mut raw, libc::WNOHANG) };
                if result == primary {
                    *primary_status = Some(raw);
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "command descendants did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(POLL_MS as u64));
    }
}

/// Reaps every exited child of the guard except the command and the helpers it started with.
/// The guard is a subreaper, so a process whose parent exits is adopted here, and nothing else
/// would wait for it: a killed orphan would stay a zombie and kill(pid, 0) would keep answering
/// for it. An exited child is looked at without being reaped, so the command's status and a
/// helper's exit stay for the code that owns them.
fn reap_orphans(command: i32, helpers: &HashSet<i32>) {
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_ALL,
                0,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc != 0 {
            return;
        }
        let pid = unsafe { info.si_pid() };
        if pid == 0 || pid == command || helpers.contains(&pid) {
            return;
        }
        let mut raw = 0;
        unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) };
    }
}

fn command(req: &Request) -> io::Result<Command> {
    if req.argv.is_empty()
        || req.roots.is_empty()
        || req.cwd.first() != Some(&b'/')
        || req.roots.iter().any(|root| root.first() != Some(&b'/'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid FUSE guard request",
        ));
    }
    let mut cmd = Command::new(OsString::from_vec(req.argv[0].clone()));
    for arg in &req.argv[1..] {
        cmd.arg(OsString::from_vec(arg.clone()));
    }
    cmd.env_clear();
    for (key, value) in &req.env {
        cmd.env(
            OsString::from_vec(key.clone()),
            OsString::from_vec(value.clone()),
        );
    }
    cmd.current_dir(OsString::from_vec(req.cwd.clone()));
    if req.stdin_null {
        cmd.stdin(Stdio::null());
    }
    if req.stdout_null {
        cmd.stdout(Stdio::null());
    }
    if req.stderr_null {
        cmd.stderr(Stdio::null());
    }
    Ok(cmd)
}

fn owner_ack(control: &mut UnixStream, expected: u8) -> io::Result<()> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    loop {
        owner_state(control, false)?;
        if poll_fd(control.as_raw_fd(), POLL_MS)? & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)
            != 0
        {
            let found = marker(control)?;
            return if found == expected {
                Ok(())
            } else {
                Err(io::Error::other("invalid FUSE guard acknowledgement"))
            };
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "FUSE owner did not acknowledge",
            ));
        }
    }
}

fn run_command(
    control: &UnixStream,
    req: &Request,
    mounts: &mut [Mounted],
) -> (Option<i32>, Option<String>, bool) {
    let mut cmd = match command(req) {
        Ok(cmd) => cmd,
        Err(error) => return (None, Some(error.to_string()), false),
    };
    let before = match processes() {
        Ok(p) => p,
        Err(error) => return (None, Some(error.to_string()), false),
    };
    let guard = std::process::id() as i32;
    let helpers: HashSet<_> = before
        .values()
        .filter(|p| p.parent == guard)
        .map(|p| (p.pid, p.start))
        .collect();
    let mut helper_pids: HashSet<i32> = helpers.iter().map(|(pid, _)| *pid).collect();
    helper_pids.extend(mounts.iter().map(|mount| mount.helper.id() as i32));
    let mut pipe = [0; 2];
    if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        return (None, Some(io::Error::last_os_error().to_string()), false);
    }
    let read_end = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
    if owner_state(control, false).is_err() {
        return (None, None, true);
    }
    let signal = GUARD_FIRST_SIGNAL.load(Ordering::SeqCst);
    if signal != 0 {
        return (Some(signal), None, false);
    }
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return (None, Some(io::Error::last_os_error().to_string()), false);
    }
    if pid == 0 {
        drop(read_end);
        // The guard is the command's parent. Arm the death signal before exec and
        // close the race where the guard died before the signal was installed.
        let armed = unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) };
        if armed != 0 || unsafe { libc::getppid() } != guard {
            let errno = if armed != 0 {
                unsafe { *libc::__errno_location() }
            } else {
                libc::ESRCH
            };
            unsafe {
                libc::write(
                    write_end.as_raw_fd(),
                    (&errno as *const i32).cast(),
                    std::mem::size_of::<i32>(),
                );
                libc::_exit(127);
            }
        }
        for signal in super::FORWARDED_SIGNALS {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = libc::SIG_DFL;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
                if libc::sigaction(signal, &action, std::ptr::null_mut()) != 0 {
                    let errno = *libc::__errno_location();
                    libc::write(
                        write_end.as_raw_fd(),
                        (&errno as *const i32).cast(),
                        std::mem::size_of::<i32>(),
                    );
                    libc::_exit(127);
                }
            }
        }
        if unsafe { libc::setpgid(0, 0) } != 0 {
            let errno = unsafe { *libc::__errno_location() };
            unsafe {
                libc::write(
                    write_end.as_raw_fd(),
                    (&errno as *const i32).cast(),
                    std::mem::size_of::<i32>(),
                );
                libc::_exit(127)
            }
        }
        let error = cmd.exec();
        let errno = error.raw_os_error().unwrap_or(libc::EIO);
        unsafe {
            libc::write(
                write_end.as_raw_fd(),
                (&errno as *const i32).cast(),
                std::mem::size_of::<i32>(),
            );
            libc::_exit(127)
        }
    }
    drop(write_end);
    #[cfg(feature = "fault-injection")]
    if let Some((_, path)) = req
        .env
        .iter()
        .find(|(key, _)| key == b"STOOP_TEST_KILL_HELPER_AFTER_SPAWN")
    {
        let path = PathBuf::from(OsString::from_vec(path.clone()));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !path.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        eprintln!("stoop: test fault terminating guard after spawn");
        unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
    }
    let mut status = None;
    let mut error = None;
    let mut abandoned = false;
    let mut exec_error = [0u8; std::mem::size_of::<i32>()];
    loop {
        let n = unsafe {
            libc::read(
                read_end.as_raw_fd(),
                exec_error.as_mut_ptr().cast(),
                exec_error.len(),
            )
        };
        if n == exec_error.len() as isize {
            error = Some(format!(
                "{}{}",
                crate::overlay::launch::COMMAND_START_FAILED,
                io::Error::from_raw_os_error(i32::from_ne_bytes(exec_error))
            ));
        }
        if owner_state(control, false).is_err() {
            abandoned = true;
            break;
        }
        if unsafe { libc::getpgid(pid) } == pid {
            let pending = GUARD_SIGNALS.swap(0, Ordering::SeqCst);
            for signal in super::FORWARDED_SIGNALS {
                if pending & super::signal_bit(signal) != 0
                    && unsafe { libc::kill(-pid, signal) } != 0
                {
                    let failure = io::Error::last_os_error();
                    if failure.raw_os_error() != Some(libc::ESRCH) {
                        error = Some(failure.to_string());
                    }
                }
            }
        }
        let mut raw = 0;
        let rc = unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) };
        if rc == pid {
            status = Some(raw);
            break;
        }
        if rc < 0 {
            error = Some(io::Error::last_os_error().to_string());
            break;
        }
        reap_orphans(pid, &helper_pids);
        for mount in mounts.iter_mut() {
            match mount.helper.try_wait() {
                Ok(None) => (),
                Ok(Some(_)) => {
                    error = Some("fusermount3 auto-unmount helper exited".into());
                    break;
                }
                Err(e) => {
                    error = Some(e.to_string());
                    break;
                }
            }
        }
        if error.is_some() {
            break;
        }
        let _ = poll_fd(control.as_raw_fd(), POLL_MS);
    }
    #[cfg(feature = "fault-injection")]
    let skip_orphan_kill = abandoned
        && std::env::var_os("STOOP_TEST_FUSE_NO_GUARD").as_deref() == Some(OsStr::new("1"));
    #[cfg(not(feature = "fault-injection"))]
    let skip_orphan_kill = false;
    if !skip_orphan_kill {
        if let Err(e) = kill_descendants(&helpers, pid, &mut status) {
            error = Some(e.to_string());
        }
        if status.is_none() {
            let mut raw = 0;
            let rc = unsafe { libc::waitpid(pid, &mut raw, libc::WNOHANG) };
            if rc == pid {
                status = Some(raw);
            }
        }
    }
    (status, error, abandoned)
}

fn guard(mut control: UnixStream) -> i32 {
    let mut mounts = Vec::new();
    let mut uncertain = false;
    let mut started = false;
    let mut status = None;
    let mut owner_gone = false;
    let uid = unsafe { libc::getuid() };
    let mut locks = Vec::new();
    let mut binary = None;
    let result: io::Result<()> = (|| {
        install_signals()?;
        if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        control.set_read_timeout(Some(CONTROL_TIMEOUT))?;
        control.set_write_timeout(Some(CONTROL_TIMEOUT))?;
        let req: Request = read_message(&mut control)?;
        owner_state(&control, true)?;
        let _ = command(&req)?;
        let roots: Vec<_> = req
            .roots
            .iter()
            .map(|root| PathBuf::from(OsString::from_vec(root.clone())))
            .collect();
        locks = root_locks(&roots)?;
        owner_state(&control, true)?;
        binary = Some(open_fusermount()?);
        let helper = binary.as_ref().unwrap();
        for root in &roots {
            mount_one(&mut control, helper, root, &mut mounts, uid, &mut uncertain)?;
        }
        control.write_all(b"G")?;
        owner_ack(&mut control, b'R')?;
        // The server answers from here on. Check the roots before the command can reach them,
        // so a mount that accepts the handshake and never answers cannot hang the command.
        let elapsed =
            crate::overlay::launch::mount_check_result(crate::overlay::launch::check_mounts(
                roots.clone(),
                crate::overlay::launch::MOUNT_CHECK_LIMIT,
            ))?;
        if std::env::var_os("STOOP_DEBUG").is_some() {
            eprintln!(
                "stoop: mount check answered in {:.2} ms",
                elapsed.as_secs_f64() * 1000.0
            );
        }
        owner_state(&control, false)?;
        started = true;
        let (raw, command_error, abandoned) = run_command(&control, &req, &mut mounts);
        status = raw;
        owner_gone = abandoned;
        if abandoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FUSE owner disconnected",
            ));
        }
        control.write_all(b"T")?;
        write_message(
            &mut control,
            &Finished {
                status,
                error: command_error,
            },
        )?;
        owner_ack(&mut control, b'D')?;
        Ok(())
    })();
    if !started && status.is_none() {
        let signal = GUARD_FIRST_SIGNAL.load(Ordering::SeqCst);
        if signal != 0 {
            status = Some(signal);
        }
    }
    let cleanup = match binary.as_ref() {
        Some(helper) => teardown(helper, &mut mounts, uid),
        None => Ok(()),
    };
    drop(locks);
    let teardown_failed = uncertain || cleanup.is_err();
    match (result, cleanup) {
        (Ok(()), Ok(())) if !uncertain => {
            if control.write_all(b"C").is_ok() {
                0
            } else {
                1
            }
        }
        (result, cleanup) => {
            let message = result
                .err()
                .or_else(|| cleanup.err())
                .map(|e| e.to_string())
                .unwrap_or_else(|| "FUSE mount state is uncertain".into());
            if !owner_gone {
                let report = Report {
                    message,
                    child_started: started,
                    teardown_failed,
                    status,
                };
                let _ = control
                    .write_all(b"E")
                    .and_then(|_| write_message(&mut control, &report));
            }
            1
        }
    }
}

pub(super) fn main() -> i32 {
    let Some(fd) = std::env::args_os()
        .nth(2)
        .and_then(|arg| arg.to_str().and_then(|s| s.parse::<i32>().ok()))
    else {
        return 1;
    };
    if fd < 0 {
        return 1;
    }
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return 1;
    }
    let control = unsafe { UnixStream::from_raw_fd(fd) };
    guard(control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_decodes_paths_and_ownership() {
        let entries = parse_mountinfo(b"21 8 0:9 / /tmp/with\\040space\\134name rw,nosuid - fuse.stoop stoop rw,user_id=1000,group_id=1000\n").unwrap();
        assert_eq!(
            entries[0].path.as_os_str().as_bytes(),
            b"/tmp/with space\\name"
        );
        assert!(owned_mount(&entries[0], 1000));
        assert!(!owned_mount(&entries[0], 1001));
        assert!(decode_mount_field(b"bad\\09x").is_err());
    }

    #[test]
    fn covered_or_replaced_mount_cannot_be_unmounted() {
        let root = Path::new("/mnt/root");
        let one = b"21 8 0:9 / /mnt/root rw - fuse.stoop stoop rw,user_id=1000\n";
        let covered = b"21 8 0:9 / /mnt/root rw - fuse.stoop stoop rw,user_id=1000\n22 21 0:10 / /mnt/root rw - tmpfs foreign rw\n";
        assert!(topmost(&parse_mountinfo(one).unwrap(), 21, root, 1000));
        assert!(!topmost(&parse_mountinfo(covered).unwrap(), 21, root, 1000));
        assert!(!topmost(&parse_mountinfo(one).unwrap(), 22, root, 1000));
        assert!(!topmost(&parse_mountinfo(one).unwrap(), 21, root, 1001));
    }

    #[test]
    fn root_lock_is_exclusive_and_released_on_drop() {
        let base = std::env::temp_dir().join(format!(
            "stoop-fuse-lock-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir(&base).unwrap();
        let root = Path::new("/tmp/a root");
        let first = lock_at(&base, root).unwrap();
        assert_eq!(
            lock_at(&base, root).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(first);
        let second = lock_at(&base, root).unwrap();
        drop(second);
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn forwards_sigterm_to_running_process_group() {
        const CHILD: &str = "STOOP_TEST_FUSE_GUARD_SIGNAL_CHILD";
        if let Some(directory) = std::env::var_os(CHILD) {
            let directory = PathBuf::from(directory);
            let ready = directory.join("command-ready");
            install_signals().unwrap();
            let mut signaler = Command::new("/bin/sh")
                .args([
                    "-c",
                    "while [ ! -f \"$1\" ]; do /bin/sleep 0.01; done; kill -TERM \"$2\"",
                    "signaler",
                ])
                .arg(&ready)
                .arg(std::process::id().to_string())
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let request = Request {
                argv: vec![
                    b"/bin/sh".to_vec(),
                    b"-c".to_vec(),
                    b"printf ready > \"$1\"; exec /bin/sleep 3".to_vec(),
                    b"workload".to_vec(),
                    ready.as_os_str().as_bytes().to_vec(),
                ],
                env: Vec::new(),
                cwd: directory.as_os_str().as_bytes().to_vec(),
                roots: vec![directory.as_os_str().as_bytes().to_vec()],
                stdin_null: true,
                stdout_null: true,
                stderr_null: true,
            };
            let (_owner, control) = UnixStream::pair().unwrap();
            let (status, error, abandoned) = run_command(&control, &request, &mut []);
            let _ = signaler.kill();
            let _ = signaler.wait();
            assert!(!abandoned);
            assert!(error.is_none(), "{error:?}");
            assert_eq!(status, Some(libc::SIGTERM));
            return;
        }

        let directory = std::env::temp_dir().join(format!(
            "stoop-guard-signal-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        fs::create_dir(&directory).unwrap();
        let full_name = concat!(
            module_path!(),
            "::forwards_sigterm_to_running_process_group"
        );
        let test_name = full_name.split_once("::").unwrap().1;
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(CHILD, &directory)
            .spawn()
            .unwrap();
        let result = wait_child(&mut child, Duration::from_secs(8), None);
        if result.is_err() {
            let _ = stop_helper(&mut child);
        }
        let _ = fs::remove_dir_all(&directory);
        assert!(result.unwrap().success());
    }
}

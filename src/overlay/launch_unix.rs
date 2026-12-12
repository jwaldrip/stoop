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
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use super::launch::RootLock;

/// A diagnostic from the guard or the owner's supervision. When the owner dies, the descriptor the
/// guard writes to can be a pipe with no reader left (a captured log), and `eprintln!` panics on
/// that, which would end the guard before it removed the mount.
macro_rules! note {
    ($($arg:tt)*) => {{
        let _ = writeln!(io::stderr(), $($arg)*);
    }};
}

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

use super::launch::{
    LaunchError, LaunchSpec, Launcher, StdioMode, MOUNT_CHECK_LIMIT, MOUNT_CHECK_NAME, NOT_RECORDED,
};
use super::{Bind, Running};

#[derive(Default)]
pub(crate) struct MacLauncher {
    ended: std::sync::atomic::AtomicU64,
    retried: AtomicBool,
}

impl MacLauncher {
    pub(crate) fn settle(
        &self,
        result: Result<ExitStatus, LaunchError>,
        late: &super::nfs::LateWrites,
    ) -> Result<ExitStatus, LaunchError> {
        let ended = self.ended.load(Ordering::SeqCst);
        let retried = self.retried.load(Ordering::SeqCst);
        if std::env::var_os("STOOP_DEBUG").is_some() {
            let (total, failed) = late.counts_after(ended);
            note!(
                "stoop: overlay modifying requests after command exit: {total} failed={failed} retried={retried}"
            );
        }
        #[cfg(feature = "fault-injection")]
        let ignore_late = std::env::var_os("STOOP_TEST_IGNORE_LATE_WRITES").is_some();
        #[cfg(not(feature = "fault-injection"))]
        let ignore_late = false;
        let Ok(status) = result else {
            return result;
        };
        if ended == 0 {
            return Err(LaunchError {
                source: io::Error::other(format!(
                    "{NOT_RECORDED}overlay watchdog omitted command end timestamp"
                )),
                child_started: true,
                teardown_failed: false,
                status: Some(status),
            });
        }
        if !ignore_late && late.latest() > ended {
            return Err(LaunchError {
                source: io::Error::other(format!(
                    "{NOT_RECORDED}a request to change the checkout finished after the command ended"
                )),
                child_started: true,
                teardown_failed: false,
                status: Some(status),
            });
        }
        Ok(status)
    }
}

// Lock files must remain in place: unlinking a locked inode lets another process
// create and lock a different inode for the same root.
fn lock_roots(roots: &[PathBuf]) -> io::Result<Vec<RootLock>> {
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
        locks.push(RootLock::try_lock(file).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot lock overlay root {}: {error}", root.display()),
            )
        })?);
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
        // Leave the observed folder before mounting so neither the invoking
        // process nor its guard keeps the new mount busy. Restore it on return.
        let working_folder = std::env::current_dir().map_err(|e| fail(e, false, false, None))?;
        let _working_folder = RestoreWorkingFolder(Some(working_folder.clone()));
        std::env::set_current_dir("/").map_err(|e| fail(e, false, false, None))?;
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
        let resolved_socket = (!socket.is_absolute()).then(|| working_folder.join(socket));
        let socket = resolved_socket.as_ref().unwrap_or(socket);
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
        let mut guard_roots = Vec::with_capacity(spec.roots.len());
        for root in &spec.roots {
            let path = if root.path.is_absolute() {
                std::fs::canonicalize(&root.path)
            } else {
                std::fs::canonicalize(working_folder.join(&root.path))
            }
            .map_err(|e| fail(e, false, false, None))?;
            guard.arg(root.export.to_string()).arg(&path);
            guard_roots.push(path);
        }
        let resolved_cwd = (!spec.cwd.is_absolute()).then(|| working_folder.join(&spec.cwd));
        guard
            .arg(resolved_cwd.as_ref().unwrap_or(&spec.cwd))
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
        crate::overlay::host_unix::raise_descriptor_limit();
        drop(child_control);
        let _ = intermediate.wait();
        let reader = control
            .try_clone()
            .map_err(|e| fail(e, false, false, None))?;
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let mut started = false;
        let mut status = None;
        let mut detail = None;
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    // Nothing else will stop the command or remove the mounts now.
                    let teardown_failed = abandon(&guard_roots, socket);
                    return Err(fail(
                        io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "overlay guard exited without confirming teardown",
                        ),
                        started,
                        teardown_failed,
                        status,
                    ));
                }
                Err(e) => {
                    let teardown_failed = abandon(&guard_roots, socket);
                    return Err(fail(e, started, teardown_failed, status));
                }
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
                let mut fields = raw.split_whitespace();
                status = fields
                    .next()
                    .and_then(|raw| raw.parse::<i32>().ok())
                    .map(ExitStatus::from_raw);
                let ended = fields
                    .next()
                    .and_then(|raw| raw.parse::<u64>().ok())
                    .unwrap_or(0);
                self.ended.store(ended, Ordering::SeqCst);
                continue;
            }
            if line.starts_with("retried ") {
                self.retried.store(true, Ordering::SeqCst);
                if std::env::var_os("STOOP_DEBUG").is_some() {
                    note!("stoop: overlay {}", line.trim_end());
                }
                continue;
            }
            if let Some(note) = line.strip_prefix("detail ") {
                detail = Some(note.trim_end().to_owned());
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
                let mut reason = reason.trim().to_owned();
                if let Some(detail) = detail.take() {
                    reason.push('\n');
                    reason.push_str(&detail);
                }
                return Err(fail(io::Error::other(reason), started, false, status));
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

/// Puts the invoking process back in its working folder once the mounts are gone.
struct RestoreWorkingFolder(Option<PathBuf>);

impl Drop for RestoreWorkingFolder {
    fn drop(&mut self) {
        if let Some(folder) = &self.0 {
            let _ = std::env::set_current_dir(folder);
        }
    }
}

/// One process that is working in an observed folder.
struct Occupant {
    pid: i32,
    name: String,
    folder: PathBuf,
}

/// Processes other than `ours` whose working folder is exactly one of `roots`.
///
/// Mounting over a folder moves every process working in it onto the mount. Removing the
/// mount then leaves each of them in a folder that no longer exists, and their relative
/// paths fail until they change folder again. Nothing can move them back.
fn working_in(roots: &[PathBuf], ours: &[i32]) -> io::Result<Vec<Occupant>> {
    use std::os::unix::ffi::OsStrExt;

    let mut pids: Vec<i32> = Vec::new();
    loop {
        let estimate = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if estimate <= 0 {
            return Err(io::Error::last_os_error());
        }
        pids.resize(estimate as usize + 64, 0);
        let bytes = i32::try_from(pids.len() * std::mem::size_of::<i32>())
            .map_err(|_| io::Error::other("process table too large"))?;
        let listed = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if listed <= 0 {
            return Err(io::Error::last_os_error());
        }
        if (listed as usize) < pids.len() {
            pids.truncate(listed as usize);
            break;
        }
    }
    let mut occupants = Vec::new();
    for pid in pids {
        if pid <= 0 || ours.contains(&pid) {
            continue;
        }
        let mut info: libc::proc_vnodepathinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDVNODEPATHINFO,
                0,
                (&mut info as *mut libc::proc_vnodepathinfo).cast(),
                size,
            )
        };
        // Another user's process, or one that has exited, reports nothing.
        if got != size {
            continue;
        }
        let raw: &[u8; 1024] = unsafe { &*info.pvi_cdir.vip_path.as_ptr().cast() };
        let path = &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len())];
        let Some(root) = roots
            .iter()
            .find(|root| root.as_os_str().as_bytes() == path)
        else {
            continue;
        };
        let mut name = [0u8; 64];
        let length = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
        occupants.push(Occupant {
            pid,
            name: String::from_utf8_lossy(&name[..length.clamp(0, 64) as usize]).into_owned(),
            folder: root.clone(),
        });
    }
    Ok(occupants)
}

fn holder_detail(holders: &[(String, i32)]) -> String {
    let names = holders
        .iter()
        .take(3)
        .map(|(name, pid)| format!("{name} (pid {pid})"))
        .collect::<Vec<_>>()
        .join(", ");
    let more = if holders.len() > 3 {
        format!(" and {} more", holders.len() - 3)
    } else {
        String::new()
    };
    format!("held open by: {names}{more}")
}

fn bounded_holder_detail(scan: io::Result<Vec<(String, i32)>>) -> Option<String> {
    match scan {
        Ok(holders) if holders.is_empty() => {
            Some("held open by a process this user cannot see".to_owned())
        }
        Ok(holders) => Some(holder_detail(&holders)),
        Err(_) => None,
    }
}

fn scan_holders(
    root: &Path,
    control: &UnixStream,
    ours: &[i32],
    debug: bool,
) -> io::Result<Vec<(String, i32)>> {
    let root = root.to_path_buf();
    let output = match run_watched(control, Some(Duration::from_secs(3)), move |_| {
        Command::new("/usr/sbin/lsof")
            .args(["-n", "-P", "-w", "+c", "0", "-Fpc", "+f", "--"])
            .current_dir("/")
            .arg(root)
            .output()
    })? {
        Watched::Done(output) => output?,
        Watched::TimedOut => {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "holder scan timed out",
            ))
        }
        Watched::OwnerExited(_) => return Err(io::Error::other("owner exited during holder scan")),
    };
    if debug {
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            note!("stoop: busy holder: {line}");
        }
        for line in String::from_utf8_lossy(&output.stderr).lines() {
            note!("stoop: busy holder: {line}");
        }
        note!("stoop: busy holder: lsof exit {}", output.status);
    }
    if !output.status.success()
        && !(output.status.code() == Some(1)
            && output.stdout.is_empty()
            && output.stderr.is_empty())
    {
        return Err(io::Error::other("holder scan failed"));
    }
    let mut holders = Vec::new();
    let mut pid = None;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if let Some(raw) = line.strip_prefix('p') {
            pid = raw.parse::<i32>().ok();
        } else if let (Some(name), Some(pid)) = (line.strip_prefix('c'), pid) {
            if !ours.contains(&pid) && !holders.iter().any(|(_, p)| *p == pid) {
                let name: String = name.chars().filter(|c| !c.is_control()).collect();
                let name = Path::new(&name)
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                holders.push((name, pid));
            }
        }
    }
    Ok(holders)
}

fn retry_clean_unmount(
    limit: Duration,
    mut elapsed: impl FnMut() -> Duration,
    mut sleep: impl FnMut(Duration),
    mut attempt: impl FnMut(Duration) -> io::Result<()>,
) -> io::Result<bool> {
    loop {
        let remaining = limit.saturating_sub(elapsed());
        if remaining.is_zero() {
            return Ok(false);
        }
        sleep(Duration::from_millis(50).min(remaining));
        let remaining = limit.saturating_sub(elapsed());
        if remaining.is_zero() {
            return Ok(false);
        }
        match attempt(MOUNT_CHECK_LIMIT) {
            Ok(()) => return Ok(true),
            Err(error) if error.raw_os_error() == Some(libc::EBUSY) => {}
            Err(error) => return Err(error),
        }
    }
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
    // The processes of this run. Each of them may be working in an observed folder.
    let mut ours = vec![unsafe { libc::getppid() }, unsafe { libc::getpid() }];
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
        ours.push(libc::getpid());
        let second = libc::fork();
        if second < 0 {
            libc::_exit(1);
        }
        if second > 0 {
            libc::_exit(0);
        }
        ours.push(libc::getpid());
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
    match working_in(&root_paths, &ours) {
        Ok(occupants) => {
            if let Some(occupant) = occupants.first() {
                let _ = writeln!(
                    control,
                    "error {} (pid {}) is working in {}, and a mount over that folder would leave it in a folder that no longer exists",
                    occupant.name,
                    occupant.pid,
                    occupant.folder.display()
                );
                return Ok(());
            }
        }
        Err(error) => {
            let _ = writeln!(
                control,
                "error cannot tell which processes are working in the observed folders: {error}"
            );
            return Ok(());
        }
    }
    let mut mounted = Vec::new();
    let mut command_status = None;
    let mut failure = None;
    let debug = std::env::var_os("STOOP_DEBUG").is_some();
    for (export, root) in &roots {
        if debug {
            note!("stoop: overlay mounting {}", root.display());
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
            note!("stoop: overlay mount helper returned");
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
    // Opening a root and looking under it is the first access macOS privacy controls can refuse.
    // A server that stops answering stops the tier here, within the mount check limit.
    if failure.is_none() {
        let roots: Vec<PathBuf> = mounted.iter().map(|(root, _)| root.clone()).collect();
        let checked = std::time::Instant::now();
        match run_watched(&control, Some(MOUNT_CHECK_LIMIT), move |_| probe(&roots)) {
            Ok(Watched::Done(Ok(()))) => {
                if debug {
                    note!(
                        "stoop: mount check answered in {:.2} ms",
                        checked.elapsed().as_secs_f64() * 1000.0
                    );
                }
            }
            Ok(Watched::Done(Err(reason))) => failure = Some(reason),
            Ok(Watched::TimedOut) => {
                failure = Some(format!(
                    "mount did not answer within {} ms",
                    MOUNT_CHECK_LIMIT.as_millis()
                ))
            }
            Ok(Watched::OwnerExited(_)) => failure = Some("owner exited before command".into()),
            Err(e) => failure = Some(e.to_string()),
        }
    }
    let mut late_child = None;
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
            let start = move |abandoned: &AtomicBool| {
                #[cfg(feature = "fault-injection")]
                pause_for_test("STOOP_TEST_OVERLAY_SPAWN_DELAY_MS");
                // Once abandoned, the mounts are being removed, and a command started
                // now would run outside them.
                if abandoned.load(Ordering::SeqCst) {
                    return Err(io::Error::other("owner exited before the command started"));
                }
                command.spawn()
            };
            if debug {
                note!("stoop: overlay starting command");
            }
            match run_watched(&control, None, start) {
                Ok(Watched::Done(Ok(mut child))) => {
                    let _ = writeln!(control, "pid {}", child.id());
                    match wait_child(&mut child, &control, Duration::MAX, true) {
                        Ok(Some(status)) => {
                            command_status = Some(status);
                            let ended = super::nfs::monotonic_nanos().unwrap_or(0);
                            let _ = writeln!(control, "status {} {ended}", status.into_raw());
                            #[cfg(feature = "fault-injection")]
                            if let Some(path) = std::env::var_os("STOOP_TEST_OVERLAY_ENDED_PATH") {
                                let _ = std::fs::write(path, format!("{ended}\n"));
                            }
                            // The unmount would leave a process the command started working in the
                            // backing tree, so the proof is refused while one of them still runs.
                            match &live_descendants(child.id() as i32) {
                                Ok(holders) if holders.is_empty() => {}
                                Ok(holders) => {
                                    let names = holders.iter().take(3)
                                        .map(|(name, pid)| format!("{name} (pid {pid})"))
                                        .collect::<Vec<_>>().join(", ");
                                    let more = if holders.len() > 3 {
                                        format!(" and {} more", holders.len() - 3)
                                    } else { String::new() };
                                    let _ = writeln!(control, "detail still running: {names}{more}");
                                    failure = Some(format!(
                                        "{NOT_RECORDED}a process started by the command is still running"
                                    ))
                                }
                                Err(e) => {
                                    failure = Some(format!(
                                        "{NOT_RECORDED}cannot tell whether a process started by the command is still running: {e}"
                                    ))
                                }
                            }
                        }
                        Ok(None) => failure = Some("owner exited during command".into()),
                        Err(e) => failure = Some(e.to_string()),
                    }
                }
                Ok(Watched::Done(Err(e))) => {
                    let _ = control.write_all(b"not_started\n");
                    failure = Some(e.to_string());
                }
                Ok(Watched::TimedOut) => {
                    let _ = control.write_all(b"not_started\n");
                    failure = Some("command did not start".into());
                }
                Ok(Watched::OwnerExited(pending)) => {
                    failure = Some("owner exited while the command was starting".into());
                    late_child = Some(pending);
                }
                Err(e) => {
                    let _ = control.write_all(b"not_started\n");
                    failure = Some(e.to_string());
                }
            }
        }
    }
    if debug {
        note!("stoop: overlay unmounting");
    }
    let unmount_started = debug.then(Instant::now);
    let mut teardown_failed = false;
    for (root, reported_mounted) in mounted.iter().rev() {
        if command_status.is_some() && *reported_mounted {
            match try_unmount_clean(root, &socket, &control, MOUNT_CHECK_LIMIT) {
                Ok(()) => continue,
                Err(error) if error.raw_os_error() == Some(libc::EBUSY) => {
                    // Measured natural mds clears across 49 events: 100 to 869 ms (27 prior
                    // events: 189 to 869 ms; 22 later events: 100 to 314 ms). The 2,000 ms
                    // start bound is 2.30x the 869 ms maximum. It limits attempt starts only;
                    // a started attempt runs under MOUNT_CHECK_LIMIT, so worst-case wait on a
                    // silent server is 2 s plus MOUNT_CHECK_LIMIT.
                    let started = Instant::now();
                    let limit = Duration::from_secs(2);
                    if failure.is_none() {
                        let _ = writeln!(control, "retried elapsed_ms=0");
                        match retry_clean_unmount(
                            limit,
                            || started.elapsed(),
                            std::thread::sleep,
                            |remaining| try_unmount_clean(root, &socket, &control, remaining),
                        ) {
                            Ok(true) => {
                                let _ = writeln!(
                                    control,
                                    "retried elapsed_ms={}",
                                    started.elapsed().as_millis()
                                );
                                continue;
                            }
                            Ok(false) => {
                                if let Some(detail) = bounded_holder_detail(scan_holders(
                                    root, &control, &ours, debug,
                                )) {
                                    let _ = writeln!(control, "detail {detail}");
                                }
                            }
                            Err(error) => {
                                failure = Some(format!(
                                    "{NOT_RECORDED}cannot determine whether the overlay mount is busy: {error}"
                                ));
                            }
                        }
                    }
                    failure.get_or_insert_with(|| {
                        format!("{NOT_RECORDED}{}", super::launch::CHECKOUT_BUSY)
                    });
                }
                Err(error) => {
                    failure.get_or_insert_with(|| {
                        format!("{NOT_RECORDED}cannot determine whether the overlay mount is busy: {error}")
                    });
                }
            }
        }
        if let Err(e) = unmount(root, &socket, *reported_mounted) {
            teardown_failed = true;
            let _ = writeln!(control, "teardown {e}");
        }
    }
    if let Some(started) = unmount_started {
        note!(
            "stoop: overlay unmounted in {} ms",
            started.elapsed().as_millis()
        );
    }
    // While a mount remains, its socket directory is kept as the record of who made it.
    if !teardown_failed && !owner_alive(&control).unwrap_or(false) {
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
    // Removing the mounts releases a command start that was blocked on them. If that
    // start then succeeds, the command is running outside the mount with no owner.
    if let Some(pending) = late_child {
        if let Ok(Ok(mut child)) = pending.recv_timeout(Duration::from_secs(5)) {
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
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
        // A control socket that cannot be polled is treated as a departed owner.
        if !owner_alive(control).unwrap_or(false) || start.elapsed() >= timeout {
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

/// Outcome of work that touches a mounted root.
enum Watched<T> {
    Done(T),
    /// The invoking process exited first. The receiver yields the result once removing
    /// the mounts has released the worker.
    OwnerExited(mpsc::Receiver<T>),
    /// The work did not finish within its limit. Its worker stays blocked until the mount
    /// is removed, and the caller removes it.
    TimedOut,
}

/// Runs `work` on another thread while this thread keeps watching the invoking process,
/// and gives up after `limit` when one is given.
///
/// The mounts are hard: once the server stops answering, any access below a root blocks
/// until the mount is removed, and only this thread removes it.
fn run_watched<T: Send + 'static>(
    control: &UnixStream,
    limit: Option<Duration>,
    work: impl FnOnce(&AtomicBool) -> T + Send + 'static,
) -> io::Result<Watched<T>> {
    let (sender, receiver) = mpsc::channel();
    let abandoned = Arc::new(AtomicBool::new(false));
    let seen = abandoned.clone();
    std::thread::Builder::new()
        .name("overlay-mount-io".into())
        .spawn(move || {
            let _ = sender.send(work(&seen));
        })?;
    let deadline = limit.map(|limit| std::time::Instant::now() + limit);
    loop {
        match receiver.recv_timeout(Duration::from_millis(25)) {
            Ok(value) => return Ok(Watched::Done(value)),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
                    abandoned.store(true, Ordering::SeqCst);
                    return Ok(Watched::TimedOut);
                }
                if !owner_alive(control).unwrap_or(false) {
                    abandoned.store(true, Ordering::SeqCst);
                    return Ok(Watched::OwnerExited(receiver));
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("overlay mount worker stopped"));
            }
        }
    }
}

/// The zombie state of a process, as `pbi_status` reports it.
const SZOMB: u32 = 5;

/// Every process id on the machine.
fn process_ids() -> io::Result<Vec<i32>> {
    let mut pids: Vec<i32> = Vec::new();
    loop {
        let estimate = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if estimate <= 0 {
            return Err(io::Error::last_os_error());
        }
        pids.resize(estimate as usize + 64, 0);
        let bytes = i32::try_from(pids.len() * std::mem::size_of::<i32>())
            .map_err(|_| io::Error::other("process table too large"))?;
        let listed = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if listed <= 0 {
            return Err(io::Error::last_os_error());
        }
        if (listed as usize) < pids.len() {
            pids.truncate(listed as usize);
            return Ok(pids);
        }
    }
}

/// Processes the command started that are still running: members of its process group, and
/// processes started by those members. A process that leaves the group is not seen here.
fn live_descendants(command: i32) -> io::Result<Vec<(String, i32)>> {
    let mut table = Vec::new();
    for pid in process_ids()? {
        if pid <= 0 {
            continue;
        }
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        // Another user's process, or one that has exited, reports nothing.
        if got != size || info.pbi_status == SZOMB {
            continue;
        }
        table.push((pid, info.pbi_ppid as i32, info.pbi_pgid as i32));
    }
    let mut members = std::collections::HashSet::from([command]);
    loop {
        let before = members.len();
        for &(pid, parent, group) in &table {
            if group == command || members.contains(&parent) {
                members.insert(pid);
            }
        }
        if members.len() == before {
            break;
        }
    }
    members.remove(&command);
    let mut holders = Vec::with_capacity(members.len());
    for pid in members {
        let mut name = [0u8; 64];
        let length = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
        let name = String::from_utf8_lossy(&name[..length.clamp(0, 64) as usize]);
        let name: String = name
            .chars()
            .filter(|c| !c.is_control() && *c != '/')
            .collect();
        holders.push((name, pid));
    }
    holders.sort_by_key(|(_, pid)| *pid);
    Ok(holders)
}

/// Every mounted root must open, and a lookup under it must be answered, before the command
/// starts. `stat` still succeeds when macOS privacy controls deny a network volume, so only an
/// open shows the denial. The lookup shows that the server answers requests, not only opens.
fn probe(roots: &[PathBuf]) -> Result<(), String> {
    for root in roots {
        match std::fs::File::open(root) {
            Ok(_) => {}
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
                return Err(format!(
                    "macOS denied access to the overlay mount at {}; allow this terminal or agent app to access Network Volumes under Privacy & Security, Files and Folders",
                    root.display()
                ));
            }
            Err(error) => {
                return Err(format!(
                    "overlay mount at {} cannot be opened: {error}",
                    root.display()
                ));
            }
        }
        if let Err(error) = std::fs::symlink_metadata(root.join(MOUNT_CHECK_NAME)) {
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(format!(
                    "overlay mount at {} did not answer a lookup: {error}",
                    root.display()
                ));
            }
        }
    }
    Ok(())
}

#[cfg(feature = "fault-injection")]
fn pause_for_test(variable: &str) {
    if let Some(millis) = std::env::var(variable)
        .ok()
        .and_then(|value| value.parse().ok())
    {
        std::thread::sleep(Duration::from_millis(millis));
    }
}

/// The guard is gone, so the invoking process stops the command and removes the mounts
/// itself. Returns whether a mount may remain.
fn abandon(roots: &[PathBuf], socket: &Path) -> bool {
    let group = COMMAND_GROUP.load(Ordering::Relaxed);
    if group > 0 {
        unsafe { libc::kill(-group, libc::SIGKILL) };
    }
    let mut failed = false;
    for root in roots.iter().rev() {
        failed |= unmount(root, socket, false).is_err();
    }
    failed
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

/// Ask the kernel whether the mount is busy before forced teardown. Do not let
/// a silent NFS server block the guard indefinitely.
fn try_unmount_clean(
    root: &Path,
    socket: &Path,
    control: &UnixStream,
    limit: Duration,
) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;

    match mount_position(&mount_table()?, root, socket) {
        MountPosition::Top => {}
        MountPosition::Absent => return Err(io::Error::other("overlay mount disappeared")),
        MountPosition::Covered => return Err(io::Error::other("overlay mount is covered")),
    }
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("NUL in mount path"))?;
    match run_watched(control, Some(limit), move |_| {
        if unsafe { libc::unmount(path.as_ptr(), 0) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })? {
        Watched::Done(result) => result,
        Watched::OwnerExited(_) => Err(io::Error::other("owner exited during unmount")),
        Watched::TimedOut => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "unmount did not answer",
        )),
    }
}

/// macOS 15 has no fd-based unmount. A foreign mount at the same root can race
/// the mount-table check and the path-based unmount.
fn unmount(root: &Path, socket: &Path, expected: bool) -> io::Result<()> {
    // Never send an I/O request through a dead mount to identify it.
    let mut attempted = false;
    let deadline = Instant::now() + Duration::from_secs(60);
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
        force_unmount(root);
        attempted = true;
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    match mount_position(&mount_table()?, root, socket) {
        MountPosition::Absent => Ok(()),
        _ => Err(io::Error::other("overlay mount remains after teardown")),
    }
}

/// `umount -f` is refused with EPERM when macOS privacy controls deny the invoking app
/// network volumes. Disk Arbitration performs the same unmount on the user's behalf.
fn force_unmount(root: &Path) {
    #[cfg(feature = "fault-injection")]
    let refused = std::env::var_os("STOOP_TEST_OVERLAY_UMOUNT_REFUSED").is_some();
    #[cfg(not(feature = "fault-injection"))]
    let refused = false;
    if !refused
        && run_quiet(
            Command::new("/sbin/umount").arg("-f").arg(root),
            Duration::from_secs(15),
        )
    {
        return;
    }
    run_quiet(
        Command::new("/usr/sbin/diskutil")
            .args(["unmount", "force"])
            .arg(root),
        Duration::from_secs(30),
    );
}

/// Runs a helper with its output discarded, because the guard shares the command's
/// streams. Returns whether the helper reported success within the limit.
fn run_quiet(command: &mut Command, limit: Duration) -> bool {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if start.elapsed() < limit => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// The server socket named by a stoop mount source, `<DIR/stoop-HEX/nfs>:/SECRET/EXPORT`.
fn stoop_socket(from: &[u8]) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;

    let end = from.windows(2).position(|pair| pair == b">:")?;
    let socket = from.get(1..end).filter(|_| from.first() == Some(&b'<'))?;
    let socket = PathBuf::from(OsStr::from_bytes(socket));
    let hex = socket
        .parent()?
        .file_name()?
        .to_str()?
        .strip_prefix("stoop-")?;
    (socket.is_absolute()
        && socket.file_name() == Some(OsStr::new("nfs"))
        && hex.len() == 24
        && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    .then_some(socket)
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

/// Removes dead stoop mounts without opening anything below a mounted root.
///
/// Returns the roots still covered by a dead mount that could not be removed.
pub(crate) fn cleanup_stale() -> io::Result<Vec<PathBuf>> {
    use std::collections::BTreeMap;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let uid = unsafe { libc::geteuid() };
    let mut mounts: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
    for entry in mount_table()? {
        if entry.f_owner != uid {
            continue;
        }
        let kind = unsafe { std::ffi::CStr::from_ptr(entry.f_fstypename.as_ptr()) }.to_bytes();
        if kind != b"nfs" {
            continue;
        }
        let from = unsafe { std::ffi::CStr::from_ptr(entry.f_mntfromname.as_ptr()) }.to_bytes();
        let Some(socket) = stoop_socket(from) else {
            continue;
        };
        // A socket directory that still exists must be ours. A missing one means the
        // server is gone: the guard removes it only after its owner has exited, and a
        // run started under another temporary directory left it somewhere unknown.
        match socket.parent().map(std::fs::symlink_metadata) {
            Some(Ok(meta)) if meta.is_dir() && meta.uid() == uid => {}
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
            _ => continue,
        }
        let target = unsafe { std::ffi::CStr::from_ptr(entry.f_mntonname.as_ptr()) }.to_bytes();
        mounts
            .entry(socket)
            .or_default()
            .push(PathBuf::from(OsStr::from_bytes(target)));
    }

    let mut remaining = Vec::new();
    for (socket, roots) in mounts {
        // Only a refused or missing socket proves the server is gone.
        let dead = || {
            matches!(
                UnixStream::connect(&socket),
                Err(error) if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                )
            )
        };
        if !dead() {
            continue;
        }
        // A guard that is still tearing these roots down holds their locks.
        let Ok(_locks) = lock_roots(&roots) else {
            continue;
        };
        if !dead() {
            continue;
        }
        let mut removed = true;
        for root in roots.iter().rev() {
            if unmount(root, &socket, false).is_err() {
                removed = false;
                remaining.push(root.clone());
            }
        }
        if removed {
            let _ = std::fs::remove_file(&socket);
            if let Some(dir) = socket.parent() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
    Ok(remaining)
}

/// Repairs stale mounts when stoop starts. A dead mount somewhere else must not stop
/// this run. One that covers the current folder would hang it, so that is refused with
/// the remedy.
pub(crate) fn repair_stale_at_startup() {
    let remaining = match cleanup_stale() {
        Ok(remaining) => remaining,
        Err(error) => {
            eprintln!("stoop: cannot check for stale overlay mounts: {error}");
            return;
        }
    };
    for root in &remaining {
        eprintln!(
            "stoop: a dead overlay mount remains at {0}; remove it with: diskutil unmount force '{0}'",
            root.display()
        );
    }
    // PWD is read instead of asking the kernel, which would block inside a dead mount.
    let here = std::env::var_os("PWD").map(PathBuf::from);
    if here.is_some_and(|here| covers(&remaining, &here)) {
        eprintln!(
            "stoop: this folder is inside that mount; nothing can run here until it is removed"
        );
        std::process::exit(1);
    }
}

/// Whether `path` lies under one of `roots`. Roots come from the mount table, where
/// macOS spells `/tmp`, `/var` and `/etc` with their `/private` prefix.
fn covers(roots: &[PathBuf], path: &Path) -> bool {
    let private = Path::new("/private").join(path.strip_prefix("/").unwrap_or(path));
    roots
        .iter()
        .any(|root| path.starts_with(root) || private.starts_with(root))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simulated_retry(
        outcomes: &[u8],
        initial: Duration,
        attempt_time: Duration,
    ) -> (io::Result<bool>, usize, Duration) {
        use std::cell::Cell;
        let elapsed = Cell::new(initial);
        let attempts = Cell::new(0);
        let result = retry_clean_unmount(
            Duration::from_millis(200),
            || elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
            |_| {
                let index = attempts.get();
                attempts.set(index + 1);
                elapsed.set(elapsed.get() + attempt_time);
                match outcomes.get(index).copied().unwrap_or(1) {
                    0 => Ok(()),
                    1 => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                    2 => Err(io::Error::from(io::ErrorKind::PermissionDenied)),
                    3 => Err(io::Error::from(io::ErrorKind::TimedOut)),
                    _ => unreachable!(),
                }
            },
        );
        (result, attempts.get(), elapsed.get())
    }

    #[test]
    fn busy_retry_unit_succeeds_on_first_attempt() {
        let (result, attempts, elapsed) =
            simulated_retry(&[0], Duration::ZERO, Duration::from_millis(10));
        assert!(result.unwrap());
        assert_eq!(attempts, 1);
        assert_eq!(elapsed, Duration::from_millis(60));
    }

    #[test]
    fn busy_retry_unit_succeeds_after_busy_attempts() {
        let (result, attempts, _) =
            simulated_retry(&[1, 1, 0], Duration::ZERO, Duration::from_millis(10));
        assert!(result.unwrap());
        assert_eq!(attempts, 3);
    }

    #[test]
    fn busy_retry_unit_stops_when_busy_at_bound() {
        let (result, attempts, elapsed) =
            simulated_retry(&[], Duration::ZERO, Duration::from_millis(10));
        assert!(!result.unwrap());
        assert_eq!(attempts, 3);
        assert_eq!(elapsed, Duration::from_millis(200));
    }

    #[test]
    fn busy_retry_unit_preserves_non_busy_error() {
        let (result, attempts, _) =
            simulated_retry(&[2], Duration::ZERO, Duration::from_millis(10));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(attempts, 1);
    }

    #[test]
    fn busy_retry_unit_preserves_watchdog_timeout() {
        let (result, attempts, elapsed) =
            simulated_retry(&[3], Duration::ZERO, Duration::from_millis(150));
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(attempts, 1);
        assert_eq!(elapsed, Duration::from_millis(200));
    }

    #[test]
    fn busy_retry_unit_exceeds_bound_by_at_most_one_attempt() {
        let attempt_time = Duration::from_millis(500);
        let (result, attempts, elapsed) = simulated_retry(&[1], Duration::ZERO, attempt_time);
        assert!(!result.unwrap());
        assert_eq!(attempts, 1);
        assert!(elapsed <= Duration::from_millis(200) + attempt_time);
    }

    #[test]
    fn busy_retry_unit_late_success_is_success() {
        let (result, attempts, elapsed) =
            simulated_retry(&[0], Duration::ZERO, Duration::from_millis(500));
        assert!(result.unwrap());
        assert_eq!(attempts, 1);
        assert_eq!(elapsed, Duration::from_millis(550));
    }

    #[test]
    fn busy_retry_unit_no_attempt_starts_at_bound() {
        let (result, attempts, elapsed) =
            simulated_retry(&[0], Duration::from_millis(200), Duration::ZERO);
        assert!(!result.unwrap());
        assert_eq!(attempts, 0);
        assert_eq!(elapsed, Duration::from_millis(200));
    }

    #[test]
    fn busy_retry_unit_each_attempt_gets_full_watchdog() {
        use std::cell::Cell;
        let elapsed = Cell::new(Duration::ZERO);
        let attempts = Cell::new(0);
        let result = retry_clean_unmount(
            Duration::from_millis(200),
            || elapsed.get(),
            |delay| elapsed.set(elapsed.get() + delay),
            |watchdog| {
                assert_eq!(watchdog, MOUNT_CHECK_LIMIT);
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err(io::Error::from_raw_os_error(libc::EBUSY))
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.unwrap());
        assert_eq!(attempts.get(), 2);
    }

    #[test]
    fn busy_retry_unit_bounded_holder_detail_requires_a_successful_scan() {
        assert_eq!(
            bounded_holder_detail(Ok(vec![])).as_deref(),
            Some("held open by a process this user cannot see")
        );
        assert_eq!(
            bounded_holder_detail(Ok(vec![("reader".into(), 12)])).as_deref(),
            Some("held open by: reader (pid 12)")
        );
        assert_eq!(bounded_holder_detail(Err(io::Error::other("scan"))), None);
    }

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

    #[test]
    fn only_stoop_mount_sources_name_a_socket() {
        let socket = "/private/var/folders/ab/T/stoop-0123456789abcdef01234567/nfs";
        assert_eq!(
            stoop_socket(format!("<{socket}>:/secret/0").as_bytes()),
            Some(PathBuf::from(socket))
        );
        for foreign in [
            "</Users/me/.local/state/ovnfs/nfs.sock>:/",
            "</tmp/stoop-0123456789abcdef0123456/nfs>:/secret/0",
            "</tmp/stoop-0123456789abcdef0123456z/nfs>:/secret/0",
            "</tmp/stoop-0123456789abcdef01234567/other>:/secret/0",
            "<stoop-0123456789abcdef01234567/nfs>:/secret/0",
            "/tmp/stoop-0123456789abcdef01234567/nfs>:/secret/0",
            "server:/export",
        ] {
            assert_eq!(stoop_socket(foreign.as_bytes()), None, "{foreign}");
        }
    }

    #[test]
    fn watched_work_reports_its_result_while_the_owner_lives() {
        let (control, _owner) = UnixStream::pair().unwrap();
        match run_watched(&control, None, |_| 7).unwrap() {
            Watched::Done(value) => assert_eq!(value, 7),
            Watched::OwnerExited(_) => panic!("owner is alive"),
            Watched::TimedOut => panic!("no timeout was set"),
        }
    }

    #[test]
    fn blocked_work_does_not_hold_the_guard_after_the_owner_exits() {
        let (control, owner) = UnixStream::pair().unwrap();
        let (release, blocked) = mpsc::channel::<()>();
        drop(owner);
        let started = Instant::now();
        let pending = match run_watched(&control, None, move |abandoned| {
            let _ = blocked.recv();
            abandoned.load(Ordering::SeqCst)
        })
        .unwrap()
        {
            Watched::OwnerExited(pending) => pending,
            Watched::Done(_) => panic!("work was still blocked"),
            Watched::TimedOut => panic!("no timeout was set"),
        };
        assert!(started.elapsed() < Duration::from_secs(5));
        // Teardown is what releases the worker. It then learns it was abandoned, and its
        // late result is still delivered.
        release.send(()).unwrap();
        assert_eq!(pending.recv_timeout(Duration::from_secs(5)), Ok(true));
    }

    #[test]
    fn silent_mount_check_times_out_with_a_live_owner() {
        let (control, _owner) = UnixStream::pair().unwrap();
        let (release, blocked) = mpsc::channel::<()>();
        let outcome = run_watched(&control, Some(Duration::from_millis(25)), move |_| {
            let _ = blocked.recv();
        })
        .unwrap();
        assert!(matches!(outcome, Watched::TimedOut));
        release.send(()).unwrap();
    }

    #[test]
    fn a_root_that_cannot_be_opened_stops_the_launch() {
        let missing = PathBuf::from(format!("/stoop-probe-test-{}", std::process::id()));
        let error = probe(std::slice::from_ref(&missing)).unwrap_err();
        assert!(error.contains("cannot be opened"), "{error}");
        assert!(probe(&[std::env::temp_dir()]).is_ok());
    }

    #[test]
    fn a_silent_helper_is_stopped_at_its_limit() {
        let started = Instant::now();
        assert!(!run_quiet(
            Command::new("/bin/sleep").arg("30"),
            Duration::from_millis(200)
        ));
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(run_quiet(
            &mut Command::new("/usr/bin/true"),
            Duration::from_secs(5)
        ));
        assert!(!run_quiet(
            &mut Command::new("/usr/bin/false"),
            Duration::from_secs(5)
        ));
    }

    #[test]
    fn a_dead_mount_covers_folders_below_it_under_either_spelling() {
        let roots = [
            PathBuf::from("/private/tmp/work"),
            PathBuf::from("/Users/me/repo"),
        ];
        assert!(covers(&roots, Path::new("/private/tmp/work")));
        assert!(covers(&roots, Path::new("/tmp/work/src")));
        assert!(covers(&roots, Path::new("/Users/me/repo/src/lib")));
        assert!(!covers(&roots, Path::new("/tmp/workshop")));
        assert!(!covers(&roots, Path::new("/Users/me/other")));
        assert!(!covers(&[], Path::new("/tmp/work")));
    }

    #[test]
    fn only_a_process_working_exactly_in_a_root_occupies_it() {
        let folder = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("stoop-occupant-test-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("below")).unwrap();
        let sleeper = |at: &Path| {
            Command::new("/bin/sleep")
                .arg("30")
                .current_dir(at)
                .spawn()
                .unwrap()
        };
        let mut inside = sleeper(&folder);
        let mut below = sleeper(&folder.join("below"));
        let roots = [folder.clone()];
        let found = working_in(&roots, &[]);
        let excluded = working_in(&roots, &[inside.id() as i32]);
        for child in [&mut inside, &mut below] {
            let _ = child.kill();
            let _ = child.wait();
        }
        std::fs::remove_dir_all(&folder).unwrap();
        let found = found.unwrap();
        assert_eq!(found.len(), 1, "exactly the process in the root itself");
        assert_eq!(found[0].pid, inside.id() as i32);
        assert_eq!(found[0].name, "sleep");
        assert_eq!(found[0].folder, folder);
        assert!(excluded.unwrap().is_empty());
    }

    #[test]
    fn settle_refuses_late_write_without_retry() {
        use std::os::unix::process::ExitStatusExt;

        for retried in [false, true] {
            let launcher = MacLauncher::default();
            launcher.ended.store(100, Ordering::SeqCst);
            launcher.retried.store(retried, Ordering::SeqCst);
            let late = crate::overlay::nfs::LateWrites::default();
            late.set_latest_for_test(101);
            let err = launcher
                .settle(Ok(ExitStatus::from_raw(7 << 8)), &late)
                .unwrap_err();
            assert!(err.child_started);
            assert!(!err.teardown_failed);
            assert_eq!(err.status, Some(ExitStatus::from_raw(7 << 8)));
            assert_eq!(
                err.source.to_string(),
                format!(
                    "{NOT_RECORDED}a request to change the checkout finished after the command ended"
                )
            );
        }
    }

    #[test]
    fn settle_allows_mutations_at_or_before_command_end() {
        use std::os::unix::process::ExitStatusExt;

        for retried in [false, true] {
            for when in [0, 99, 100] {
                let launcher = MacLauncher::default();
                launcher.ended.store(100, Ordering::SeqCst);
                launcher.retried.store(retried, Ordering::SeqCst);
                let late = crate::overlay::nfs::LateWrites::default();
                late.set_latest_for_test(when);
                let status = launcher
                    .settle(Ok(ExitStatus::from_raw(5 << 8)), &late)
                    .unwrap();
                assert_eq!(status, ExitStatus::from_raw(5 << 8));
            }
        }
    }

    #[test]
    fn settle_refuses_missing_end_timestamp_separately() {
        use std::os::unix::process::ExitStatusExt;

        for (retried, when) in [(false, 0), (false, 50), (true, 0), (true, 50)] {
            let launcher = MacLauncher::default();
            launcher.retried.store(retried, Ordering::SeqCst);
            let late = crate::overlay::nfs::LateWrites::default();
            late.set_latest_for_test(when);
            let err = launcher
                .settle(Ok(ExitStatus::from_raw(3 << 8)), &late)
                .unwrap_err();
            assert!(err.child_started);
            assert!(!err.teardown_failed);
            assert_eq!(err.status, Some(ExitStatus::from_raw(3 << 8)));
            assert_eq!(
                err.source.to_string(),
                format!("{NOT_RECORDED}overlay watchdog omitted command end timestamp")
            );
        }
    }

    #[test]
    fn settle_preserves_existing_launch_or_teardown_error() {
        use std::os::unix::process::ExitStatusExt;

        let teardown_err = LaunchError {
            source: io::Error::other("teardown failed"),
            child_started: true,
            teardown_failed: true,
            status: Some(ExitStatus::from_raw(9 << 8)),
        };
        let launcher = MacLauncher::default();
        launcher.retried.store(true, Ordering::SeqCst);
        let late = crate::overlay::nfs::LateWrites::default();
        late.set_latest_for_test(500);
        let err = launcher.settle(Err(teardown_err), &late).unwrap_err();
        assert!(err.child_started);
        assert!(err.teardown_failed);
        assert_eq!(err.status, Some(ExitStatus::from_raw(9 << 8)));
        assert_eq!(err.source.to_string(), "teardown failed");

        let start_err = LaunchError {
            source: io::Error::other("owner exited before command"),
            child_started: false,
            teardown_failed: false,
            status: None,
        };
        let err = MacLauncher::default()
            .settle(Err(start_err), &late)
            .unwrap_err();
        assert!(!err.child_started);
        assert!(!err.teardown_failed);
        assert_eq!(err.status, None);
        assert_eq!(err.source.to_string(), "owner exited before command");

        let busy_err = LaunchError {
            source: io::Error::other(format!(
                "{NOT_RECORDED}{}",
                crate::overlay::launch::CHECKOUT_BUSY
            )),
            child_started: true,
            teardown_failed: false,
            status: Some(ExitStatus::from_raw(0)),
        };
        launcher.ended.store(100, Ordering::SeqCst);
        let err = launcher.settle(Err(busy_err), &late).unwrap_err();
        assert_eq!(err.status, Some(ExitStatus::from_raw(0)));
        assert_eq!(
            err.source.to_string(),
            format!("{NOT_RECORDED}{}", crate::overlay::launch::CHECKOUT_BUSY)
        );
    }
}

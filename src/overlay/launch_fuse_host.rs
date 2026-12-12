//! Unprivileged host-wide FUSE mount and command supervision.

use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::launch::{LaunchError, LaunchSpec, StdioMode};
use super::{Bind, Host, Server};

#[path = "launch_fuse_guard.rs"]
mod guard;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_MESSAGE: usize = 16 * 1024 * 1024;

const FORWARDED_SIGNALS: [i32; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];
static SIGNAL_LOCK: Mutex<()> = Mutex::new(());
static SIGNAL_PIDFD: AtomicI32 = AtomicI32::new(-1);
static FIRST_SIGNAL: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNALS: AtomicU32 = AtomicU32::new(0);
static ACTIVE_HANDLERS: AtomicUsize = AtomicUsize::new(0);

fn signal_bit(signal: i32) -> u32 {
    match signal {
        libc::SIGINT => 1,
        libc::SIGTERM => 2,
        libc::SIGHUP => 4,
        _ => 0,
    }
}

fn deliver_pending(fd: i32) {
    let pending = PENDING_SIGNALS.swap(0, Ordering::SeqCst);
    for signal in FORWARDED_SIGNALS {
        if pending & signal_bit(signal) != 0 {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd,
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        }
    }
}

extern "C" fn forward_to_guard(signal: i32) {
    ACTIVE_HANDLERS.fetch_add(1, Ordering::SeqCst);
    unsafe {
        let errno = *libc::__errno_location();
        let _ = FIRST_SIGNAL.compare_exchange(0, signal, Ordering::SeqCst, Ordering::SeqCst);
        PENDING_SIGNALS.fetch_or(signal_bit(signal), Ordering::SeqCst);
        let fd = SIGNAL_PIDFD.load(Ordering::SeqCst);
        if fd >= 0 {
            deliver_pending(fd);
        }
        *libc::__errno_location() = errno;
    }
    ACTIVE_HANDLERS.fetch_sub(1, Ordering::SeqCst);
}

struct SignalGuard {
    _lock: MutexGuard<'static, ()>,
    previous: Vec<(i32, libc::sigaction)>,
    pidfd: Option<OwnedFd>,
    restored: bool,
}

impl SignalGuard {
    fn install() -> io::Result<Self> {
        let lock = SIGNAL_LOCK.try_lock().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "another FUSE launch owns signal forwarding",
            )
        })?;
        FIRST_SIGNAL.store(0, Ordering::SeqCst);
        PENDING_SIGNALS.store(0, Ordering::SeqCst);
        SIGNAL_PIDFD.store(-1, Ordering::SeqCst);
        let mut signals = Self {
            _lock: lock,
            previous: Vec::new(),
            pidfd: None,
            restored: false,
        };
        for signal in FORWARDED_SIGNALS {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = forward_to_guard as *const () as usize;
            unsafe { libc::sigfillset(&mut action.sa_mask) };
            let mut old = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(signal, &action, &mut old) } != 0 {
                return Err(io::Error::last_os_error());
            }
            signals.previous.push((signal, old));
        }
        Ok(signals)
    }

    fn attach(&mut self, child: &Child) -> io::Result<()> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) as i32 };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        self.pidfd = Some(unsafe { OwnedFd::from_raw_fd(fd) });
        SIGNAL_PIDFD.store(fd, Ordering::SeqCst);
        deliver_pending(fd);
        Ok(())
    }

    fn restore(&mut self) {
        if self.restored {
            return;
        }
        SIGNAL_PIDFD.store(-1, Ordering::SeqCst);
        for (signal, action) in &self.previous {
            unsafe { libc::sigaction(*signal, action, std::ptr::null_mut()) };
        }
        while ACTIVE_HANDLERS.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
        self.pidfd.take();
        self.restored = true;
    }

    fn finish(
        mut self,
        mut result: Result<ExitStatus, LaunchError>,
    ) -> Result<ExitStatus, LaunchError> {
        self.restore();
        let signal = FIRST_SIGNAL.swap(0, Ordering::SeqCst);
        if let Err(error) = &mut result {
            if signal != 0 && !error.child_started {
                error.child_started = true;
                if error.status.is_none() {
                    error.status = Some(ExitStatus::from_raw(signal));
                }
            }
        }
        result
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

// Each M is followed by a single SCM_RIGHTS message with fdpass's F marker. G
// finishes setup. R authorizes the command, X cancels setup, T carries its raw
// status and any supervision error, D acknowledges server shutdown, and C
// confirms cleanup. E carries the final error and teardown outcome.
#[derive(Serialize, Deserialize)]
struct Request {
    argv: Vec<Vec<u8>>,
    env: Vec<(Vec<u8>, Vec<u8>)>,
    cwd: Vec<u8>,
    roots: Vec<Vec<u8>>,
    stdin_null: bool,
    stdout_null: bool,
    stderr_null: bool,
}

#[derive(Serialize, Deserialize)]
struct Report {
    message: String,
    child_started: bool,
    teardown_failed: bool,
    status: Option<i32>,
}

#[derive(Serialize, Deserialize)]
struct Finished {
    status: Option<i32>,
    error: Option<String>,
}

fn failure(
    error: impl Into<io::Error>,
    started: bool,
    teardown: bool,
    status: Option<i32>,
) -> LaunchError {
    LaunchError {
        source: error.into(),
        child_started: started,
        teardown_failed: teardown,
        status: status.map(ExitStatus::from_raw),
    }
}

fn request(spec: &LaunchSpec) -> io::Result<Request> {
    if spec.argv.is_empty()
        || spec.roots.is_empty()
        || !spec.cwd.is_absolute()
        || spec.roots.iter().any(|root| !root.path.is_absolute())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command, absolute cwd and absolute roots are required",
        ));
    }
    let mut env: std::collections::BTreeMap<OsString, OsString> = std::env::vars_os().collect();
    for (key, value) in &spec.env {
        if let Some(value) = value {
            env.insert(key.clone(), value.clone());
        } else {
            env.remove(key);
        }
    }
    Ok(Request {
        argv: spec.argv.iter().map(|s| s.as_bytes().to_vec()).collect(),
        env: env
            .into_iter()
            .map(|(k, v)| (k.into_vec(), v.into_vec()))
            .collect(),
        cwd: spec.cwd.as_os_str().as_bytes().to_vec(),
        roots: spec
            .roots
            .iter()
            .map(|root| root.path.as_os_str().as_bytes().to_vec())
            .collect(),
        stdin_null: matches!(spec.stdin, StdioMode::Null),
        stdout_null: matches!(spec.stdout, StdioMode::Null),
        stderr_null: matches!(spec.stderr, StdioMode::Null),
    })
}

fn write_message<T: Serialize>(stream: &mut UnixStream, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_MESSAGE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FUSE guard message too large",
        ));
    }
    stream.write_all(&(bytes.len() as u64).to_be_bytes())?;
    stream.write_all(&bytes)
}

fn read_message<T: for<'a> Deserialize<'a>>(stream: &mut UnixStream) -> io::Result<T> {
    let mut size = [0; 8];
    stream.read_exact(&mut size)?;
    let size = u64::from_be_bytes(size);
    if size > MAX_MESSAGE as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "FUSE guard message too large",
        ));
    }
    let mut bytes = vec![0; size as usize];
    stream.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn marker(stream: &mut UnixStream) -> io::Result<u8> {
    let mut byte = [0];
    stream.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn wait_guard(child: &mut Child) -> io::Result<ExitStatus> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "FUSE guard did not exit",
            ));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn reported_failure(stream: &mut UnixStream, child: &mut Child, started: bool) -> LaunchError {
    match read_message::<Report>(stream) {
        Ok(report) => {
            let confirmed = wait_guard(child).is_ok();
            failure(
                io::Error::other(report.message),
                started || report.child_started,
                report.teardown_failed || !confirmed,
                report.status,
            )
        }
        Err(error) => {
            let _ = wait_guard(child);
            failure(error, started, true, None)
        }
    }
}

fn cancel_setup(mut stream: UnixStream, child: &mut Child, error: io::Error) -> LaunchError {
    let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
    let _ = stream.write_all(b"X");
    let outcome = match marker(&mut stream) {
        Ok(b'E') => Some(reported_failure(&mut stream, child, false)),
        _ => None,
    };
    drop(stream);
    match outcome {
        Some(result) => failure(
            error,
            result.child_started,
            result.teardown_failed,
            result.status.map(ExitStatusExt::into_raw),
        ),
        None => {
            let _ = wait_guard(child);
            failure(error, false, true, None)
        }
    }
}

pub(crate) fn launch(spec: &LaunchSpec, host: Arc<dyn Host>) -> Result<ExitStatus, LaunchError> {
    let mut signals = match SignalGuard::install() {
        Ok(signals) => signals,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            return Err(failure(error, false, false, None));
        }
        Err(error) => {
            let signal = FIRST_SIGNAL.swap(0, Ordering::SeqCst);
            return Err(failure(
                error,
                signal != 0,
                false,
                (signal != 0).then_some(signal),
            ));
        }
    };
    let result = launch_with_signals(spec, host, &mut signals);
    signals.finish(result)
}

fn launch_with_signals(
    spec: &LaunchSpec,
    host: Arc<dyn Host>,
    signals: &mut SignalGuard,
) -> Result<ExitStatus, LaunchError> {
    let req = request(spec).map_err(|e| failure(e, false, false, None))?;
    if req.roots.len() != host.export_count() as usize {
        return Err(failure(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "FUSE root count differs from host exports",
            ),
            false,
            false,
            None,
        ));
    }
    let (mut stream, guard_stream) =
        UnixStream::pair().map_err(|e| failure(e, false, false, None))?;
    stream
        .set_read_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|e| failure(e, false, false, None))?;
    stream
        .set_write_timeout(Some(CONTROL_TIMEOUT))
        .map_err(|e| failure(e, false, false, None))?;
    let guard_fd = guard_stream.as_raw_fd();
    let executable = std::env::current_exe().map_err(|e| failure(e, false, false, None))?;
    let mut command = Command::new(executable);
    command.arg("__fuse_guard").arg(guard_fd.to_string());
    let mut blocked: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut blocked);
        for signal in FORWARDED_SIGNALS {
            libc::sigaddset(&mut blocked, signal);
        }
    }
    unsafe {
        command.pre_exec(move || {
            if libc::sigprocmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            let flags = libc::fcntl(guard_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(guard_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| failure(e, false, false, None))?;
    drop(guard_stream);
    if let Err(error) = signals.attach(&child) {
        drop(stream);
        let confirmed = wait_guard(&mut child).is_ok();
        return Err(failure(error, false, !confirmed, None));
    }
    if let Err(error) = write_message(&mut stream, &req) {
        return Err(cancel_setup(stream, &mut child, error));
    }
    let mut devices: Vec<OwnedFd> = Vec::with_capacity(req.roots.len());
    loop {
        match marker(&mut stream) {
            Ok(b'M') if devices.len() < req.roots.len() => match super::fdpass::receive_fd(&stream)
            {
                Ok(fd) => devices.push(fd),
                Err(error) => return Err(cancel_setup(stream, &mut child, error)),
            },
            Ok(b'G') if devices.len() == req.roots.len() => break,
            Ok(b'E') => return Err(reported_failure(&mut stream, &mut child, false)),
            Ok(_) => {
                return Err(cancel_setup(
                    stream,
                    &mut child,
                    io::Error::other("invalid FUSE guard setup response"),
                ))
            }
            Err(error) => return Err(cancel_setup(stream, &mut child, error)),
        }
    }
    let bind = Bind::Fuse {
        devices: devices.iter().map(AsRawFd::as_raw_fd).collect(),
        mapped_gid: None,
    };
    let mut server = match super::fuse::FuseServer::start(host, bind) {
        Ok(server) => server,
        Err(error) => {
            drop(devices);
            return Err(cancel_setup(stream, &mut child, error));
        }
    };
    drop(devices);
    if std::env::var_os("STOOP_DEBUG").is_some() {
        eprintln!("stoop: overlay frontend=fuse tier=fuse-host");
    }
    // Authorization can be received even when the write reports an error.
    if let Err(error) = stream.write_all(b"R") {
        let _ = server.shutdown();
        drop(server);
        drop(stream);
        let _ = wait_guard(&mut child);
        return Err(failure(error, true, true, None));
    }
    if let Err(error) = stream.set_read_timeout(None) {
        let _ = server.shutdown();
        drop(server);
        drop(stream);
        let _ = wait_guard(&mut child);
        return Err(failure(error, true, true, None));
    }
    let finished = match marker(&mut stream) {
        Ok(b'T') => read_message::<Finished>(&mut stream),
        Ok(b'E') => {
            let _ = server.shutdown();
            drop(server);
            // The guard reports whether its command started. A failed mount check stops it before that.
            return Err(reported_failure(&mut stream, &mut child, false));
        }
        Ok(_) => Err(io::Error::other("invalid FUSE guard command response")),
        Err(error) => Err(error),
    };
    let finished = match finished {
        Ok(finished) => finished,
        Err(error) => {
            let _ = server.shutdown();
            drop(server);
            drop(stream);
            let _ = wait_guard(&mut child);
            return Err(failure(error, true, true, None));
        }
    };
    let shutdown = server.shutdown();
    drop(server);
    let _ = stream.set_read_timeout(Some(CONTROL_TIMEOUT));
    if let Err(error) = stream.write_all(b"D") {
        drop(stream);
        let _ = wait_guard(&mut child);
        return Err(failure(error, true, true, finished.status));
    }
    let result = match marker(&mut stream) {
        Ok(b'C') => match wait_guard(&mut child) {
            Ok(status) if status.success() => Ok(()),
            Ok(_) => Err(failure(
                io::Error::other("FUSE guard exited unsuccessfully"),
                true,
                true,
                finished.status,
            )),
            Err(error) => Err(failure(error, true, true, finished.status)),
        },
        Ok(b'E') => Err(reported_failure(&mut stream, &mut child, true)),
        Ok(_) => Err(failure(
            io::Error::other("invalid FUSE guard teardown response"),
            true,
            true,
            finished.status,
        )),
        Err(error) => Err(failure(error, true, true, finished.status)),
    };
    result?;
    if let Err(error) = shutdown {
        return Err(failure(error, true, true, finished.status));
    }
    if let Some(error) = finished.error {
        if error.starts_with(crate::overlay::launch::COMMAND_START_FAILED) {
            return Err(failure(io::Error::other(error), false, false, None));
        }
        return Err(failure(
            io::Error::other(error),
            true,
            true,
            finished.status,
        ));
    }
    finished.status.map(ExitStatus::from_raw).ok_or_else(|| {
        failure(
            io::Error::other("FUSE guard did not report command status"),
            true,
            true,
            None,
        )
    })
}

pub(crate) fn guard_main() -> i32 {
    guard::main()
}

pub(crate) fn cleanup_stale() -> io::Result<()> {
    guard::cleanup_stale()
}

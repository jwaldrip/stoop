use std::ffi::{c_void, OsStr, OsString};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;

use super::{contains_root, mapping, process, recovery, validate_roots, LaunchOutcome, PATH_MODE};
use crate::overlay::launch::{LaunchError, LaunchSpec, StdioMode};
use crate::overlay::smb::{self, server::SmbServer};
use crate::overlay::{Bind, Host, Server};

#[repr(C)]
struct Version {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    service_pack: [u16; 128],
}
#[link(name = "ntdll")]
extern "system" {
    fn RtlGetVersion(version: *mut Version) -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn build_number() -> io::Result<u32> {
    let mut version: Version = unsafe { std::mem::zeroed() };
    version.size = std::mem::size_of::<Version>() as u32;
    if unsafe { RtlGetVersion(&mut version) } < 0 {
        return Err(io::Error::other("cannot determine Windows build"));
    }
    Ok(version.build)
}

pub(crate) fn require_supported_build() -> io::Result<()> {
    let build = build_number()?;
    if build < 26100 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported Windows build {build}; overlay requires build 26100 or later"),
        ));
    }
    Ok(())
}

fn stream(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Inherit => Stdio::inherit(),
        StdioMode::Null => Stdio::null(),
    }
}

fn debug(message: std::fmt::Arguments<'_>) {
    if std::env::var_os("STOOP_DEBUG").is_some() {
        eprintln!("stoop: windows overlay: {message}");
    }
}

pub(super) fn guard_debug(message: std::fmt::Arguments<'_>) {
    if let Some(path) = std::env::var_os("STOOP_GUARD_DEBUG_FILE") {
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let millis = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let _ = writeln!(file, "unix_ms={millis} {message}");
        }
    }
}

fn error(
    source: io::Error,
    child_started: bool,
    teardown_failed: bool,
    status: Option<ExitStatus>,
) -> LaunchError {
    LaunchError {
        source,
        child_started,
        teardown_failed,
        status,
    }
}

/// Repair stale roots before constructing WindowsHost, which opens the roots.
pub(crate) fn sweep(roots: &[PathBuf]) -> io::Result<()> {
    for root in roots.iter().rev() {
        recovery::restore(root, false)?;
    }
    Ok(())
}

/// Start an SMB server for already-open host handles. Call `sweep` before constructing
/// WindowsHost; this function also sweeps defensively before mapping any drives.
pub(crate) fn launch(spec: LaunchSpec, host: Arc<dyn Host>) -> Result<LaunchOutcome, LaunchError> {
    launch_inner(&spec, host).map(|status| LaunchOutcome {
        status,
        mode: PATH_MODE,
    })
}

fn launch_inner(spec: &LaunchSpec, host: Arc<dyn Host>) -> Result<ExitStatus, LaunchError> {
    require_supported_build().map_err(|e| error(e, false, false, None))?;
    debug(format_args!("launch starting"));
    let roots: Vec<PathBuf> = spec.roots.iter().map(|root| root.path.clone()).collect();
    sweep(&roots)
        .and_then(|()| validate_roots(&roots))
        .map_err(|e| error(e, false, false, None))?;
    debug(format_args!("roots validated"));
    if spec.argv.is_empty()
        || spec
            .roots
            .iter()
            .enumerate()
            .any(|(i, root)| root.export != i as u32)
    {
        return Err(error(
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "missing command or unordered exports",
            ),
            false,
            false,
            None,
        ));
    }
    let address = match std::env::var("STOOP_PROBE_ADDRESS") {
        Ok(value) => value.parse::<IpAddr>().map_err(|source| {
            error(
                io::Error::new(io::ErrorKind::InvalidInput, source),
                false,
                false,
                None,
            )
        })?,
        Err(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let chosen_port = std::env::var("STOOP_PROBE_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0);
    let bind = SocketAddr::from((address, chosen_port));
    let mut server =
        SmbServer::start(host, Bind::Address(bind)).map_err(|e| error(e, false, false, None))?;
    let port = server.endpoint().port.ok_or_else(|| {
        error(
            io::Error::other("SMB server did not return a port"),
            false,
            false,
            None,
        )
    })?;
    debug(format_args!("listening on {address}:{port}"));
    let used = unsafe { GetLogicalDrives() };
    let drives: Vec<String> = (3..26)
        .rev()
        .filter(|i| used & (1u32 << i) == 0)
        .take(roots.len())
        .map(|i| format!("{}:", (b'A' + i as u8) as char))
        .collect();
    if drives.len() != roots.len() {
        return Err(error(
            io::Error::other("not enough unmapped drive letters"),
            false,
            false,
            None,
        ));
    }
    let mut guard_command =
        Command::new(std::env::current_exe().map_err(|e| error(e, false, false, None))?);
    let canonical_cwd = std::fs::canonicalize(&spec.cwd).map_err(|source| {
        error(
            io::Error::new(
                source.kind(),
                format!("cannot resolve command directory: {source}"),
            ),
            false,
            false,
            None,
        )
    })?;
    let command_cwd = roots
        .iter()
        .zip(&drives)
        .find_map(|(root, drive)| {
            contains_root(root, &canonical_cwd).then(|| {
                let relative: PathBuf = canonical_cwd
                    .components()
                    .skip(root.components().count())
                    .collect();
                PathBuf::from(format!("{drive}\\")).join(relative)
            })
        })
        .unwrap_or_else(|| spec.cwd.clone());
    guard_command
        .arg("__overlay_windows_guard")
        .arg(std::process::id().to_string())
        .args(&roots)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if std::env::var_os("STOOP_DEBUG").is_some() {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    let mut guard = guard_command.spawn().map_err(|source| {
        error(
            io::Error::new(
                source.kind(),
                format!("cannot start overlay watchdog: {source}"),
            ),
            false,
            false,
            None,
        )
    })?;
    let mut ready = [0u8; 1];
    let armed = guard
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing watchdog readiness pipe"))
        .and_then(|mut output| output.read_exact(&mut ready));
    if armed.is_err() || ready != *b"R" {
        let _ = guard.kill();
        let _ = guard.wait();
        return Err(error(
            io::Error::other("overlay watchdog did not arm"),
            false,
            false,
            None,
        ));
    }
    debug(format_args!("watchdog armed"));
    let setup = (|| -> io::Result<()> {
        for (index, root) in roots.iter().enumerate() {
            if guard.try_wait()?.is_some() {
                return Err(io::Error::other("overlay watchdog failed to start"));
            }
            let name = std::env::var("STOOP_PROBE_NAME").unwrap_or_else(|_| address.to_string());
            let remote = format!("\\\\{}\\{}", name, smb::share_name(index as u32));
            recovery::mark(root, &drives[index], &remote)?;
            debug(format_args!("mapping {} to {remote}", drives[index]));
            mapping::connect(
                OsStr::new(&drives[index]),
                OsStr::new(&remote),
                port,
                &server.endpoint().secret,
            )?;
            debug(format_args!("mapped {}", drives[index]));
        }
        Ok(())
    })();
    let mut child_started = false;
    let result = match setup {
        Err(e) => Err(e),
        Ok(()) => {
            debug(format_args!(
                "starting command in {}",
                command_cwd.display()
            ));
            let mut command = Command::new(&spec.argv[0]);
            command
                .args(&spec.argv[1..])
                .current_dir(&command_cwd)
                .stdin(stream(spec.stdin))
                .stdout(stream(spec.stdout))
                .stderr(stream(spec.stderr));
            for (key, value) in &spec.env {
                if let Some(value) = value {
                    command.env(key, value);
                } else {
                    command.env_remove(key);
                }
            }
            match process::run(&mut command, &mut guard) {
                Ok(status) => {
                    child_started = true;
                    Ok(status)
                }
                Err((e, started)) => {
                    child_started = started;
                    Err(e)
                }
            }
        }
    };
    if child_started && std::env::var_os("STOOP_PROBE_OBSERVE").is_some() {
        let now = || {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis()
        };
        eprintln!("SMB_PROBE_EXIT ms={}", now());
        std::thread::sleep(std::time::Duration::from_secs(2));
        eprintln!("SMB_PROBE_BOUND ms={}", now());
    }
    drop(guard.stdin.take());
    debug(format_args!("waiting for watchdog teardown"));
    let guard_result = guard.wait();
    let mut teardown = match guard_result {
        Ok(status) if status.success() => Ok(()),
        _ => roots
            .iter()
            .rev()
            .try_for_each(|root| recovery::restore(root, true)),
    };
    debug(format_args!("watchdog teardown finished"));
    if let Err(shutdown) = server.shutdown() {
        if teardown.is_ok() {
            teardown = Err(shutdown);
        }
    }
    if let Err(teardown_error) = teardown {
        return Err(error(teardown_error, child_started, true, result.ok()));
    }
    result.map_err(|e| error(e, child_started, false, None))
}

/// Wait on the parent's process handle or control-pipe EOF, then restore all roots.
pub(crate) fn guard_main(args: &[OsString]) -> i32 {
    let Some(pid) = args
        .first()
        .and_then(|arg| arg.to_str())
        .and_then(|arg| arg.parse::<u32>().ok())
    else {
        return 1;
    };
    let roots: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
    debug(format_args!(
        "watchdog {} opening parent {pid}",
        std::process::id()
    ));
    guard_debug(format_args!("opening parent {pid}"));
    let parent = unsafe { OpenProcess(0x0010_0000, 0, pid) };
    if parent.is_null() {
        return if roots
            .iter()
            .rev()
            .all(|root| recovery::restore(root, true).is_ok())
        {
            0
        } else {
            1
        };
    }
    guard_debug(format_args!("opened parent handle"));
    debug(format_args!("watchdog opened parent handle"));
    let (tx, rx) = std::sync::mpsc::channel();
    let parent_handle = parent as usize;
    let process_tx = tx.clone();
    std::thread::spawn(move || {
        let handle = parent_handle as *mut c_void;
        let wait = unsafe { WaitForSingleObject(handle, u32::MAX) };
        debug(format_args!("watchdog parent wait returned {wait}"));
        guard_debug(format_args!("parent wait returned {wait}"));
        let result = wait == 0;
        unsafe { CloseHandle(handle) };
        let _ = process_tx.send(result);
    });
    std::thread::spawn(move || {
        let mut input = Vec::new();
        let result = io::stdin().read_to_end(&mut input);
        debug(format_args!("watchdog control pipe closed: {result:?}"));
        guard_debug(format_args!("control pipe closed: {result:?}"));
        let _ = tx.send(result.is_ok());
    });
    if io::stdout()
        .write_all(b"R")
        .and_then(|()| io::stdout().flush())
        .is_err()
        || rx.recv() != Ok(true)
    {
        return 1;
    }
    guard_debug(format_args!("restoring roots"));
    debug(format_args!("watchdog restoring {} roots", roots.len()));
    for root in roots.iter().rev() {
        if let Err(error) = recovery::restore(root, true) {
            debug(format_args!(
                "watchdog restore {} failed: {error}",
                root.display()
            ));
            return 1;
        }
    }
    guard_debug(format_args!("restore complete"));
    debug(format_args!("watchdog restore complete"));
    0
}

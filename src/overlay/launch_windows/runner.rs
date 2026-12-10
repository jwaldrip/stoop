use std::ffi::{c_void, OsStr, OsString};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;

use super::{contains_root, mapping, process, recovery, validate_roots, LaunchOutcome, PATH_MODE};
use crate::overlay::launch::{LaunchError, LaunchSpec, StdioMode};
use crate::overlay::smb::{self, server::SmbServer};
use crate::overlay::{Host, Running};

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

pub(crate) fn build_number() -> io::Result<u32> {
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
            format!("unsupported Windows build {build}; the overlay needs build 26100 or later"),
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

fn ipv6_name(bits: u16) -> String {
    let mut groups = Vec::with_capacity(8);
    for index in 0..8 {
        let width = usize::from((bits >> (index * 2)) & 3) + 1;
        groups.push(format!("{:0width$}", u8::from(index == 7), width = width));
    }
    format!("{}.ipv6-literal.net", groups.join("-"))
}

fn unique_name(mut bits: u16, used: &mut Vec<u16>) -> String {
    while used.contains(&bits) {
        bits = bits.wrapping_add(1);
    }
    used.push(bits);
    ipv6_name(bits)
}

pub(super) fn random_name(used: &mut Vec<u16>) -> io::Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut bytes = [0; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("random generator failed"))?;
    Ok(unique_name(u16::from_ne_bytes(bytes), used))
}

fn loopback_listener(
    mut bind: impl FnMut(SocketAddr) -> io::Result<TcpListener>,
) -> io::Result<(TcpListener, bool)> {
    match bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))) {
        Ok(listener) => Ok((listener, true)),
        Err(error) => {
            debug(format_args!(
                "IPv6 loopback unavailable ({error}); using IPv4"
            ));
            bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map(|listener| (listener, false))
        }
    }
}

// 1219: conflicting credentials; 67: network name not found (job 149219393464).
// 0xC05D000B (-1067646965): conflicting transport ports (job 149230888901).
fn name_conflict(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(1219 | 67 | -1067646965))
}

fn settle_disconnect(
    mut disconnect: impl FnMut() -> io::Result<()>,
    mut elapsed: impl FnMut() -> std::time::Duration,
    mut sleep: impl FnMut(std::time::Duration),
) -> (io::Result<()>, Option<std::time::Duration>) {
    use std::time::Duration;

    // One transient cleared in 11 ms (job 149296919883); the fastest measured
    // real holder released in 969 ms (job 149260926663). The 250 ms bound is
    // 22.7 times the former and 25.8% of the latter.
    let limit = Duration::from_millis(250);
    let mut result = disconnect();
    if !result
        .as_ref()
        .err()
        .is_some_and(|error| matches!(error.raw_os_error(), Some(2401 | 2404)))
    {
        return (result, None);
    }
    loop {
        let now = elapsed();
        if now >= limit {
            return (result, None);
        }
        sleep(Duration::from_millis(10).min(limit - now));
        if elapsed() >= limit {
            return (result, None);
        }
        let next = disconnect();
        if next.is_ok() {
            let took = elapsed();
            return (next, Some(took));
        }
        let busy = next
            .as_ref()
            .err()
            .is_some_and(|error| matches!(error.raw_os_error(), Some(2401 | 2404)));
        result = next;
        if !busy {
            return (result, None);
        }
    }
}

fn clean_refusal(result: io::Result<()>, paths: impl FnOnce() -> Vec<String>) -> Option<String> {
    match result {
        Ok(()) => None,
        Err(error) if matches!(error.raw_os_error(), Some(2401 | 2404)) => {
            let paths = paths();
            let count = paths.len();
            let paths = if paths.is_empty() {
                "no paths observed".to_owned()
            } else {
                paths.join(", ")
            };
            Some(format!(
                "{}\0{count}\0{paths}",
                crate::overlay::launch::CHECKOUT_BUSY
            ))
        }
        Err(error) => Some(format!(
            "cannot determine whether the drive is still in use: {error}"
        )),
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
    let (listener, ipv6) =
        loopback_listener(TcpListener::bind).map_err(|e| error(e, false, false, None))?;
    let address = listener
        .local_addr()
        .map_err(|e| error(e, false, false, None))?;
    let mut server =
        SmbServer::start_with_listener(host, listener).map_err(|e| error(e, false, false, None))?;
    let port = server.endpoint().port.ok_or_else(|| {
        error(
            io::Error::other("SMB server did not return a port"),
            false,
            false,
            None,
        )
    })?;
    debug(format_args!("listening on {address}"));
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
    let mut mapped_remotes = Vec::with_capacity(roots.len());
    let setup = (|| -> io::Result<()> {
        let attempts = if ipv6 { 4 } else { 1 };
        let mut used_names = Vec::with_capacity(attempts);
        for attempt in 1..=attempts {
            let name = if ipv6 {
                random_name(&mut used_names)?
            } else {
                "127.0.0.1".into()
            };
            debug(format_args!(
                "SMB name attempt {attempt}/{attempts}: {name}"
            ));
            let mut marked = 0;
            let mapped = (|| -> io::Result<()> {
                for (index, root) in roots.iter().enumerate() {
                    if guard.try_wait()?.is_some() {
                        return Err(io::Error::other("overlay watchdog failed to start"));
                    }
                    let remote = format!("\\\\{}\\{}", name, smb::share_name(index as u32));
                    recovery::mark(root, &drives[index], &remote)?;
                    marked += 1;
                    debug(format_args!("mapping {} to {remote}", drives[index]));
                    #[cfg(feature = "fault-injection")]
                    if attempt == 1
                        && index == 0
                        && std::env::var_os("STOOP_TEST_SMB_NAME_CONFLICT").is_some()
                    {
                        debug(format_args!("injecting first-root SMB name conflict"));
                        return Err(io::Error::from_raw_os_error(1219));
                    }
                    mapping::connect(
                        OsStr::new(&drives[index]),
                        OsStr::new(&remote),
                        port,
                        &server.endpoint().secret,
                    )?;
                    mapped_remotes.push(remote);
                    debug(format_args!("mapped {}", drives[index]));
                }
                Ok(())
            })();
            match mapped {
                Ok(()) => return Ok(()),
                Err(error) if name_conflict(&error) => {
                    for root in roots[..marked].iter().rev() {
                        recovery::restore(root, true)?;
                    }
                    mapped_remotes.clear();
                    if attempt == attempts {
                        return Err(io::Error::other(format!(
                            "the Windows SMB client still holds a connection from an earlier launch: {error}"
                        )));
                    }
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("at least one SMB name is attempted")
    })();
    let mut child_started = false;
    let mut process_refusal = None;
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
                Ok((status, cleanup_error)) => {
                    child_started = true;
                    process_refusal = cleanup_error.map(|error| {
                        if error.kind() == io::ErrorKind::TimedOut {
                            "the command's own processes did not stop in time".to_owned()
                        } else {
                            format!("cannot determine whether the command's own processes stopped: {error}")
                        }
                    });
                    Ok(status)
                }
                Err((e, started)) => {
                    child_started = started;
                    Err(e)
                }
            }
        }
    };
    let mut refusal = process_refusal;
    let mut busy_started = None;
    if child_started && result.is_ok() {
        for (drive, remote) in drives.iter().zip(&mapped_remotes).rev() {
            let started = std::time::Instant::now();
            let (clean, settled) = settle_disconnect(
                || mapping::disconnect_clean(OsStr::new(drive), OsStr::new(remote)),
                || started.elapsed(),
                std::thread::sleep,
            );
            if let Some(duration) = settled {
                debug(format_args!(
                    "SMB clean disconnect settled in {} ms",
                    duration.as_millis()
                ));
            }
            if clean
                .as_ref()
                .err()
                .is_some_and(|error| matches!(error.raw_os_error(), Some(2401 | 2404)))
            {
                busy_started.get_or_insert(started);
            }
            let current = clean_refusal(clean, || server.open_paths());
            if refusal.is_none() {
                refusal = current;
            }
        }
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
    if let Some(reason) = refusal {
        if let Some(started) = busy_started {
            debug(format_args!(
                "SMB busy refusal after {} ms",
                started.elapsed().as_millis()
            ));
        }
        return Err(error(
            io::Error::other(format!("{}{reason}", crate::overlay::launch::NOT_RECORDED)),
            child_started,
            false,
            result.ok(),
        ));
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn ipv6_names_cover_all_padding_combinations() {
        let names: HashSet<_> = (0..=u16::MAX).map(ipv6_name).collect();
        assert_eq!(names.len(), 65_536);
        assert!(names.contains("0-0-0-0-0-0-0-1.ipv6-literal.net"));
        assert!(names.contains("0000-0000-0000-0000-0000-0000-0000-0001.ipv6-literal.net"));
    }

    #[test]
    fn name_collisions_do_not_repeat_an_attempt() {
        let mut used = Vec::new();
        let first = unique_name(u16::MAX, &mut used);
        let second = unique_name(u16::MAX, &mut used);
        let third = unique_name(0, &mut used);
        assert_ne!(first, second);
        assert_ne!(second, third);
        assert_eq!(used, vec![u16::MAX, 0, 1]);
    }

    #[test]
    fn clean_disconnect_status_controls_proof_refusal() {
        assert!(clean_refusal(Ok(()), || panic!("paths not needed")).is_none());
        for code in [2401, 2404] {
            let reason = clean_refusal(Err(io::Error::from_raw_os_error(code)), || {
                vec!["source.txt".to_owned()]
            })
            .unwrap();
            assert_eq!(
                reason,
                format!(
                    "{}\0{}\0source.txt",
                    crate::overlay::launch::CHECKOUT_BUSY,
                    1
                )
            );
        }
        let reason = clean_refusal(Err(io::Error::from_raw_os_error(5)), || {
            panic!("paths not needed")
        })
        .unwrap();
        assert!(reason.starts_with("cannot determine whether the drive is still in use: "));
    }

    #[test]
    fn clean_disconnect_settles_only_busy_statuses() {
        use std::cell::Cell;
        use std::time::Duration;

        let clock = Cell::new(Duration::ZERO);
        let calls = Cell::new(0);
        let (result, waited) = settle_disconnect(
            || {
                calls.set(calls.get() + 1);
                Ok(())
            },
            || clock.get(),
            |duration| clock.set(clock.get() + duration),
        );
        assert!(result.is_ok());
        assert_eq!(waited, None);
        assert_eq!(calls.get(), 1);
        assert_eq!(clock.get(), Duration::ZERO);

        for busy in [2401, 2404] {
            clock.set(Duration::ZERO);
            calls.set(0);
            let (result, waited) = settle_disconnect(
                || {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 {
                        Err(io::Error::from_raw_os_error(busy))
                    } else {
                        Ok(())
                    }
                },
                || clock.get(),
                |duration| clock.set(clock.get() + duration),
            );
            assert!(result.is_ok());
            assert_eq!(waited, Some(Duration::from_millis(10)));
            assert_eq!(calls.get(), 2);

            clock.set(Duration::ZERO);
            let (result, waited) = settle_disconnect(
                || Err(io::Error::from_raw_os_error(busy)),
                || clock.get(),
                |duration| clock.set(clock.get() + duration),
            );
            assert_eq!(result.unwrap_err().raw_os_error(), Some(busy));
            assert_eq!(waited, None);
            assert_eq!(clock.get(), Duration::from_millis(250));
        }

        clock.set(Duration::ZERO);
        calls.set(0);
        let (result, waited) = settle_disconnect(
            || {
                calls.set(calls.get() + 1);
                if calls.get() == 1 {
                    Err(io::Error::from_raw_os_error(2401))
                } else {
                    assert!(clock.get() < Duration::from_millis(250));
                    clock.set(Duration::from_millis(300));
                    Ok(())
                }
            },
            || clock.get(),
            |duration| clock.set(clock.get() + duration),
        );
        assert!(result.is_ok());
        assert_eq!(waited, Some(Duration::from_millis(300)));
        assert_eq!(calls.get(), 2);

        clock.set(Duration::ZERO);
        calls.set(0);
        let (result, waited) = settle_disconnect(
            || {
                calls.set(calls.get() + 1);
                Err(io::Error::from_raw_os_error(if calls.get() == 1 {
                    2401
                } else {
                    5
                }))
            },
            || clock.get(),
            |duration| clock.set(clock.get() + duration),
        );
        assert_eq!(result.unwrap_err().raw_os_error(), Some(5));
        assert_eq!(waited, None);
        assert_eq!(clock.get(), Duration::from_millis(10));
    }

    #[test]
    fn ipv6_bind_failure_falls_back_to_ipv4() {
        let mut attempts = Vec::new();
        let (listener, ipv6) = loopback_listener(|address| {
            attempts.push(address);
            if address.is_ipv6() {
                Err(io::Error::from_raw_os_error(10047))
            } else {
                TcpListener::bind(address)
            }
        })
        .unwrap();
        assert!(!ipv6);
        assert_eq!(attempts.len(), 2);
        assert_eq!(listener.local_addr().unwrap().ip(), Ipv4Addr::LOCALHOST);
    }

    #[test]
    fn conflicts_are_limited_to_known_smb_name_errors() {
        for code in [1219, 67, -1067646965] {
            assert!(name_conflict(&io::Error::from_raw_os_error(code)));
        }
        assert!(!name_conflict(&io::Error::from_raw_os_error(5)));
    }
}

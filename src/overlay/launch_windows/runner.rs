use std::ffi::{c_void, OsStr, OsString};
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;

use super::{mapping, process, recovery, validate_roots};
use crate::overlay::launch::{LaunchError, LaunchSpec, StdioMode};
use crate::overlay::smb::{self, server::SmbServer};
use crate::overlay::{Bind, Host, Server};
use ring::rand::{SecureRandom, SystemRandom};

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
#[link(name = "shell32")]
extern "system" {
    fn IsUserAnAdmin() -> i32;
}
#[link(name = "kernel32")]
extern "system" {
    fn GetLogicalDrives() -> u32;
}

fn build_number() -> io::Result<u32> {
    let mut version: Version = unsafe { std::mem::zeroed() };
    version.size = std::mem::size_of::<Version>() as u32;
    if unsafe { RtlGetVersion(&mut version) } < 0 {
        return Err(io::Error::other("cannot determine Windows build"));
    }
    Ok(version.build)
}

fn setup_legacy_server() -> io::Result<()> {
    if unsafe { IsUserAnAdmin() } == 0 {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "Windows builds before 26100 require elevation to stop the Server service and use SMB port 445"));
    }
    let status = Command::new("sc.exe")
        .args(["config", "LanmanServer", "start=", "disabled"])
        .status()?;
    if !status.success() {
        return Err(io::Error::other(
            "could not disable the Server service for SMB port 445",
        ));
    }
    // A stopped service makes `net stop` exit nonzero; binding port 445 below is the
    // authoritative check that the port is available.
    let _ = Command::new("net.exe")
        .args(["stop", "LanmanServer", "/y"])
        .status()?;
    Ok(())
}

fn stream(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Inherit => Stdio::inherit(),
        StdioMode::Null => Stdio::null(),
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
/// WindowsHost; this function also sweeps defensively before changing any paths.
pub(crate) fn launch(spec: LaunchSpec, host: Arc<dyn Host>) -> Result<ExitStatus, LaunchError> {
    launch_inner(&spec, host)
}

fn launch_inner(spec: &LaunchSpec, host: Arc<dyn Host>) -> Result<ExitStatus, LaunchError> {
    let roots: Vec<PathBuf> = spec.roots.iter().map(|root| root.path.clone()).collect();
    sweep(&roots)
        .and_then(|()| validate_roots(&roots))
        .map_err(|e| error(e, false, false, None))?;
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
    let build = build_number().map_err(|e| error(e, false, false, None))?;
    if build < 26100 {
        setup_legacy_server().map_err(|e| error(e, false, false, None))?;
    }
    let mut random = [0u8; 3];
    SystemRandom::new().fill(&mut random).map_err(|_| {
        error(
            io::Error::other("could not generate SMB address"),
            false,
            false,
            None,
        )
    })?;
    let address = if build < 26100 {
        Ipv4Addr::LOCALHOST
    } else {
        Ipv4Addr::new(
            127,
            random[0].max(1),
            random[1].max(1),
            random[2].clamp(1, 254),
        )
    };
    let bind = SocketAddr::from((address, if build < 26100 { 445 } else { 0 }));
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
    guard_command
        .arg("__overlay_windows_guard")
        .args(&roots)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0100_0000);
    let mut guard = guard_command
        .spawn()
        .map_err(|e| error(e, false, false, None))?;
    let setup = (|| -> io::Result<()> {
        for (index, root) in roots.iter().enumerate() {
            if guard.try_wait()?.is_some() {
                return Err(io::Error::other("overlay watchdog failed to start"));
            }
            let remote = format!("\\\\{}\\{}", address, smb::share_name(index as u32));
            let bind_link = build >= 26100;
            recovery::mark(root, &drives[index], &remote, bind_link)?;
            recovery::move_aside(root)?;
            mapping::connect(
                OsStr::new(&drives[index]),
                OsStr::new(&remote),
                port,
                &server.endpoint().secret,
            )?;
            recovery::link(root, OsStr::new(&format!("{}\\", drives[index])), bind_link)?;
        }
        Ok(())
    })();
    let mut child_started = false;
    let result = match setup {
        Err(e) => Err(e),
        Ok(()) => {
            let mut command = Command::new(&spec.argv[0]);
            command
                .args(&spec.argv[1..])
                .current_dir(&spec.cwd)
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
    drop(guard.stdin.take());
    let guard_result = guard.wait();
    let mut teardown = match guard_result {
        Ok(status) if status.success() => Ok(()),
        _ => roots
            .iter()
            .rev()
            .try_for_each(|root| recovery::restore(root, true)),
    };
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

/// Watch the inherited pipe. EOF means the parent exited or completed its command.
pub(crate) fn guard_main(args: &[OsString]) -> i32 {
    let mut input = Vec::new();
    if io::stdin().read_to_end(&mut input).is_err() {
        return 1;
    }
    let roots: Vec<PathBuf> = args.iter().map(PathBuf::from).collect();
    for root in roots.iter().rev() {
        if recovery::restore(root, true).is_err() {
            return 1;
        }
    }
    0
}

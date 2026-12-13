//! Linux overlay launcher. The helper owns a private mount and PID namespace.

use std::ffi::{CString, OsString};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::launch::{
    check_mounts, mount_check_result, LaunchError, LaunchSpec, Launcher, StdioMode,
    MOUNT_CHECK_LIMIT,
};
use super::Running;

pub struct LinuxLauncher;

#[derive(Serialize, Deserialize)]
struct Request {
    argv: Vec<Vec<u8>>,
    env: Vec<(Vec<u8>, Vec<u8>)>,
    cwd: Vec<u8>,
    roots: Vec<(Vec<u8>, u32)>,
    port: u16,
    secret: String,
    fuse: bool,
    userns: bool,
    /// The checkout is writable without the overlay, so the overlay must let a command write it.
    probe_writes: bool,
    probe_nonce: Option<String>,
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
    forward_fds: Vec<i32>,
    stdin_null: bool,
    stdout_null: bool,
    stderr_null: bool,
}

fn failure(error: impl Into<io::Error>, started: bool, teardown: bool) -> LaunchError {
    LaunchError {
        source: error.into(),
        child_started: started,
        teardown_failed: teardown,
        status: None,
    }
}

fn stage_error(stage: &str, error: io::Error) -> io::Error {
    io::Error::new(error.kind(), format!("{stage}: {error}"))
}

fn no_new_privs() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("NoNewPrivs:")
                    .map(|value| value.trim() == "1")
            })
        })
        .unwrap_or(false)
}

fn userns_error(stage: &str, error: io::Error) -> io::Error {
    if matches!(error.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
        let apparmor =
            std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
                .is_ok_and(|value| value.trim() == "1");
        let detail = if apparmor {
            "unprivileged user namespaces are restricted; kernel.apparmor_restrict_unprivileged_userns=1"
        } else {
            "unprivileged user namespaces are restricted"
        };
        io::Error::new(error.kind(), format!("{detail}: {stage}: {error}"))
    } else {
        stage_error(stage, error)
    }
}

fn request(spec: &LaunchSpec, server: Option<&dyn Running>) -> io::Result<Request> {
    let (port, secret) = match server {
        Some(server) => (
            server
                .endpoint()
                .port
                .ok_or_else(|| io::Error::other("NFS server has no TCP port"))?,
            server.endpoint().secret.clone(),
        ),
        None => (0, String::new()),
    };
    if spec.argv.is_empty() || spec.roots.is_empty() || !spec.cwd.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command, observed roots and an absolute working directory are required",
        ));
    }
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut groups = vec![0; count as usize];
    if count > 0 && unsafe { libc::getgroups(count, groups.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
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
            .map(|r| (r.path.as_os_str().as_bytes().to_vec(), r.export))
            .collect(),
        port,
        secret,
        fuse: server.is_none(),
        userns: false,
        probe_writes: spec.roots.first().is_some_and(|root| {
            let Ok(path) = std::ffi::CString::new(root.path.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: `path` is a valid NUL-terminated string.
            unsafe {
                libc::faccessat(
                    libc::AT_FDCWD,
                    path.as_ptr(),
                    libc::W_OK | libc::X_OK,
                    libc::AT_EACCESS,
                ) == 0
            }
        }),
        probe_nonce: None,
        uid: unsafe { libc::getuid() },
        gid: unsafe { libc::getgid() },
        groups,
        forward_fds: Vec::new(),
        stdin_null: matches!(spec.stdin, StdioMode::Null),
        stdout_null: matches!(spec.stdout, StdioMode::Null),
        stderr_null: matches!(spec.stderr, StdioMode::Null),
    })
}

struct SocketDirectory(PathBuf);
impl Drop for SocketDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("control"));
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn write_control_line(control: &mut UnixStream, line: &str) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(line.len() + 1);
    bytes.extend_from_slice(line.as_bytes());
    bytes.push(b'\n');
    control.write_all(&bytes)
}

fn read_control_line(stream: &mut UnixStream) -> io::Result<String> {
    let mut bytes = Vec::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            return String::from_utf8(bytes)
                .map_err(|_| io::Error::other("invalid helper response"));
        }
        if bytes.len() == 4096 {
            return Err(io::Error::other("helper response is too long"));
        }
        bytes.push(byte[0]);
    }
}

impl Launcher for LinuxLauncher {
    fn launch(
        &self,
        spec: &LaunchSpec,
        server: &mut dyn Running,
    ) -> Result<ExitStatus, LaunchError> {
        let req = request(spec, Some(server)).map_err(|e| failure(e, false, false))?;
        launch_request(req, None)
    }
}

pub(crate) fn launch_fuse(
    spec: &LaunchSpec,
    host: Arc<dyn super::Host>,
) -> Result<ExitStatus, LaunchError> {
    let req = request(spec, None).map_err(|e| failure(e, false, false))?;
    launch_request(req, Some(host))
}

pub(crate) fn launch_fuse_userns(
    spec: &LaunchSpec,
    host: Arc<dyn super::Host>,
) -> Result<ExitStatus, LaunchError> {
    let mut req = request(spec, None).map_err(|e| failure(e, false, false))?;
    req.userns = true;
    launch_request(req, Some(host))
}

fn uses_sudo(userns: bool, euid: u32) -> bool {
    !userns && euid != 0
}

fn launch_request(
    mut req: Request,
    host: Option<Arc<dyn super::Host>>,
) -> Result<ExitStatus, LaunchError> {
    if uses_sudo(req.userns, unsafe { libc::geteuid() }) {
        let snapshot =
            super::launch::startup_descriptors().map_err(|error| failure(error, false, false))?;
        if snapshot.count > 1024 {
            return Err(failure(
                io::Error::other(format!(
                    "{} inherited descriptors exceed the sudo forwarding limit of 1024",
                    snapshot.count
                )),
                false,
                false,
            ));
        }
        req.forward_fds = snapshot.entries.iter().map(|entry| entry.target).collect();
    }
    let rng = ring::rand::SystemRandom::new();
    let mut random = [0u8; 16];
    ring::rand::SecureRandom::fill(&rng, &mut random)
        .map_err(|_| failure(io::Error::other("random source unavailable"), false, false))?;
    let name: String = random.iter().map(|b| format!("{b:02x}")).collect();
    if req.userns && req.probe_writes && req.probe_nonce.is_none() {
        let mut probe_random = [0u8; 16];
        ring::rand::SecureRandom::fill(&rng, &mut probe_random)
            .map_err(|_| failure(io::Error::other("random source unavailable"), false, false))?;
        req.probe_nonce = Some(probe_random.iter().map(|b| format!("{b:02x}")).collect());
    }
    let stop_gate = super::stop::current();
    struct AttemptGuard<'a>(&'a Option<std::sync::Arc<super::stop::StopGate>>, bool);
    impl Drop for AttemptGuard<'_> {
        fn drop(&mut self) {
            if !self.1 {
                if let Some(gate) = self.0 {
                    gate.abort_attempt();
                }
            }
        }
    }
    if let Some(gate) = &stop_gate {
        gate.begin_attempt(req.probe_nonce.clone());
    }
    let mut attempt_guard = AttemptGuard(&stop_gate, false);
    let temporary = std::env::temp_dir();
    let dir = SocketDirectory(super::launch::socket_directory(
        Some(&temporary),
        &format!("stoop-linux-{name}"),
        "control",
        super::launch::unix_socket_path_limit(),
    ));
    std::fs::create_dir(&dir.0).map_err(|e| failure(e, false, false))?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| failure(e, false, false))?;
    let listener =
        UnixListener::bind(dir.0.join("control")).map_err(|e| failure(e, false, false))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| failure(e, false, false))?;
    let exe = std::env::current_exe().map_err(|e| failure(e, false, false))?;
    // sudo resets the environment, so a test helper's control path travels as an argument of env.
    #[cfg(test)]
    let helper_env = format!(
        "STOOP_LINUX_HELPER_PATH={}",
        dir.0.join("control").display()
    );
    let use_sudo = uses_sudo(req.userns, unsafe { libc::geteuid() });
    let mut command = if use_sudo {
        let mut c = Command::new("sudo");
        c.arg("-n");
        #[cfg(test)]
        c.arg("env").arg(helper_env);
        #[cfg(all(feature = "fault-injection", not(test)))]
        {
            // sudo resets the environment, so pass fault switches through env to the helper.
            let init_fault = std::env::var_os("STOOP_TEST_INIT_FAIL_BEFORE_START").is_some();
            let nfs_setup_fault = std::env::var_os("STOOP_TEST_NFS_SETUP_FAIL").is_some();
            if init_fault || nfs_setup_fault {
                c.arg("env");
            }
            if init_fault {
                c.arg("STOOP_TEST_INIT_FAIL_BEFORE_START=1");
            }
            if nfs_setup_fault {
                c.arg("STOOP_TEST_NFS_SETUP_FAIL=1");
            }
        }
        c.arg(&exe);
        c
    } else {
        Command::new(&exe)
    };
    #[cfg(test)]
    command
        .args([
            "--exact",
            "overlay::launch_linux::tests::helper_entry",
            "--nocapture",
        ])
        .env("STOOP_LINUX_HELPER_PATH", dir.0.join("control"));
    #[cfg(not(test))]
    command.arg("__sandbox").arg(dir.0.join("control"));
    let mut helper = command.spawn().map_err(|error| {
        let error = if use_sudo {
            io::Error::new(error.kind(), format!("sudo cannot be used: {error}"))
        } else {
            error
        };
        failure(error, false, false)
    })?;
    crate::overlay::host_unix::raise_descriptor_limit();
    let stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = helper.try_wait().map_err(|e| failure(e, false, false))? {
                    return Err(failure(
                        io::Error::other(if use_sudo {
                            let flag = if no_new_privs() {
                                " (no_new_privs is set)"
                            } else {
                                ""
                            };
                            format!("sudo cannot be used{flag}: {status}")
                        } else if req.fuse {
                            format!("FUSE helper exited before setup: {status}")
                        } else {
                            format!("NFS helper exited before setup: {status}")
                        }),
                        false,
                        false,
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(failure(e, false, false));
            }
        }
    };
    let mut stream = stream;
    let bytes = serde_json::to_vec(&req).map_err(|e| failure(io::Error::other(e), false, false))?;
    stream
        .write_all(&(bytes.len() as u64).to_be_bytes())
        .and_then(|()| stream.write_all(&bytes))
        .map_err(|e| failure(e, false, false))?;
    if !req.forward_fds.is_empty() {
        let snapshot =
            super::launch::startup_descriptors().map_err(|error| failure(error, false, false))?;
        for chunk in snapshot.entries.chunks(super::fdpass::FD_CHUNK_MAX) {
            let descriptors: Vec<_> = chunk
                .iter()
                .map(|entry| (entry.target, entry.source.as_raw_fd()))
                .collect();
            if let Err(error) = super::fdpass::send_fd_chunk(&stream, &descriptors) {
                drop(stream);
                let _ = helper.wait();
                return Err(failure(error, false, false));
            }
        }
    }
    let fuse_server = if let Some(host) = host {
        use super::{Bind, Server};
        use std::os::fd::AsRawFd;

        let setup = (|| -> io::Result<Box<dyn Running>> {
            stream.set_read_timeout(Some(Duration::from_secs(15)))?;
            let line = read_control_line(&mut stream)?;
            if let Some(error) = line
                .strip_prefix("error ")
                .or_else(|| line.strip_prefix("no_mount "))
            {
                return Err(io::Error::other(error.to_owned()));
            }
            if line != format!("fds {}", req.roots.len()) {
                return Err(io::Error::other(format!(
                    "unexpected FUSE helper response: {line}"
                )));
            }
            let devices = (0..req.roots.len())
                .map(|_| super::fdpass::receive_fd(&stream))
                .collect::<io::Result<Vec<_>>>()?;
            let bind = Bind::Fuse {
                devices: devices.iter().map(AsRawFd::as_raw_fd).collect(),
                // A user namespace maps only the mounter's own group.
                mapped_gid: req.userns.then_some(req.gid),
            };
            let server = super::fuse::FuseServer::start(host, bind)?;
            drop(devices);
            stream.set_read_timeout(None)?;
            stream.write_all(b"R")?;
            Ok(server)
        })();
        match setup {
            Ok(server) => {
                if std::env::var_os("STOOP_DEBUG").is_some() {
                    let tier = if req.userns {
                        "fuse-userns"
                    } else {
                        "fuse-sudo"
                    };
                    eprintln!("stoop: overlay frontend=fuse tier={tier}");
                }
                Some(server)
            }
            Err(error) => {
                drop(stream);
                let _ = helper.kill();
                let _ = helper.wait();
                return Err(failure(error, false, false));
            }
        }
    } else {
        None
    };
    drive_launch_control(
        stream,
        req.fuse,
        fuse_server,
        &stop_gate,
        &mut attempt_guard.1,
        || helper.wait(),
    )
}

fn drive_launch_control(
    stream: UnixStream,
    fuse: bool,
    mut fuse_server: Option<Box<dyn Running>>,
    stop_gate: &Option<Arc<super::stop::StopGate>>,
    attempt_settled: &mut bool,
    wait_helper: impl FnOnce() -> io::Result<ExitStatus>,
) -> Result<ExitStatus, LaunchError> {
    // After `starting`, the command may run even if the helper dies before it can
    // report `started`. Only an explicit `not_started` permits a plain retry.
    let mut started = false;
    let mut server_error = None;
    let mut reader = BufReader::new(stream);
    let mut saw_status_line = false;
    let mut status = None;
    let mut clean = false;
    let mut first_error: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(e) if clean && e.kind() == io::ErrorKind::ConnectionReset => 0,
            Err(e) => {
                let mut error = failure(e, started, true);
                error.status = status.map(ExitStatus::from_raw);
                return Err(error);
            }
        };
        if n == 0 {
            break;
        }
        let line = line.trim_end();
        if line == "starting" || line == "started" {
            if !started {
                started = true;
                if let Some(gate) = stop_gate {
                    match reader.get_ref().try_clone() {
                        Ok(stopper) => gate.mark_started(stopper),
                        Err(_) => gate.mark_ineligible(),
                    }
                }
            }
        } else if let Some(message) = line.strip_prefix("not_started ") {
            started = false;
            if let Some(gate) = stop_gate {
                gate.mark_exited();
            }
            first_error = Some(format!("{}{message}", super::launch::COMMAND_START_FAILED));
        } else if let Some(raw) = line.strip_prefix("status ") {
            saw_status_line = true;
            status = raw.parse::<i32>().ok();
            if let Some(gate) = stop_gate {
                gate.mark_exited();
            }
        } else if line == "stopped" {
            if let Some(gate) = stop_gate {
                gate.mark_stopped();
            }
        } else if line == "killed" {
            if let Some(gate) = stop_gate {
                gate.mark_kill_confirmed();
            }
        } else if line == "finished" && fuse {
            if let Some(gate) = stop_gate {
                gate.mark_finished();
            }
            if let Some(mut server) = fuse_server.take() {
                server_error = server.shutdown().err();
            }
            reader.get_mut().write_all(b"S").map_err(|error| {
                let mut result = failure(error, started, true);
                result.status = status.map(ExitStatus::from_raw);
                result
            })?;
        } else if line == "clean" {
            clean = true;
            if let Some(gate) = stop_gate {
                gate.mark_finished();
            }
        } else if let Some(message) = line.strip_prefix("no_mount ") {
            // The helper can close with unconsumed SCM messages, which resets the
            // socket after this acknowledgement. Do not read past the acknowledgement.
            let helper_status = wait_helper().map_err(|error| failure(error, started, true))?;
            return Err(failure(
                io::Error::other(message.to_owned()),
                started,
                started || !helper_status.success(),
            ));
        } else if let Some(message) = line.strip_prefix("error ") {
            if let Some(gate) = stop_gate {
                gate.abort_on_error(started);
            }
            // Release an unanswered FUSE request before waiting for init to exit. Errors only
            // arrive before the command starts, so the server is always closed here.
            if let Some(mut server) = fuse_server.take() {
                server_error = server.shutdown().err();
            }
            // The helper still finishes its teardown, including its S handshake.
            first_error.get_or_insert_with(|| message.to_owned());
        }
    }
    let helper_status = wait_helper().map_err(|e| {
        let mut error = failure(e, started, true);
        error.status = status.map(ExitStatus::from_raw);
        error
    })?;
    let confirmed = clean && helper_status.success();
    if let Some(message) = first_error {
        *attempt_settled = true;
        if let Some(gate) = stop_gate {
            if server_error.is_some() {
                gate.mark_ineligible();
            }
            gate.finish_attempt(saw_status_line, true, confirmed);
        }
        let teardown_failed = !confirmed || server_error.is_some();
        let mut error = failure(io::Error::other(message), started, teardown_failed);
        error.status = status.map(ExitStatus::from_raw);
        return Err(error);
    }
    if !confirmed {
        *attempt_settled = true;
        if let Some(gate) = stop_gate {
            gate.finish_attempt(saw_status_line, true, false);
        }
        let mut error = failure(
            io::Error::other("helper did not confirm teardown"),
            started,
            true,
        );
        error.status = status.map(ExitStatus::from_raw);
        return Err(error);
    }
    if let Some(error) = server_error {
        *attempt_settled = true;
        if let Some(gate) = stop_gate {
            gate.mark_ineligible();
            gate.finish_attempt(saw_status_line, true, confirmed);
        }
        let mut result = failure(error, started, true);
        result.status = status.map(ExitStatus::from_raw);
        return Err(result);
    }
    *attempt_settled = true;
    if let Some(raw) = status {
        if let Some(gate) = stop_gate {
            gate.finish_attempt(true, false, true);
        }
        return Ok(ExitStatus::from_raw(raw));
    }
    if saw_status_line {
        if let Some(gate) = stop_gate {
            gate.finish_attempt(true, true, true);
        }
        return Err(failure(
            io::Error::other("invalid helper exit status"),
            started,
            true,
        ));
    }
    if stop_gate
        .as_ref()
        .is_some_and(|gate| gate.finish_attempt(false, false, true))
    {
        return Ok(ExitStatus::from_raw(libc::SIGKILL));
    }
    Err(failure(
        io::Error::other("helper died while starting or running the command"),
        started,
        true,
    ))
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    CString::new(bytes).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))
}

fn mount_fs(
    source: &str,
    target: &[u8],
    kind: &str,
    flags: libc::c_ulong,
    options: &str,
) -> io::Result<()> {
    let source = cstring(source.as_bytes())?;
    let target = cstring(target)?;
    let kind = cstring(kind.as_bytes())?;
    let options = cstring(options.as_bytes())?;
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            options.as_ptr().cast(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn identity_map(id: u32) -> String {
    format!("{id} {id} 1\n")
}

fn setup_userns(req: &Request) -> io::Result<()> {
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        return Err(userns_error(
            "unshare user namespace",
            io::Error::last_os_error(),
        ));
    }
    std::fs::write("/proc/self/uid_map", identity_map(req.uid))
        .map_err(|error| userns_error("uid_map", error))?;
    std::fs::write("/proc/self/setgroups", "deny")
        .map_err(|error| stage_error("deny setgroups", error))?;
    std::fs::write("/proc/self/gid_map", identity_map(req.gid))
        .map_err(|error| stage_error("gid_map", error))?;
    Ok(())
}

/// Matches the names the write probe creates. The recorder ignores them.
pub(crate) const WRITE_PROBE_PATTERN: &str = ".stoop-write-probe-*";

/// Creates, writes, renames and removes a file under `root`, as a command would.
#[cfg(test)]
fn write_probe(root: &std::path::Path) -> io::Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos())
        .unwrap_or_default();
    write_probe_with_nonce(root, &format!("{nonce:x}"))
}

fn write_probe_with_nonce(root: &std::path::Path, nonce: &str) -> io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let first = root.join(format!(".stoop-write-probe-{nonce}"));
    let second = root.join(format!(".stoop-write-probe-{nonce}-r"));
    let result = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&first)?;
        file.write_all(b"x")?;
        drop(file);
        std::fs::rename(&first, &second)?;
        std::fs::remove_file(&second)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&first);
        let _ = std::fs::remove_file(&second);
    }
    result
}

#[cfg(test)]
mod write_probe_tests {
    use super::write_probe;

    fn scratch(name: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("stoop-write-probe-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn the_probe_leaves_nothing_behind_in_a_writable_directory() {
        let root = scratch("writable");
        write_probe(&root).unwrap();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn the_probe_fails_where_the_directory_refuses_writes() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("readonly");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555)).unwrap();
        // The superuser writes anywhere, so a refusal cannot be shown to it.
        if unsafe { libc::geteuid() } != 0 {
            assert!(write_probe(&root).is_err());
        }
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        std::fs::remove_dir_all(root).unwrap();
    }
}

fn fuse_mount_options(device: i32, uid: u32, gid: u32, userns: bool) -> String {
    let allow_other = if userns { "" } else { ",allow_other" };
    format!(
        "fd={device},rootmode=40000,user_id={uid},group_id={gid}{allow_other},default_permissions,max_read=1048576"
    )
}

fn setup(req: &Request) -> io::Result<Vec<std::fs::File>> {
    #[cfg(feature = "fault-injection")]
    if !req.fuse && std::env::var_os("STOOP_TEST_NFS_SETUP_FAIL").is_some() {
        return Err(io::Error::other("injected NFS setup failure"));
    }
    if req.userns {
        setup_userns(req)?;
    }
    if unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID) } != 0 {
        return Err(stage_error(
            "unshare mount and PID namespaces",
            io::Error::last_os_error(),
        ));
    }
    mount_fs("none", b"/", "", libc::MS_REC | libc::MS_PRIVATE, "")
        .map_err(|error| stage_error("make mounts private", error))?;
    if req.fuse {
        use std::os::fd::AsRawFd;
        let mut devices = Vec::with_capacity(req.roots.len());
        for (root, _) in &req.roots {
            let device = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/fuse")
                .map_err(|error| stage_error("open /dev/fuse", error))?;
            let options = fuse_mount_options(device.as_raw_fd(), req.uid, req.gid, req.userns);
            mount_fs(
                "stoop",
                root,
                "fuse.stoop",
                libc::MS_NOSUID | libc::MS_NODEV,
                &options,
            )
            .map_err(|error| stage_error("mount FUSE", error))?;
            devices.push(device);
        }
        return Ok(devices);
    }
    for (root, export) in &req.roots {
        let source = format!("127.0.0.1:{}/{export}", req.secret);
        let options = format!("vers=3,proto=tcp,port={0},mountport={0},mountproto=tcp,addr=127.0.0.1,nolock,nordirplus,soft,timeo=600,retrans=2", req.port);
        if mount_fs(
            &source,
            root,
            "nfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            &options,
        )
        .is_err()
        {
            let status = Command::new("mount")
                .args([
                    "-t",
                    "nfs",
                    "-o",
                    &format!("{options},nosuid,nodev"),
                    &source,
                ])
                .arg(OsString::from_vec(root.clone()))
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!("NFS mount failed: {status}")));
            }
            if req.env.iter().any(|(key, _)| key == b"STOOP_DEBUG") {
                eprintln!("stoop: mounted NFS with mount helper");
            }
        } else if req.env.iter().any(|(key, _)| key == b"STOOP_DEBUG") {
            eprintln!("stoop: mounted NFS with mount(2)");
        }
    }
    Ok(Vec::new())
}

fn init(req: &Request, control: &mut UnixStream, parent_life: UnixStream) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) } != 0 {
        return Err(io::Error::last_os_error());
    }
    parent_life.set_nonblocking(true)?;
    let mut byte = [0u8; 1];
    match (&parent_life).read(&mut byte) {
        Ok(0) => return Err(io::Error::other("helper died before init was armed")),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
        Ok(_) => return Err(io::Error::other("unexpected helper lifetime data")),
    }
    drop(parent_life);
    #[cfg(feature = "fault-injection")]
    {
        // Fault injection for the review probe: the first process of the namespace fails
        // before it reports started, as a refused proc mount does.
        if std::env::var_os("STOOP_TEST_INIT_FAIL_BEFORE_START").is_some() {
            return Err(stage_error(
                "mount proc",
                io::Error::from_raw_os_error(libc::EPERM),
            ));
        }
    }
    mount_fs(
        "proc",
        b"/proc",
        "proc",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    )
    .map_err(|error| stage_error("mount proc", error))?;
    // The check answers from the command's own mount namespace, before anything starts. A
    // mount whose server never answers stops the tier here, so the command cannot hang on it.
    let roots: Vec<PathBuf> = req
        .roots
        .iter()
        .map(|(root, _)| PathBuf::from(OsString::from_vec(root.clone())))
        .collect();
    let elapsed = mount_check_result(check_mounts(roots.clone(), MOUNT_CHECK_LIMIT))?;
    // A user namespace mount can serve every read and still refuse every write, so a command
    // that works without the overlay fails inside it. Find out before it starts, and let the
    // next tier or the tracer take the run. Where the checkout is not writable without the
    // overlay, a refused write is the right answer and nothing is probed.
    if req.userns && req.probe_writes {
        if let Some(root) = roots.first() {
            let nonce = req.probe_nonce.as_deref().ok_or_else(|| {
                stage_error("write probe", io::Error::other("missing probe nonce"))
            })?;
            write_probe_with_nonce(root, nonce)
                .map_err(|error| stage_error("write probe", error))?;
        }
    }
    if req.env.iter().any(|(key, _)| key == b"STOOP_DEBUG") {
        eprintln!(
            "stoop: mount check answered in {:.2} ms",
            elapsed.as_secs_f64() * 1000.0
        );
    }
    let mut child = Command::new(OsString::from_vec(req.argv[0].clone()));
    child.args(req.argv[1..].iter().cloned().map(OsString::from_vec));
    child.env_clear();
    for (key, value) in &req.env {
        child.env(
            OsString::from_vec(key.clone()),
            OsString::from_vec(value.clone()),
        );
    }
    child.current_dir(OsString::from_vec(req.cwd.clone()));
    if req.stdin_null {
        child.stdin(Stdio::null());
    }
    if req.stdout_null {
        child.stdout(Stdio::null());
    }
    if req.stderr_null {
        child.stderr(Stdio::null());
    }
    let uid = req.uid;
    let gid = req.gid;
    let groups = req.groups.clone();
    let userns = req.userns;
    let forwarded = req.forward_fds.clone();
    unsafe {
        child.pre_exec(move || {
            for fd in &forwarded {
                let flags = libc::fcntl(*fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(*fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            if !userns && libc::setgroups(groups.len(), groups.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    write_control_line(control, "starting")?;
    let child = match child.spawn() {
        Ok(child) => child,
        Err(error) => {
            write_control_line(control, &format!("not_started {error}"))?;
            return Ok(());
        }
    };
    #[cfg(feature = "fault-injection")]
    if let Some((_, path)) = req
        .env
        .iter()
        .find(|(key, _)| key == b"STOOP_TEST_KILL_HELPER_AFTER_SPAWN")
    {
        let path = PathBuf::from(OsString::from_vec(path.clone()));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !path.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        eprintln!("stoop: test fault exiting namespace init after spawn");
        unsafe { libc::_exit(99) };
    }
    write_control_line(control, "started")?;
    // This process is pid 1 of its PID namespace, so every process whose parent exits is
    // adopted here. Nothing else would ever wait for them: a killed orphan would stay a zombie,
    // and kill(pid, 0) would keep answering for it. Reap whatever exits, and finish with the
    // command, whose status is the one reported.
    let command = child.id() as libc::pid_t;
    let raw = loop {
        let mut raw: libc::c_int = 0;
        let reaped = unsafe { libc::waitpid(-1, &mut raw, 0) };
        if reaped == command {
            break raw;
        }
        if reaped < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
    };
    write_control_line(control, &format!("status {raw}"))?;
    Ok(())
}

/// Move a helper-owned descriptor above every caller target before installing them.
fn duplicate_above(fd: i32, minimum: i32) -> io::Result<OwnedFd> {
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, minimum) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

/// Receive the whole descriptor set before installing any target or mounting.
fn install_forwarded_descriptors(control: &mut UnixStream, numbers: &[i32]) -> io::Result<()> {
    if numbers.is_empty() {
        return Ok(());
    }
    let targets: std::collections::HashSet<i32> = numbers.iter().copied().collect();
    if numbers.len() > 1024 || targets.len() != numbers.len() || numbers.iter().any(|fd| *fd < 3) {
        return Err(io::Error::other(format!(
            "invalid inherited descriptor count {}",
            numbers.len()
        )));
    }
    let highest = *numbers.iter().max().unwrap();
    let minimum = highest.checked_add(1).ok_or_else(|| {
        io::Error::other(format!(
            "cannot relocate helper descriptors above {highest}"
        ))
    })?;
    // Before setup, this process owns only the control socket above the standard
    // streams. Refuse rather than overwrite an unknown descriptor.
    let open: Vec<i32> = std::fs::read_dir("/proc/self/fd")?
        .map(|entry| {
            let name = entry?.file_name();
            name.to_str()
                .and_then(|name| name.parse().ok())
                .ok_or_else(|| io::Error::other("invalid helper descriptor entry"))
        })
        .collect::<io::Result<_>>()?;
    for fd in open {
        if fd > 2 && fd != control.as_raw_fd() && unsafe { libc::fcntl(fd, libc::F_GETFD) } >= 0 {
            return Err(io::Error::other(format!(
                "unexpected helper descriptor {fd}"
            )));
        }
    }
    let relocated_control = duplicate_above(control.as_raw_fd(), minimum).map_err(|error| {
        io::Error::other(format!(
            "cannot relocate control descriptor above {highest}: {error}"
        ))
    })?;
    *control = UnixStream::from(relocated_control);
    let mut received = Vec::with_capacity(numbers.len());
    while received.len() < numbers.len() {
        let chunk = super::fdpass::receive_fd_chunk(control)?;
        if chunk.len() > numbers.len() - received.len() {
            return Err(io::Error::other("too many forwarded descriptors"));
        }
        for (target, fd) in chunk {
            if numbers[received.len()] != target {
                return Err(io::Error::other(format!(
                    "unexpected forwarded descriptor {target}"
                )));
            }
            let safe = duplicate_above(fd.as_raw_fd(), minimum).map_err(|error| {
                io::Error::other(format!("cannot relocate descriptor {target}: {error}"))
            })?;
            received.push((target, safe));
        }
    }
    for (target, fd) in received {
        if unsafe { libc::dup3(fd.as_raw_fd(), target, libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::other(format!(
                "cannot install descriptor {target}: {}",
                io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

/// Installs the descriptors the launcher forwarded. A fault build fails it when the request asks.
fn receive_forwarded_descriptors(control: &mut UnixStream, req: &Request) -> io::Result<()> {
    #[cfg(feature = "fault-injection")]
    if !req.forward_fds.is_empty()
        && req
            .env
            .iter()
            .any(|(key, _)| key == b"STOOP_TEST_FD_RECEIVE_FAIL")
    {
        eprintln!("stoop: test fault injected inherited descriptor receive failure");
        return Err(io::Error::other(
            "injected inherited descriptor receive failure",
        ));
    }
    install_forwarded_descriptors(control, &req.forward_fds)
}

fn helper(control: &mut UnixStream) -> io::Result<()> {
    let mut length = [0u8; 8];
    control.read_exact(&mut length)?;
    let size = u64::from_be_bytes(length);
    if size > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "launcher request too large",
        ));
    }
    let mut bytes = vec![0; size as usize];
    control.read_exact(&mut bytes)?;
    let req: Request = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if let Err(error) = receive_forwarded_descriptors(control, &req) {
        // No mounts or command have been created at this point.
        write_control_line(control, &format!("no_mount {error}"))?;
        return Ok(());
    }
    let devices = match setup(&req) {
        Ok(devices) => devices,
        Err(error) => {
            // A failed unshare creates no mount. Any later mounts exist only in the
            // helper's private namespace and disappear when the helper exits.
            write_control_line(control, &format!("no_mount {error}"))?;
            return Ok(());
        }
    };
    if req.fuse {
        use std::os::fd::AsRawFd;
        write_control_line(control, &format!("fds {}", devices.len()))?;
        for device in &devices {
            super::fdpass::send_fd(control, device.as_raw_fd())?;
        }
        drop(devices);
        let mut response = [0];
        control.read_exact(&mut response)?;
        if response != *b"R" {
            return Err(io::Error::other("FUSE observer did not start"));
        }
    }
    let (parent_life, child_life) = UnixStream::pair()?;
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        drop(parent_life);
        let result = init(&req, control, child_life);
        if let Err(e) = &result {
            let _ = write_control_line(control, &format!("error {e}"));
        }
        unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
    }
    drop(child_life);
    let _parent_life = parent_life;
    wait_child_or_stop(pid, control)?;
    if req.fuse {
        write_control_line(control, "finished")?;
        wait_fuse_stop_ack(control)?;
    }
    let mut paths = Vec::with_capacity(req.roots.len());
    for (root, _) in req.roots.iter().rev() {
        paths.push(cstring(root)?);
    }
    unmount_all(&paths, UNMOUNT_BUSY_BUDGET, UNMOUNT_BUSY_STEP, |path| {
        if unsafe { libc::umount2(path.as_ptr(), libc::MNT_FORCE) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    })?;
    drain_stop_bytes(control)?;
    write_control_line(control, "clean")?;
    Ok(())
}

fn waitpid_reap(pid: libc::pid_t, status: &mut libc::c_int) -> io::Result<()> {
    loop {
        let rc = unsafe { libc::waitpid(pid, status, 0) };
        if rc == pid {
            return Ok(());
        }
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
    }
}

fn stop_child_and_confirm_kill(pid: libc::pid_t, control: &mut UnixStream) -> io::Result<()> {
    let kill_ok = unsafe { libc::kill(pid, libc::SIGKILL) } == 0;
    // Announce `stopped` before blocking in `waitpid` so the parent unblocks any
    // FUSE request held in `StopGate` that would otherwise prevent `pid` exiting.
    let stopped = write_control_line(control, "stopped");
    let mut status = 0;
    waitpid_reap(pid, &mut status)?;
    stopped?;
    if kill_ok && libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL {
        write_control_line(control, "killed")?;
    }
    Ok(())
}

fn wait_child_or_stop(pid: libc::pid_t, control: &mut UnixStream) -> io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(control);
    let mut status = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid {
            return Ok(());
        }
        if rc < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN | libc::POLLHUP,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 100) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if poll.revents & libc::POLLIN != 0 {
            let mut byte = [0u8; 1];
            let n = unsafe { libc::recv(fd, byte.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) };
            if n == 1 {
                if byte[0] == b'K' {
                    return stop_child_and_confirm_kill(pid, control);
                }
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                let _ = waitpid_reap(pid, &mut status);
                return Err(io::Error::other(format!(
                    "unexpected helper control byte 0x{:02x}",
                    byte[0]
                )));
            }
            if n == 0 {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                waitpid_reap(pid, &mut status)?;
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::WouldBlock
                && error.kind() != io::ErrorKind::Interrupted
            {
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                waitpid_reap(pid, &mut status)?;
                return Ok(());
            }
        }
        if poll.revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            waitpid_reap(pid, &mut status)?;
            return Ok(());
        }
    }
}

fn wait_fuse_stop_ack(control: &mut UnixStream) -> io::Result<()> {
    loop {
        let mut response = [0u8; 1];
        control.read_exact(&mut response)?;
        match response[0] {
            b'K' => continue,
            b'S' => return Ok(()),
            _ => return Err(io::Error::other("FUSE observer did not stop")),
        }
    }
}

fn drain_stop_bytes(control: &UnixStream) -> io::Result<()> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(control);
    loop {
        let mut byte = [0u8; 1];
        let n = unsafe { libc::recv(fd, byte.as_mut_ptr().cast(), 1, libc::MSG_DONTWAIT) };
        if n == 1 {
            if byte[0] == b'K' {
                continue;
            }
            return Err(io::Error::other(format!(
                "unexpected helper control byte 0x{:02x}",
                byte[0]
            )));
        }
        if n == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock {
            return Ok(());
        }
        return Err(error);
    }
}

/// How long a root that answers EBUSY is retried. A hosted runner's provisioning daemon was
/// measured holding a file it opened through a root for 0.7 to 1.3 s after the command exited.
const UNMOUNT_BUSY_BUDGET: Duration = Duration::from_secs(5);
const UNMOUNT_BUSY_STEP: Duration = Duration::from_millis(50);

/// Unmounts every path, trying each one even after another failed. A root that answers EBUSY is
/// retried until `budget` has passed. Any other error, or a root still busy at the end, fails
/// the teardown and names the path and the error.
fn unmount_all(
    paths: &[CString],
    budget: Duration,
    step: Duration,
    mut unmount: impl FnMut(&std::ffi::CStr) -> io::Result<()>,
) -> io::Result<()> {
    let mut failure = None;
    for path in paths {
        let started = std::time::Instant::now();
        loop {
            match unmount(path) {
                Ok(()) => break,
                Err(error)
                    if error.raw_os_error() == Some(libc::EBUSY) && started.elapsed() < budget =>
                {
                    std::thread::sleep(step);
                }
                Err(error) => {
                    failure.get_or_insert_with(|| {
                        io::Error::other(format!(
                            "teardown failed: umount2 {}: {error}",
                            path.to_string_lossy()
                        ))
                    });
                    break;
                }
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

pub(crate) fn helper_main() -> i32 {
    #[cfg(test)]
    let path = std::env::var_os("STOOP_LINUX_HELPER_PATH");
    #[cfg(not(test))]
    let path = std::env::args_os().nth(2);
    let Some(path) = path else {
        return 1;
    };
    let Ok(mut control) = UnixStream::connect(path) else {
        return 1;
    };
    match helper(&mut control) {
        Ok(()) => 0,
        Err(e) => {
            let _ = write_control_line(&mut control, &format!("error {e}"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::host_unix::UnixHost;
    use crate::overlay::launch::ObservedRoot;
    use crate::overlay::nfs::NfsServer;
    use crate::overlay::{Bind, Server};
    use std::sync::Arc;

    fn busy() -> io::Error {
        io::Error::from_raw_os_error(libc::EBUSY)
    }

    #[test]
    fn unmount_retries_a_busy_root_until_it_is_released() {
        let paths = [CString::new("/a").unwrap()];
        let mut calls = 0;
        unmount_all(
            &paths,
            Duration::from_secs(5),
            Duration::from_millis(1),
            |_| {
                calls += 1;
                if calls < 4 {
                    Err(busy())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert_eq!(calls, 4);
    }

    #[test]
    fn unmount_gives_up_on_a_root_that_stays_busy_and_names_it() {
        let paths = [CString::new("/a").unwrap()];
        let started = std::time::Instant::now();
        let error = unmount_all(
            &paths,
            Duration::from_millis(40),
            Duration::from_millis(5),
            |_| Err(busy()),
        )
        .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(40));
        let message = error.to_string();
        assert!(
            message.starts_with("teardown failed: umount2 /a: "),
            "{message}"
        );
        assert!(message.contains("busy"), "{message}");
    }

    #[test]
    fn unmount_does_not_retry_other_errors_and_still_tries_every_root() {
        let paths = [CString::new("/a").unwrap(), CString::new("/b").unwrap()];
        let mut seen = Vec::new();
        let error = unmount_all(
            &paths,
            Duration::from_secs(5),
            Duration::from_millis(1),
            |path| {
                seen.push(path.to_string_lossy().into_owned());
                if path.to_bytes() == b"/a" {
                    Err(io::Error::from_raw_os_error(libc::EINVAL))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(seen, ["/a", "/b"]);
        assert!(error.to_string().contains("umount2 /a"), "{error}");
    }

    #[test]
    fn userns_identity_maps_preserve_caller_ids() {
        assert_eq!(identity_map(0), "0 0 1\n");
        assert_eq!(identity_map(1001), "1001 1001 1\n");
        assert_eq!(identity_map(4_294_967_294), "4294967294 4294967294 1\n");
    }

    #[test]
    fn userns_uses_direct_helper_and_private_fuse_permissions() {
        assert!(!uses_sudo(true, 1001));
        assert!(!uses_sudo(true, 0));
        assert!(uses_sudo(false, 1001));
        assert!(!uses_sudo(false, 0));
        assert_eq!(
            fuse_mount_options(7, 1001, 1002, true),
            "fd=7,rootmode=40000,user_id=1001,group_id=1002,default_permissions,max_read=1048576"
        );
        assert_eq!(
            fuse_mount_options(7, 1001, 1002, false),
            "fd=7,rootmode=40000,user_id=1001,group_id=1002,allow_other,default_permissions,max_read=1048576"
        );
    }

    #[test]
    fn helper_entry() {
        if std::env::var_os("STOOP_LINUX_HELPER_PATH").is_some() {
            std::process::exit(helper_main());
        }
    }

    #[test]
    fn linux_launcher_build_records_source() {
        let root = std::env::temp_dir().join(format!("stoop-linux-fixture-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/main.rs"),
            "fn main() { println!(\"fixture\"); }\n",
        )
        .unwrap();
        let root = root.canonicalize().unwrap();
        let host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());
        let mut server = NfsServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let spec = LaunchSpec {
            argv: vec!["cargo".into(), "build".into(), "--offline".into()],
            env: vec![(
                "CARGO_TARGET_DIR".into(),
                Some(root.join("target").into_os_string()),
            )],
            cwd: root.clone(),
            roots: vec![ObservedRoot {
                path: root.clone(),
                export: 0,
            }],
            hidden_paths: vec![],
            stdin: StdioMode::Null,
            stdout: StdioMode::Inherit,
            stderr: StdioMode::Inherit,
        };
        let status = LinuxLauncher.launch(&spec, server.as_mut()).unwrap();
        assert!(status.success(), "fixture build: {status}");
        server.shutdown().unwrap();
        drop(server);
        let trace = Arc::try_unwrap(host).ok().unwrap().finish();
        assert!(trace.touched.contains_key(&root.join("Cargo.toml")));
        assert!(trace.touched.contains_key(&root.join("src/main.rs")));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn kill_worker() {
        let Some(root) = std::env::var_os("STOOP_KILL_FIXTURE") else {
            return;
        };
        let root = PathBuf::from(root);
        let host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());
        let mut server = NfsServer::start(host, Bind::Loopback { port: None }).unwrap();
        let spec = LaunchSpec {
            argv: vec!["cargo".into(), "build".into(), "--offline".into()],
            env: vec![(
                "CARGO_TARGET_DIR".into(),
                Some(root.join("target").into_os_string()),
            )],
            cwd: root.clone(),
            roots: vec![ObservedRoot {
                path: root,
                export: 0,
            }],
            hidden_paths: vec![],
            stdin: StdioMode::Null,
            stdout: StdioMode::Inherit,
            stderr: StdioMode::Inherit,
        };
        let _ = LinuxLauncher.launch(&spec, server.as_mut());
    }

    fn children(pid: u32) -> Vec<u32> {
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
        tasks
            .filter_map(Result::ok)
            .flat_map(|task| {
                let data =
                    std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
                data.split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn tagged_processes(tag: &str) -> Vec<u32> {
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let pid = entry.file_name().to_string_lossy().parse().ok()?;
                let args = std::fs::read(entry.path().join("cmdline")).ok()?;
                if args.split(|b| *b == 0).any(|arg| arg == tag.as_bytes()) {
                    Some(pid)
                } else {
                    None
                }
            })
            .collect()
    }

    #[test]
    fn linux_launcher_kill_cleanup() {
        use std::time::Instant;
        let root = std::env::temp_dir().join(format!("stoop-linux-kill-{}", std::process::id()));
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"kill-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        std::fs::write(root.join("build.rs"), r#"
fn main() {
    let tag = std::env::var("STOOP_KILL_TAG").unwrap();
    std::process::Command::new("setsid").args(["bash", "-c", "exec -a \"$1\" sleep 600", "_", &tag]).spawn().unwrap();
    std::fs::write(std::env::var("STOOP_KILL_READY").unwrap(), "ready").unwrap();
    std::thread::sleep(std::time::Duration::from_secs(600));
}
"#).unwrap();
        let root = root.canonicalize().unwrap();
        let ready = std::env::temp_dir().join(format!("stoop-linux-ready-{}", std::process::id()));
        for target in ["stoop", "helper", "init"] {
            let tag = format!("stoop-kill-{}-{target}", std::process::id());
            let mut worker = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "overlay::launch_linux::tests::kill_worker",
                    "--nocapture",
                ])
                .env("STOOP_KILL_FIXTURE", &root)
                .env("STOOP_KILL_TAG", &tag)
                .env("STOOP_KILL_READY", &ready)
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(120);
            while !ready.exists() || tagged_processes(&tag).is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "fixture did not reach build script for {target}"
                );
                assert!(
                    worker.try_wait().unwrap().is_none(),
                    "fixture worker exited early for {target}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            // Under sudo the launcher's child is sudo, and the helper is sudo's child.
            let mut helper = children(worker.id())[0];
            if std::fs::read_to_string(format!("/proc/{helper}/comm"))
                .unwrap()
                .trim()
                == "sudo"
            {
                helper = children(helper)[0];
            }
            let init = children(helper)[0];
            let victim = match target {
                "stoop" => worker.id(),
                "helper" => helper,
                _ => init,
            };
            if unsafe { libc::kill(victim as i32, libc::SIGKILL) } != 0 {
                // The helper and the namespace init run as root under sudo, which this process cannot signal.
                let status = std::process::Command::new("sudo")
                    .args(["-n", "kill", "-KILL"])
                    .arg(victim.to_string())
                    .status()
                    .unwrap();
                assert!(status.success(), "cannot kill {target} process {victim}");
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            while !tagged_processes(&tag).is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "surviving detached process after killing {target}"
                );
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = worker.wait();
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            assert!(!mountinfo
                .lines()
                .any(|line| line.contains(" - nfs ") && line.contains("127.0.0.1:")));
            assert!(root.join("Cargo.toml").exists());
            assert!(root.join("src/main.rs").exists());
            std::fs::remove_file(&ready).unwrap();
            let _ = std::fs::remove_dir_all(root.join("target"));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn control_socket_stop_kills_child_writes_stopped_before_waitpid_and_handles_late_k() {
        let (mut helper_end, mut parent_end) = UnixStream::pair().unwrap();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        let waiter = std::thread::spawn(move || wait_child_or_stop(pid, &mut helper_end));
        parent_end.write_all(b"K").unwrap();
        let line = read_control_line(&mut parent_end).unwrap();
        assert_eq!(line, "stopped");
        let line = read_control_line(&mut parent_end).unwrap();
        assert_eq!(line, "killed");
        waiter.join().unwrap().unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));

        let (mut helper_end, mut parent_end) = UnixStream::pair().unwrap();
        parent_end.write_all(b"KKKS").unwrap();
        wait_fuse_stop_ack(&mut helper_end).unwrap();

        parent_end.write_all(b"KK").unwrap();
        drain_stop_bytes(&helper_end).unwrap();

        let (mut helper_end, mut parent_end) = UnixStream::pair().unwrap();
        let bad_pid = unsafe { libc::fork() };
        assert!(bad_pid >= 0);
        if bad_pid == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        let waiter = std::thread::spawn(move || wait_child_or_stop(bad_pid, &mut helper_end));
        parent_end.write_all(b"X").unwrap();
        assert!(waiter.join().unwrap().is_err());
        assert_eq!(unsafe { libc::kill(bad_pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));

        let (mut helper_end, mut parent_end) = UnixStream::pair().unwrap();
        parent_end.write_all(b"X").unwrap();
        assert!(wait_fuse_stop_ack(&mut helper_end).is_err());
    }

    fn wait_for_zombie(pid: libc::pid_t) {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        loop {
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                return;
            }
            let error = io::Error::last_os_error();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted, "{error}");
        }
    }

    #[test]
    fn unexpected_child_exit_before_k_gets_stopped_without_killed_and_fails_launch_control() {
        use crate::overlay::stop::StopGate;

        // 1. A child that _exit(99)s before K emits `stopped` but no `killed`, and
        // drive_launch_control returns an error with gate.stopped() == false.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe { libc::_exit(99) };
        }
        wait_for_zombie(pid);

        let (mut helper_end, parent_end) = UnixStream::pair().unwrap();
        let gate = StopGate::new();
        gate.begin_attempt(None);
        let helper_thread = std::thread::spawn(move || {
            write_control_line(&mut helper_end, "starting").unwrap();
            write_control_line(&mut helper_end, "started").unwrap();
            let mut k = [0u8; 1];
            helper_end.read_exact(&mut k).unwrap();
            assert_eq!(&k, b"K");
            stop_child_and_confirm_kill(pid, &mut helper_end).unwrap();
            write_control_line(&mut helper_end, "clean").unwrap();
        });

        let stop_gate = Some(Arc::clone(&gate));
        let stop_watcher = Arc::clone(&gate);
        let watcher = std::thread::spawn(move || {
            assert!(stop_watcher.wait_stoppable(Duration::from_secs(5)));
            assert!(stop_watcher.try_stop());
        });

        let mut settled = false;
        let result =
            drive_launch_control(parent_end, false, None, &stop_gate, &mut settled, || {
                Ok(ExitStatus::from_raw(0))
            });
        watcher.join().unwrap();
        helper_thread.join().unwrap();
        assert!(settled);
        let err = result.unwrap_err();
        assert!(
            err.source
                .to_string()
                .contains("helper died while starting or running the command"),
            "{}",
            err.source
        );
        assert!(!gate.stopped());
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));

        // 2. A child killed by another signal (SIGTERM) before K gets `stopped` with no `killed`.
        let sigterm_pid = unsafe { libc::fork() };
        assert!(sigterm_pid >= 0);
        if sigterm_pid == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        assert_eq!(unsafe { libc::kill(sigterm_pid, libc::SIGTERM) }, 0);
        wait_for_zombie(sigterm_pid);
        let (mut helper_end, mut parent_end) = UnixStream::pair().unwrap();
        let reaper = std::thread::spawn(move || {
            stop_child_and_confirm_kill(sigterm_pid, &mut helper_end).unwrap();
        });
        assert_eq!(read_control_line(&mut parent_end).unwrap(), "stopped");
        let mut eof = [0u8; 1];
        assert_eq!(parent_end.read(&mut eof).unwrap(), 0);
        reaper.join().unwrap();

        // 3. A sleeping child gets `stopped` then `killed`, and drive_launch_control returns SIGKILL.
        let sleep_pid = unsafe { libc::fork() };
        assert!(sleep_pid >= 0);
        if sleep_pid == 0 {
            loop {
                unsafe { libc::pause() };
            }
        }
        let (mut helper_end, parent_end) = UnixStream::pair().unwrap();
        let gate = StopGate::new();
        gate.begin_attempt(None);
        let helper_thread = std::thread::spawn(move || {
            write_control_line(&mut helper_end, "starting").unwrap();
            write_control_line(&mut helper_end, "started").unwrap();
            wait_child_or_stop(sleep_pid, &mut helper_end).unwrap();
            write_control_line(&mut helper_end, "clean").unwrap();
        });
        let stop_gate = Some(Arc::clone(&gate));
        let stop_watcher = Arc::clone(&gate);
        let watcher = std::thread::spawn(move || {
            assert!(stop_watcher.wait_stoppable(Duration::from_secs(5)));
            assert!(stop_watcher.try_stop());
        });
        let mut settled = false;
        let status =
            drive_launch_control(parent_end, false, None, &stop_gate, &mut settled, || {
                Ok(ExitStatus::from_raw(0))
            })
            .unwrap();
        watcher.join().unwrap();
        helper_thread.join().unwrap();
        assert!(settled);
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        assert!(gate.stopped());

        // 4. Natural status wins even if `stopped` and `killed` arrive alongside `status`.
        let (mut helper_end, parent_end) = UnixStream::pair().unwrap();
        let gate = StopGate::new();
        gate.begin_attempt(None);
        let raw_exit_7 = 7 << 8;
        let helper_thread = std::thread::spawn(move || {
            write_control_line(&mut helper_end, "starting").unwrap();
            write_control_line(&mut helper_end, &format!("status {raw_exit_7}")).unwrap();
            write_control_line(&mut helper_end, "stopped").unwrap();
            write_control_line(&mut helper_end, "killed").unwrap();
            write_control_line(&mut helper_end, "clean").unwrap();
        });
        let stop_gate = Some(Arc::clone(&gate));
        let mut settled = false;
        let status =
            drive_launch_control(parent_end, false, None, &stop_gate, &mut settled, || {
                Ok(ExitStatus::from_raw(0))
            })
            .unwrap();
        helper_thread.join().unwrap();
        assert!(settled);
        assert_eq!(status.code(), Some(7));
        assert!(!gate.stopped());
    }

    #[test]
    fn linux_launcher_stop_kills_namespace_cleanly_and_preserves_natural_failure() {
        use crate::overlay::stop::StopGate;
        use std::time::Instant;

        let root = std::env::temp_dir().join(format!("stoop-linux-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let ready =
            std::env::temp_dir().join(format!("stoop-linux-stop-ready-{}", std::process::id()));
        let _ = std::fs::remove_file(&ready);
        let tag_bg = format!("stoop-stop-bg-{}", std::process::id());
        let tag_fg = format!("stoop-stop-fg-{}", std::process::id());

        let gate = StopGate::new();
        let _guard = gate.install();
        let host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());
        let mut server = NfsServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let spec = LaunchSpec {
            argv: vec![
                "bash".into(),
                "-c".into(),
                "setsid bash -c 'exec -a \"$1\" sleep 600' _ \"$1\" & echo ready > \"$2\"; exec -a \"$3\" sleep 600".into(),
                "_".into(),
                tag_bg.clone().into(),
                ready.as_os_str().to_os_string(),
                tag_fg.clone().into(),
            ],
            env: vec![],
            cwd: root.clone(),
            roots: vec![ObservedRoot {
                path: root.clone(),
                export: 0,
            }],
            hidden_paths: vec![],
            stdin: StdioMode::Null,
            stdout: StdioMode::Inherit,
            stderr: StdioMode::Inherit,
        };

        let watcher_gate = Arc::clone(&gate);
        let watcher_ready = ready.clone();
        let watcher_bg = tag_bg.clone();
        let watcher_fg = tag_fg.clone();
        let watcher = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(30);
            while !watcher_ready.exists()
                || tagged_processes(&watcher_bg).is_empty()
                || tagged_processes(&watcher_fg).is_empty()
            {
                assert!(
                    Instant::now() < deadline,
                    "stopped test child never started"
                );
                assert!(watcher_gate.can_stop());
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(watcher_gate.can_stop());
            assert!(watcher_gate.try_stop());
        });

        let status = LinuxLauncher.launch(&spec, server.as_mut()).unwrap();
        watcher.join().unwrap();
        assert!(gate.stopped());
        assert_eq!(status.signal(), Some(libc::SIGKILL));
        server.shutdown().unwrap();
        drop(server);
        let trace = Arc::try_unwrap(host).ok().unwrap().finish();
        assert!(trace.written.is_empty());

        let deadline = Instant::now() + Duration::from_secs(10);
        while !tagged_processes(&tag_bg).is_empty() || !tagged_processes(&tag_fg).is_empty() {
            assert!(Instant::now() < deadline, "detached child survived stop");
            std::thread::sleep(Duration::from_millis(20));
        }

        // Preserve natural failing exit when the command finishes before a stop.
        let natural_gate = StopGate::new();
        let _natural_guard = natural_gate.install();
        let natural_host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());
        let mut natural_server =
            NfsServer::start(natural_host.clone(), Bind::Loopback { port: None }).unwrap();
        let natural_spec = LaunchSpec {
            argv: vec!["/bin/sh".into(), "-c".into(), "exit 7".into()],
            env: vec![],
            cwd: root.clone(),
            roots: vec![ObservedRoot {
                path: root.clone(),
                export: 0,
            }],
            hidden_paths: vec![],
            stdin: StdioMode::Null,
            stdout: StdioMode::Inherit,
            stderr: StdioMode::Inherit,
        };
        let natural_status = LinuxLauncher
            .launch(&natural_spec, natural_server.as_mut())
            .unwrap();
        assert_eq!(natural_status.code(), Some(7));
        assert!(!natural_gate.can_stop());
        assert!(!natural_gate.try_stop());
        assert!(!natural_gate.stopped());
        natural_server.shutdown().unwrap();
        drop(natural_server);
        drop(natural_host);

        let _ = std::fs::remove_file(&ready);
        std::fs::remove_dir_all(root).unwrap();
    }
}

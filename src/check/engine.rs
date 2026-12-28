use std::collections::{BTreeMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::{Capture, Spec, MAX_LOG, MAX_OUTPUTS};

// These limits keep a repository tree from exhausting the host during export.
const MAX_TREE_LIST: u64 = 64 * 1024 * 1024;
const MAX_TREE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
static SIGNAL: AtomicI32 = AtomicI32::new(0);
static SIGNAL_LOCK: Mutex<()> = Mutex::new(());

extern "C" fn interrupted(signal: libc::c_int) {
    SIGNAL.store(signal, Ordering::Relaxed);
}

struct Signals {
    previous: Vec<(i32, libc::sigaction)>,
    _lock: MutexGuard<'static, ()>,
}

impl Signals {
    fn install() -> Result<Self, String> {
        let lock = SIGNAL_LOCK
            .try_lock()
            .map_err(|_| "another check is running".to_string())?;
        SIGNAL.store(0, Ordering::Relaxed);
        let mut guard = Self {
            previous: Vec::new(),
            _lock: lock,
        };
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = interrupted as *const () as libc::sighandler_t;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            let mut old = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &action, &mut old) } != 0 {
                return Err(format!(
                    "install signal handler: {}",
                    io::Error::last_os_error()
                ));
            }
            guard.previous.push((sig, old));
        }
        Ok(guard)
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        for (sig, old) in self.previous.drain(..).rev() {
            unsafe { libc::sigaction(sig, &old, std::ptr::null_mut()) };
        }
        let signal = SIGNAL.swap(0, Ordering::Relaxed);
        if signal != 0 {
            unsafe { libc::raise(signal) };
        }
    }
}

fn check_interrupted() -> Result<(), String> {
    let signal = SIGNAL.load(Ordering::Relaxed);
    if signal == 0 {
        Ok(())
    } else {
        Err(format!("check interrupted by signal {signal}"))
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        // A fixed parent avoids commas and colons in the bind-mount argument.
        let mut template = b"/tmp/stoop-check-XXXXXX\0".to_vec();
        let result = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
        if result.is_null() {
            return Err(format!(
                "create check directory: {}",
                io::Error::last_os_error()
            ));
        }
        template.pop();
        let mut scratch = Self(PathBuf::from(OsString::from_vec(template)));
        scratch.0 =
            fs::canonicalize(&scratch.0).map_err(|e| format!("resolve check directory: {e}"))?;
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Batch {
    child: Child,
    input: std::process::ChildStdin,
    output: BufReader<std::process::ChildStdout>,
}

impl Batch {
    fn new(root: &Path) -> Result<Self, String> {
        let mut child = super::git(root)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("start git cat-file: {e}"))?;
        let input = child.stdin.take().ok_or("missing git stdin")?;
        let output = BufReader::new(child.stdout.take().ok_or("missing git stdout")?);
        Ok(Self {
            child,
            input,
            output,
        })
    }

    fn begin(&mut self, oid: &str) -> Result<u64, String> {
        writeln!(self.input, "{oid}").map_err(|e| format!("write git request: {e}"))?;
        self.input
            .flush()
            .map_err(|e| format!("flush git request: {e}"))?;
        let mut header = Vec::new();
        self.output
            .by_ref()
            .take(256)
            .read_until(b'\n', &mut header)
            .map_err(|e| format!("read git header: {e}"))?;
        let text = std::str::from_utf8(&header).map_err(|_| "invalid git header")?;
        let fields: Vec<_> = text.trim_end_matches('\n').split(' ').collect();
        if !header.ends_with(b"\n") || fields.len() != 3 || fields[0] != oid || fields[1] != "blob"
        {
            return Err("unexpected git object header".into());
        }
        fields[2]
            .parse()
            .map_err(|_| "invalid git object size".into())
    }

    fn end(&mut self) -> Result<(), String> {
        let mut delimiter = [0];
        self.output
            .read_exact(&mut delimiter)
            .map_err(|e| format!("read git delimiter: {e}"))?;
        if delimiter != *b"\n" {
            return Err("invalid git object delimiter".into());
        }
        Ok(())
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn valid_tree_path(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path.components().all(|part| match part {
            Component::Normal(name) => !name.as_bytes().eq_ignore_ascii_case(b".git"),
            _ => false,
        })
}

fn valid_link(path: &Path, target: &Path) -> bool {
    if target.as_os_str().is_empty() || target.is_absolute() {
        return false;
    }
    let mut depth = path.components().count().saturating_sub(1);
    for part in target.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => {}
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    true
}

fn link_stays_in_tree(path: &Path, links: &BTreeMap<PathBuf, PathBuf>) -> bool {
    let mut pending: VecDeque<OsString> = path
        .components()
        .map(|part| part.as_os_str().to_os_string())
        .collect();
    let mut resolved = PathBuf::new();
    let mut followed = 0;
    while let Some(part) = pending.pop_front() {
        if part == OsStr::new("..") {
            if !resolved.pop() {
                return false;
            }
        } else if part != OsStr::new(".") {
            resolved.push(&part);
            if let Some(target) = links.get(&resolved) {
                followed += 1;
                if followed > 40 {
                    return false;
                }
                resolved.pop();
                for component in target.components().rev() {
                    pending.push_front(component.as_os_str().to_os_string());
                }
            }
        }
    }
    true
}

fn export_tree(root: &Path, tree: &str, destination: &Path) -> Result<(), String> {
    if !matches!(tree.len(), 40 | 64) || !tree.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid tree object id".into());
    }
    let mut list = super::git(root)
        .args(["ls-tree", "-r", "-z", "--full-tree", tree])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("start git ls-tree: {e}"))?;
    let mut bytes = Vec::new();
    let read_result = list
        .stdout
        .take()
        .ok_or("missing git stdout")?
        .take(MAX_TREE_LIST + 1)
        .read_to_end(&mut bytes);
    if read_result.is_err() || bytes.len() as u64 > MAX_TREE_LIST {
        let _ = list.kill();
        let _ = list.wait();
        return Err("git tree listing exceeds limit or could not be read".into());
    }
    if !list
        .wait()
        .map_err(|e| format!("wait for git ls-tree: {e}"))?
        .success()
    {
        return Err("git ls-tree failed".into());
    }
    if !bytes.is_empty() && !bytes.ends_with(&[0]) {
        return Err("truncated git tree listing".into());
    }
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(destination)
        .map_err(|e| format!("create tree archive: {e}"))?;
    let mut archive = tar::Builder::new(file);
    let mut batch = Batch::new(root)?;
    let mut links = BTreeMap::new();
    let mut total = 0u64;
    for record in bytes.split(|b| *b == 0).filter(|v| !v.is_empty()) {
        check_interrupted()?;
        let tab = record
            .iter()
            .position(|b| *b == b'\t')
            .ok_or("invalid git tree record")?;
        let metadata =
            std::str::from_utf8(&record[..tab]).map_err(|_| "invalid git tree metadata")?;
        let fields: Vec<_> = metadata.split(' ').collect();
        if fields.len() != 3
            || fields[1] != "blob"
            || !matches!(fields[0], "100644" | "100755" | "120000")
            || !matches!(fields[2].len(), 40 | 64)
            || !fields[2].bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err("unsupported git tree entry, including submodules".into());
        }
        let path = PathBuf::from(OsString::from_vec(record[tab + 1..].to_vec()));
        if !valid_tree_path(&path) {
            return Err("unsafe git tree path".into());
        }
        let size = batch.begin(fields[2])?;
        total = total.checked_add(size).ok_or("tree size overflow")?;
        if total > MAX_TREE_BYTES {
            return Err("git tree exceeds input limit".into());
        }
        let mut header = tar::Header::new_gnu();
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_mode(if fields[0] == "100755" { 0o755 } else { 0o644 });
        if fields[0] == "120000" {
            if size > 4096 {
                return Err("symlink target exceeds limit".into());
            }
            let mut target = Vec::new();
            batch
                .output
                .by_ref()
                .take(size)
                .read_to_end(&mut target)
                .map_err(|e| format!("read symlink: {e}"))?;
            if target.len() as u64 != size || target.contains(&0) {
                return Err("invalid symlink target".into());
            }
            let target = PathBuf::from(OsString::from_vec(target));
            if !valid_link(&path, &target) {
                return Err("symlink escapes the tree".into());
            }
            header.set_entry_type(tar::EntryType::Symlink);
            header.set_size(0);
            archive
                .append_link(&mut header, &path, &target)
                .map_err(|e| format!("archive symlink: {e}"))?;
            links.insert(path, target);
        } else {
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(size);
            header.set_cksum();
            let mut body = batch.output.by_ref().take(size);
            archive
                .append_data(&mut header, &path, &mut body)
                .map_err(|e| format!("archive blob: {e}"))?;
            if body.limit() != 0 {
                return Err("truncated git blob".into());
            }
        }
        batch.end()?;
    }
    if links.keys().any(|path| !link_stays_in_tree(path, &links)) {
        return Err("symlink chain escapes the tree or loops".into());
    }
    archive
        .finish()
        .map_err(|e| format!("finish tree archive: {e}"))?;
    Ok(())
}

struct Running {
    child: Child,
    engine: String,
    name: String,
    armed: bool,
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let mut cleanup = Command::new(&self.engine);
            if self.engine == "container" {
                cleanup.args(["delete", "--force", &self.name]);
            } else {
                cleanup.args(["rm", "-f", &self.name]);
            }
            let _ = cleanup
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn read_regular(dir: &File, name: &str, max: usize) -> Result<Vec<u8>, String> {
    let name = std::ffi::CString::new(name).map_err(|_| "invalid output name")?;
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!("open check output: {}", io::Error::last_os_error()));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|e| format!("stat check output: {e}"))?;
    if !metadata.is_file() || metadata.len() > max as u64 || metadata.nlink() != 1 {
        return Err("unsafe or oversized check output".into());
    }
    let mut data = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("read check output: {e}"))?;
    if data.len() > max {
        return Err("check output exceeds limit".into());
    }
    Ok(data)
}

fn guest_status(sentinel: &[u8], code: i32) -> Result<i32, String> {
    let text = std::str::from_utf8(sentinel).map_err(|_| "invalid guest status")?;
    let number = text.strip_suffix('\n').ok_or("invalid guest status")?;
    let guest: i32 = number.parse().map_err(|_| "invalid guest status")?;
    if !(0..=255).contains(&guest) || number != guest.to_string() || guest != code {
        return Err("guest status does not match container exit".into());
    }
    Ok(guest)
}

fn guest_script(outputs: &[String]) -> String {
    let mut script = String::from("set -eu; umask 022; mkdir -p /tmp/stoop/work /tmp/stoop/home; tar -xf /stoop/in/tree.tar -C /tmp/stoop/work; cd /tmp/stoop/work; set +e; \"$@\" </dev/null; s=$?; set -e; ");
    if !outputs.is_empty() {
        script.push_str("if [ \"$s\" -eq 0 ]; then tar -cf /stoop/out/outputs.tar --");
        for path in outputs {
            // Validation forbids quotes; escaping also keeps this safe in isolation.
            script.push_str(" '");
            script.push_str(&path.replace('\'', "'\\''"));
            script.push('\'');
        }
        script.push_str("; fi; ");
    }
    script.push_str("printf '%s\\n' \"$s\" > /stoop/out/status; exit \"$s\"");
    script
}

pub(super) fn execute(
    root: &Path,
    tree: &str,
    spec: &Spec,
    engine: &str,
) -> Result<Capture, String> {
    if engine != "container" && engine != "docker" {
        return Err("unsupported container engine".into());
    }
    let _signals = Signals::install()?;
    let scratch = Scratch::new()?;
    let input = scratch.0.join("in");
    let output = scratch.0.join("out");
    fs::create_dir(&input)
        .and_then(|_| fs::create_dir(&output))
        .map_err(|e| format!("create mount directories: {e}"))?;
    fs::set_permissions(&input, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("set mount permissions: {e}"))?;
    fs::set_permissions(&output, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("set mount permissions: {e}"))?;
    export_tree(root, tree, &input.join("tree.tar"))?;
    check_interrupted()?;
    let dir = File::open(&output).map_err(|e| format!("open output directory: {e}"))?;
    let suffix = scratch
        .0
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or("invalid scratch name")?;
    let name = format!("{suffix}-{}", std::process::id());
    let mut command = Command::new(engine);
    command.args(["run", "--rm", "--name", &name, "--platform", &spec.platform]);
    if engine == "docker" {
        command.arg("--quiet");
    } else {
        command.args([
            "--progress",
            "none",
            "--cpus",
            &std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
                .to_string(),
        ]);
    }
    command.args([
        "--user",
        &format!("{}:{}", unsafe { libc::geteuid() }, unsafe {
            libc::getegid()
        }),
        "--cap-drop",
        "ALL",
        "--memory",
        &spec.memory,
        "--shm-size",
        "1G",
    ]);
    if !spec.network {
        command.args(["--network", "none"]);
    }
    command.args([
        "--mount",
        &format!(
            "type=bind,source={},target=/stoop/in,readonly",
            input.display()
        ),
        "--mount",
        &format!("type=bind,source={},target=/stoop/out", output.display()),
        "--entrypoint",
        "/bin/sh",
        "-e",
        "HOME=/tmp/stoop/home",
    ]);
    for (key, value) in &spec.env {
        command.arg("-e").arg(format!("{key}={value}"));
    }
    command
        .arg(&spec.image)
        .arg("-c")
        .arg(guest_script(&spec.outputs))
        .arg("stoop-check")
        .args(&spec.run);
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("create log pipe: {}", io::Error::last_os_error()));
    }
    let mut reader = unsafe { File::from_raw_fd(fds[0]) };
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    for fd in [reader.as_raw_fd(), writer.as_raw_fd()] {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(format!(
                "configure log pipe: {}",
                io::Error::last_os_error()
            ));
        }
    }
    let stderr = writer
        .try_clone()
        .map_err(|e| format!("clone log pipe: {e}"))?;
    let flags = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(format!(
            "configure log pipe: {}",
            io::Error::last_os_error()
        ));
    }
    let child = command
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::from(stderr))
        .spawn()
        .map_err(|e| format!("start container: {e}"))?;
    drop(command);
    let mut running = Running {
        child,
        engine: engine.to_owned(),
        name,
        armed: true,
    };
    let mut log = Some(Vec::new());
    let mut status = None;
    let mut ended = None;
    let mut eof = false;
    let mut buffer = [0u8; 8192];
    while status.is_none() || !eof {
        check_interrupted()?;
        if status.is_none() {
            status = running
                .child
                .try_wait()
                .map_err(|e| format!("wait for container: {e}"))?;
            if status.is_some() {
                ended = Some(Instant::now());
            }
        }
        match reader.read(&mut buffer) {
            Ok(0) => {
                eof = true;
                if status.is_none() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
            Ok(n) => {
                super::display_log(&buffer[..n])?;
                if let Some(bytes) = &mut log {
                    if bytes.len() + n <= MAX_LOG {
                        bytes.extend_from_slice(&buffer[..n]);
                    } else {
                        log = None;
                    }
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    || e.kind() == io::ErrorKind::Interrupted =>
            {
                if ended.is_some_and(|at| at.elapsed() > Duration::from_secs(5)) {
                    return Err("container log pipe remained open after exit".into());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("read container log: {e}")),
        }
    }
    check_interrupted()?;
    let status = status.ok_or("missing container exit status")?;
    let code = status.code().ok_or_else(|| {
        format!(
            "container engine terminated by signal {}",
            status.signal().unwrap_or(0)
        )
    })?;
    let sentinel = read_regular(&dir, "status", 16)?;
    let guest = guest_status(&sentinel, code)?;
    let outputs = if guest == 0 && !spec.outputs.is_empty() {
        read_regular(&dir, "outputs.tar", MAX_OUTPUTS)?
    } else {
        Vec::new()
    };
    check_interrupted()?;
    running.armed = false;
    Ok(Capture {
        status: guest,
        log,
        outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_paths_and_symlinks_cannot_escape() {
        assert!(valid_tree_path(Path::new("src/main.rs")));
        assert!(!valid_tree_path(Path::new("src/.GIT/config")));
        assert!(!valid_tree_path(Path::new("../outside")));
        assert!(valid_link(Path::new("a/link"), Path::new("../target")));
        assert!(!valid_link(Path::new("a/link"), Path::new("../../target")));
        assert!(!valid_link(Path::new("link"), Path::new("/etc/passwd")));

        let links = BTreeMap::from([
            (
                PathBuf::from("a/link"),
                PathBuf::from("../b/link/../../outside"),
            ),
            (PathBuf::from("b/link"), PathBuf::from("..")),
        ]);
        assert!(!link_stays_in_tree(Path::new("a/link"), &links));
        let links = BTreeMap::from([(PathBuf::from("a/link"), PathBuf::from("../target"))]);
        assert!(link_stays_in_tree(Path::new("a/link"), &links));
    }

    #[test]
    fn status_must_be_complete_canonical_and_match_engine_exit() {
        assert_eq!(guest_status(b"0\n", 0).unwrap(), 0);
        assert_eq!(guest_status(b"42\n", 42).unwrap(), 42);
        for sentinel in [
            b"0".as_slice(),
            b"00\n",
            b"-1\n",
            b"256\n",
            b"0\nextra",
            b"\xff\n",
        ] {
            assert!(guest_status(sentinel, 0).is_err());
        }
        assert!(guest_status(b"0\n", 1).is_err());
    }

    #[test]
    fn output_reader_rejects_links_fifos_and_oversized_files() {
        let scratch = Scratch::new().unwrap();
        let dir = File::open(&scratch.0).unwrap();
        fs::write(scratch.0.join("file"), b"abc").unwrap();
        assert_eq!(read_regular(&dir, "file", 3).unwrap(), b"abc");
        assert!(read_regular(&dir, "file", 2).is_err());
        std::os::unix::fs::symlink("file", scratch.0.join("symlink")).unwrap();
        assert!(read_regular(&dir, "symlink", 3).is_err());
        fs::hard_link(scratch.0.join("file"), scratch.0.join("hardlink")).unwrap();
        assert!(read_regular(&dir, "hardlink", 3).is_err());
        let fifo = std::ffi::CString::new(scratch.0.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(read_regular(&dir, "fifo", 3).is_err());
    }
}

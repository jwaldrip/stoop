//! Local fixture and capability helpers for runtime shim integration tests.
#![allow(dead_code)]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::process::{Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

pub struct ShimFixture {
    pub root: PathBuf,
    pub store: PathBuf,
    pub home: PathBuf,
    base: PathBuf,
    tracer: bool,
}

pub struct ShimCapture {
    key: String,
    tap: PathBuf,
    pub output: Output,
    pub streams: Vec<Vec<Value>>,
    pub trace: Option<Vec<Value>>,
    pub proof: Option<Value>,
    pub faults: Vec<String>,
}

impl ShimFixture {
    pub fn new(test: &str) -> Self {
        let base = std::env::var_os("RUNNER_TEMP")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!(
                "stoop-shim-{}-{}-{test}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir(&base).expect("create unique shim fixture");
        let base = fs::canonicalize(base).expect("canonicalize fixture");
        let root = base.join("root");
        let store = base.join("store");
        let home = base.join("shims");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&home).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            root,
            store,
            home,
            base,
            tracer: crate::support::tracer_pinned(),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn with_home_on_tmpfs(test: &str) -> Option<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;

        let shared = std::fs::File::open("/dev/shm").ok();
        // SAFETY: statfs is written by fstatfs when the directory exists.
        let mut metadata: libc::statfs = unsafe { std::mem::zeroed() };
        // f_type is signed on glibc and unsigned on musl.
        #[allow(clippy::unnecessary_cast)]
        let tmpfs = shared.as_ref().is_some_and(|file| {
            (unsafe { libc::fstatfs(file.as_raw_fd(), &mut metadata) }) == 0
                && metadata.f_type as u64 == 0x01021994
        });
        if !tmpfs {
            assert!(
                std::env::var_os("STOOP_REQUIRE_SHIM_FAKE").is_none(),
                "the required tmpfs fixture is unavailable"
            );
            eprintln!("tmpfs fixture unavailable");
            return None;
        }
        let mut fixture = Self::new(test);
        let home = PathBuf::from("/dev/shm").join(format!(
            "stoop-shim-home-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&home).expect("create unique tmpfs shim home");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(&fixture.home).unwrap();
        fixture.home = home;
        Some(fixture)
    }

    #[cfg(target_os = "linux")]
    pub fn ext4_home_or_skip(&self) -> bool {
        let available = std::process::Command::new("findmnt")
            .args(["-n", "-o", "FSTYPE", "--target"])
            .arg(&self.home)
            .output()
            .is_ok_and(|output| output.status.success() && output.stdout.trim_ascii() == b"ext4");
        if !available {
            assert!(
                std::env::var_os("STOOP_REQUIRE_SHIM_FAKE").is_none(),
                "the required ext4 fixture is unavailable"
            );
            eprintln!("ext4 fixture unavailable");
        }
        available
    }

    pub fn write(&self, rel: &str, body: &str) {
        let path = self.root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }

    fn command(
        &self,
        subcommand: &str,
        key: &str,
        options: &[&str],
        argv: &[&str],
        env: &[(&str, &str)],
        launch: (Option<i32>, bool),
    ) -> Output {
        assert!(!argv.is_empty(), "fixture needs a command");
        #[cfg(windows)]
        if env
            .iter()
            .any(|(name, value)| *name == "STOOP_SHIM_DIAGNOSTIC" && *value == "1")
        {
            assert!(
                !crate::support::windows_overlay_supported(),
                "untraced shim diagnostics require an unsupported Windows build"
            );
        }
        let (inherited_fd, isolated_env) = launch;
        let mut command = crate::support::stoop();
        if isolated_env {
            command
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &self.root);
            crate::support::preserve_observer(&mut command);
            #[cfg(target_os = "macos")]
            command.env("STOOP_MACOS_TRACE", "dtrace");
        }
        #[cfg(target_os = "linux")]
        if let Some(fd) = inherited_fd {
            use std::os::unix::process::CommandExt;
            // SAFETY: the descriptor belongs to this fixture and is still open while spawning.
            unsafe {
                command.pre_exec(move || {
                    let flags = libc::fcntl(fd, libc::F_GETFD);
                    if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = inherited_fd;
        super::clear_env(&mut command);
        // No runner's shim launch or test-fault controls may leak into a fixture.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("STOOP_SHIM") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .env("STOOP_STORE", &self.store)
            .env("STOOP_SHIM_HOME", &self.home)
            .env("STOOP_SHIMS", "fake")
            .env("STOOP_LEARN_VOLATILE", "0")
            .env_remove("GITHUB_STOOP_PROBE")
            .env_remove("STOOP_TEST_TRACE_DROP")
            .arg(subcommand);
        crate::support::add_tracer(&mut command, self.tracer);
        command
            .args(["--root", ".", "--key", key])
            .args(options)
            .arg("--");
        #[cfg(target_os = "macos")]
        command
            .args([
                "/bin/sh",
                "-c",
                "\"$@\"; status=$?; exit \"$status\"",
                "shim-test",
            ])
            .args(argv);
        #[cfg(not(target_os = "macos"))]
        command.args(argv);
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().expect("run fixture command")
    }

    pub fn run(&self, argv: &[&str], env: &[(&str, &str)]) -> Output {
        self.command("run", "shim", &[], argv, env, (None, false))
    }

    pub fn run_isolated(&self, argv: &[&str], env: &[(&str, &str)]) -> Output {
        self.command("run", "shim", &[], argv, env, (None, true))
    }

    #[cfg(target_os = "linux")]
    pub fn run_with_fd(&self, argv: &[&str], env: &[(&str, &str)], fd: i32) -> Output {
        self.command("run", "shim", &[], argv, env, (Some(fd), false))
    }

    pub fn run_with_options(
        &self,
        options: &[&str],
        argv: &[&str],
        env: &[(&str, &str)],
    ) -> Output {
        self.command("run", "shim", options, argv, env, (None, false))
    }

    pub fn explain(&self, argv: &[&str], env: &[(&str, &str)]) -> String {
        self.explain_with_options(&[], argv, env)
    }

    pub fn explain_with_options(
        &self,
        options: &[&str],
        argv: &[&str],
        env: &[(&str, &str)],
    ) -> String {
        let output = self.command("explain", "shim", options, argv, env, (None, false));
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    pub fn events(&self, argv: &[&str], env: &[(&str, &str)]) -> Vec<Value> {
        let mut before = Vec::new();
        event_files(&self.home.join("runs"), &mut before);
        let mut env = env.to_vec();
        env.push(("STOOP_SHIM_KEEP_EVENTS", "1"));
        let key = format!("shim-events-{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let output = self.command("run", &key, &[], argv, &env, (None, false));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut after = Vec::new();
        event_files(&self.home.join("runs"), &mut after);
        after.sort();
        after
            .into_iter()
            .filter(|path| !before.contains(path))
            .flat_map(|path| {
                fs::read_to_string(path)
                    .expect("read event file")
                    .lines()
                    .map(|line| serde_json::from_str(line).expect("parse event"))
                    .collect::<Vec<Value>>()
            })
            .collect()
    }
}

impl ShimFixture {
    fn direct_command(
        &self,
        subcommand: &str,
        key: &str,
        argv: &[&str],
        env: &[(&str, &str)],
        tap: &Path,
    ) -> std::process::Command {
        #[cfg(windows)]
        if env
            .iter()
            .any(|(name, value)| *name == "STOOP_SHIM_DIAGNOSTIC" && *value == "1")
        {
            assert!(
                !crate::support::windows_overlay_supported(),
                "untraced shim diagnostics require an unsupported Windows build"
            );
        }
        let mut command = crate::support::stoop();
        super::clear_env(&mut command);
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("STOOP_SHIM") {
                command.env_remove(name);
            }
        }
        command
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .env("STOOP_STORE", &self.store)
            .env("STOOP_SHIM_HOME", &self.home)
            .env("STOOP_SHIMS", "fake")
            .env("STOOP_SHIM_KEEP_EVENTS", "1")
            .env("STOOP_LEARN_VOLATILE", "0")
            .env_remove("STOOP_TEST_TRACE_DROP")
            .env_remove("STOOP_TEST_TRACE_TAP")
            .env_remove("STOOP_MACOS_TRACE")
            .env_remove("STOOP_REQUIRE_DTRACE")
            .env_remove("NODE_OPTIONS")
            .env_remove("PYTHONPATH")
            .env_remove("PYTHONHOME")
            .env_remove("PYTHONNOUSERSITE")
            .env_remove("LD_LIBRARY_PATH")
            .env_remove("GITHUB_STOOP_PROBE")
            .arg(subcommand);
        crate::support::add_tracer(&mut command, self.tracer);
        command.args(["--root", ".", "--key", key, "--"]).args(argv);
        #[cfg(all(target_os = "linux", feature = "fault-injection"))]
        command.env("STOOP_TEST_TRACE_TAP", tap);
        #[cfg(not(all(target_os = "linux", feature = "fault-injection")))]
        let _ = tap;
        for (name, value) in env {
            command.env(name, value);
        }
        command
    }

    /// Capture output, per-instance streams and the Linux tap from one launch.
    /// Unlike `command`, this uses direct argv on macOS for untraced diagnostics.
    pub fn capture(&self, argv: &[&str], env: &[(&str, &str)]) -> ShimCapture {
        assert!(!argv.is_empty(), "fixture needs a command");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.base, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
        let key = format!("shim-capture-{sequence}");
        let tap = self.base.join(format!("trace-{sequence}.ndjson"));
        let mut before = Vec::new();
        event_files(&self.home.join("runs"), &mut before);

        let output = self
            .direct_command("run", &key, argv, env, &tap)
            .output()
            .expect("run captured fixture");

        let mut paths = Vec::new();
        event_files(&self.home.join("runs"), &mut paths);
        paths.sort();
        let mut streams = Vec::new();
        let mut faults = Vec::new();
        for path in paths.into_iter().filter(|path| !before.contains(path)) {
            match fs::read(&path) {
                Ok(bytes) => {
                    if !bytes.ends_with(b"\n") {
                        faults.push(format!("unfinished event stream {}", path.display()));
                    }
                    let mut events = Vec::new();
                    for line in bytes
                        .split(|byte| *byte == b'\n')
                        .filter(|line| !line.is_empty())
                    {
                        match serde_json::from_slice::<Value>(line) {
                            Ok(event) => events.push(event),
                            Err(error) => faults.push(format!("invalid event stream: {error}")),
                        }
                    }
                    let Some(hello) = events.first() else {
                        faults.push("empty event stream".into());
                        continue;
                    };
                    let identity = hello["pid"].as_u64().zip(hello["inst"].as_str());
                    let expected =
                        identity.map(|(pid, instance)| format!("{pid}-{instance}.ndjson"));
                    if hello["t"] != "hello"
                        || hello["v"] != 1
                        || expected.as_deref() != path.file_name().and_then(|name| name.to_str())
                    {
                        faults.push("invalid v1 hello or stream identity".into());
                    }
                    for (index, event) in events.iter().enumerate() {
                        if event["seq"].as_u64() != Some(index as u64) {
                            faults.push("noncontiguous event sequence".into());
                        }
                        if ["cap", "lost", "fault"]
                            .iter()
                            .any(|kind| event["t"] == *kind)
                        {
                            faults.push(format!("hook reported {}", event["t"]));
                        }
                        if event["t"] == "bye" && index + 1 != events.len() {
                            faults.push("event stream continues after bye".into());
                        }
                    }
                    streams.push(events);
                }
                Err(error) => faults.push(format!("cannot read event stream: {error}")),
            }
        }
        let trace = match fs::read(&tap) {
            Ok(bytes) => {
                if !bytes.ends_with(b"\n") {
                    faults.push("unfinished tracer capture".into());
                }
                let mut events = Vec::new();
                for line in bytes
                    .split(|byte| *byte == b'\n')
                    .filter(|line| !line.is_empty())
                {
                    match serde_json::from_slice::<Value>(line) {
                        Ok(event) => events.push(event),
                        Err(error) => faults.push(format!("invalid tracer capture: {error}")),
                    }
                }
                if !events
                    .last()
                    .is_some_and(|event| event["t"] == "end" && event["complete"] == true)
                {
                    faults.push("tracer capture is incomplete".into());
                }
                if !events
                    .first()
                    .is_some_and(|event| event["t"] == "start" && event["schema"] == 1)
                    || !events.last().is_some_and(|event| {
                        event["events"].as_u64() == Some(events.len().saturating_sub(1) as u64)
                    })
                {
                    faults.push("tracer capture has a missing header or event".into());
                }
                Some(events)
            }
            Err(_) => None,
        };
        let proof = fs::read(self.store.join("proofs").join(format!("{key}.json")))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        ShimCapture {
            key,
            tap,
            output,
            streams,
            trace,
            proof,
            faults,
        }
    }

    pub fn explain_capture(
        &self,
        capture: &ShimCapture,
        argv: &[&str],
        env: &[(&str, &str)],
    ) -> String {
        let output = self
            .direct_command("explain", &capture.key, argv, env, &capture.tap)
            .output()
            .expect("explain captured fixture");
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    pub fn base(&self) -> &Path {
        &self.base
    }
}

fn event_files(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("read events directory entry");
        let kind = entry.file_type().expect("inspect events directory entry");
        if kind.is_dir() {
            event_files(&entry.path(), files);
        } else if kind.is_file() && entry.path().extension().is_some_and(|ext| ext == "ndjson") {
            files.push(entry.path());
        }
    }
}

impl Drop for ShimFixture {
    fn drop(&mut self) {
        // Install directories are deliberately read-only. Make only this fixture removable.
        fn make_removable(path: &Path) {
            let Ok(metadata) = fs::symlink_metadata(path) else {
                return;
            };
            if metadata.file_type().is_symlink() {
                return;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut permissions = metadata.permissions();
                permissions.set_mode(0o700);
                let _ = fs::set_permissions(path, permissions);
            }
            if metadata.is_dir() {
                if let Ok(entries) = fs::read_dir(path) {
                    for entry in entries.flatten() {
                        make_removable(&entry.path());
                    }
                }
            }
        }
        make_removable(&self.base);
        let _ = fs::remove_dir_all(&self.base);
        if !self.home.starts_with(&self.base) {
            make_removable(&self.home);
            let _ = fs::remove_dir_all(&self.home);
        }
    }
}

/// Resolve an optional runtime. Required CI runtimes fail rather than silently skip.
pub fn require(id: &str, program: &str) -> Option<PathBuf> {
    let name = std::ffi::OsStr::new(program);
    let candidate = Path::new(name);
    let mut candidates = Vec::new();
    if candidate.components().count() > 1 {
        candidates.push(candidate.to_path_buf());
    } else if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            candidates.push(dir.join(name));
            #[cfg(windows)]
            if candidate.extension().is_none() {
                for extension in ["exe", "cmd", "bat"] {
                    candidates.push(dir.join(format!("{program}.{extension}")));
                }
            }
        }
    }
    let found = candidates.into_iter().find(|path| {
        let Ok(metadata) = fs::metadata(path) else {
            return false;
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            metadata.is_file()
        }
    });
    if found.is_none() {
        let required = format!(
            "STOOP_REQUIRE_SHIM_{}",
            id.to_ascii_uppercase().replace('-', "_")
        );
        assert!(
            std::env::var_os(&required).is_none(),
            "{program} is required by {required}"
        );
        eprintln!("{id}: skipped, {program} is unavailable");
    }
    found
}

/// Whether the selected host tracer can run; a required DTrace never silently skips.
pub fn tracer() -> bool {
    #[cfg(target_os = "macos")]
    {
        let required = std::env::var_os("STOOP_REQUIRE_DTRACE").is_some();
        let requested = std::env::var("STOOP_MACOS_TRACE").as_deref() == Ok("dtrace");
        let usable = requested
            && Command::new("sudo")
                .args(["-n", "/usr/sbin/dtrace", "-V"])
                .output()
                .is_ok_and(|output| output.status.success());
        assert!(
            !required || usable,
            "STOOP_REQUIRE_DTRACE requires STOOP_MACOS_TRACE=dtrace and usable sudo -n dtrace"
        );
        if !usable {
            eprintln!("shim tracer tests skipped: opt-in DTrace is unavailable");
        }
        usable
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert!(
            std::env::var_os("STOOP_REQUIRE_DTRACE").is_none(),
            "DTrace is required on a non-macOS host"
        );
        let supported = cfg!(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ));
        if !supported {
            eprintln!("shim tracer tests skipped: this host has no recording tracer");
        }
        supported
    }
}

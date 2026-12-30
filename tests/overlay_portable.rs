//! Portable recording (`STOOP_PORTABLE`): a macOS run records only what Linux would also do.
#![cfg(target_os = "macos")]

mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

static NEXT: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());
const REFUSED: &str = "stoop: portable pass refused: ";

/// A checkout under `repo`, with the script, the allowed list and the store beside it.
struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-portable-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(path.join("repo")).unwrap();
        let path = fs::canonicalize(path).unwrap();
        fs::write(path.join("repo/foo.txt"), "foo\n").unwrap();
        fs::write(
            path.join("allow"),
            "/bin/bash\n/bin/cat\n/usr/bin/stat\n/usr/bin/curl\n",
        )
        .unwrap();
        Self(path)
    }

    /// Runs `script` with `stoop sh`; returns the exit status, stdout, stderr and the proofs.
    fn sh(&self, script: &str, portable: bool) -> (i32, String, String, String) {
        fs::write(self.0.join("script.sh"), script).unwrap();
        let store = self.0.join("store");
        let _ = fs::remove_dir_all(&store);
        let mut command = support::stoop();
        command
            .arg("sh")
            .arg(self.0.join("script.sh"))
            .current_dir(self.0.join("repo"))
            .env("PATH", "/bin:/usr/bin")
            .env("STOOP_STORE", &store)
            .env_remove("STOOP_PORTABLE")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_FULL")
            .env_remove("GITHUB_ACTIONS");
        if portable {
            command.env("STOOP_PORTABLE", self.0.join("allow"));
        }
        let out = command.output().unwrap();
        let proofs = fs::read_dir(store.join("proofs"))
            .into_iter()
            .flatten()
            .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
            proofs,
        )
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn serial() -> Option<std::sync::MutexGuard<'static, ()>> {
    (support::observer() == support::Observer::Overlay).then(|| {
        SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    })
}

#[test]
fn another_spelling_is_absent_and_recorded_so() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    // The exact name is read first, so a client cache could answer the others.
    let script = "cat foo.txt\ncat Foo.txt || echo absent\nstat FOO.TXT || echo absent\n";
    let (status, stdout, stderr, proofs) = w.sh(script, true);
    assert_eq!(status, 0, "{stderr}");
    assert_eq!(stdout, "foo\nabsent\nabsent\n", "{stderr}");
    for name in ["Foo.txt", "FOO.TXT"] {
        let recorded = format!(r#""path":"{name}","id":"a""#);
        assert!(proofs.contains(&recorded), "{name}: {stderr}\n{proofs}");
    }
}

#[test]
fn a_write_to_another_spelling_refuses_and_behaves_as_it_would_natively() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let (status, stdout, stderr, proofs) = w.sh("echo more >>Foo.txt\ncat foo.txt\n", true);
    assert_eq!(status, 0, "{stderr}");
    assert_eq!(stdout, "foo\nmore\n", "{stderr}");
    assert!(stderr.contains(REFUSED) && proofs.is_empty(), "{stderr}");
}

#[test]
fn reading_a_native_binary_refuses_and_names_it() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    fs::copy("/usr/bin/true", w.0.join("repo/tool")).unwrap();
    fs::write(w.0.join("repo/addon.node"), "text").unwrap();
    for name in ["tool", "addon.node"] {
        let (status, _, stderr, proofs) = w.sh(&format!("cat {name} >/dev/null\n"), true);
        assert_eq!(status, 0, "{stderr}");
        let line = stderr.lines().find(|line| line.starts_with(REFUSED));
        assert!(line.is_some_and(|line| line.ends_with(name)), "{stderr}");
        assert!(proofs.is_empty(), "{stderr}");
    }
}

#[test]
fn an_allowed_package_version_may_be_read_but_not_written() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let allow = fs::read_to_string(w.0.join("allow")).unwrap();
    fs::write(
        w.0.join("allow"),
        format!("{allow}native @tool/darwin@1.2.3\n"),
    )
    .unwrap();
    let package = w.0.join("repo/node_modules/@tool/darwin");
    fs::create_dir_all(package.join("bin")).unwrap();
    fs::copy("/usr/bin/true", package.join("bin/tool")).unwrap();
    let install = |version: &str| {
        fs::write(
            package.join("package.json"),
            format!(r#"{{"name":"@tool/darwin","version":"{version}"}}"#),
        )
        .unwrap();
    };
    let read = "cat node_modules/@tool/darwin/bin/tool >/dev/null\n";

    install("1.2.3");
    let (status, _, stderr, proofs) = w.sh(read, true);
    assert_eq!(status, 0, "{stderr}");
    assert!(!stderr.contains(REFUSED) && !proofs.is_empty(), "{stderr}");

    let write = "printf '\\177ELF\\002\\001\\001\\000' >node_modules/@tool/darwin/bin/new\n";
    let (_, _, stderr, proofs) = w.sh(write, true);
    assert!(stderr.contains(REFUSED) && proofs.is_empty(), "{stderr}");

    install("1.2.4");
    let (status, _, stderr, proofs) = w.sh(read, true);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("@tool/darwin@1.2.4"), "{stderr}");
    assert!(proofs.is_empty(), "{stderr}");
}

#[test]
fn a_report_allows_the_known_native_families_and_lists_what_was_read() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let report = w.0.join("report");
    let allow = fs::read_to_string(w.0.join("allow")).unwrap();
    fs::write(
        w.0.join("allow"),
        format!("{allow}report {}\n", report.display()),
    )
    .unwrap();
    let package = w.0.join("repo/node_modules/@esbuild/darwin-arm64");
    fs::create_dir_all(package.join("bin")).unwrap();
    fs::copy("/usr/bin/true", package.join("bin/esbuild")).unwrap();
    fs::write(
        package.join("package.json"),
        r#"{"name":"@esbuild/darwin-arm64","version":"0.28.1"}"#,
    )
    .unwrap();

    let read = "cat node_modules/@esbuild/darwin-arm64/bin/esbuild >/dev/null\n";
    let (status, _, stderr, proofs) = w.sh(read, true);
    assert_eq!(status, 0, "{stderr}");
    assert!(!stderr.contains(REFUSED) && !proofs.is_empty(), "{stderr}");
    let listed = fs::read_to_string(&report).unwrap();
    let executable = package.join("bin/esbuild");
    let digest = blake3::hash(&fs::read(&executable).unwrap())
        .to_hex()
        .to_string();
    assert_eq!(
        listed.lines().filter(|line| *line == "ran").count(),
        1,
        "{listed}"
    );
    assert!(
        listed.lines().any(|line| {
            let fields: Vec<_> = line.split('\t').collect();
            fields.len() == 4
                && fields[0] == "native"
                && fields[1] == digest
                && fields[2] == "@esbuild/darwin-arm64@0.28.1"
                && fields[3] == executable.to_str().unwrap()
        }),
        "{listed}"
    );
}

#[test]
fn unavailable_overlay_does_not_launch_or_record() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let report = w.0.join("report");
    let allow = fs::read_to_string(w.0.join("allow")).unwrap();
    fs::write(
        w.0.join("allow"),
        format!("{allow}report {}\n", report.display()),
    )
    .unwrap();
    let script = w.0.join("script.sh");
    fs::write(&script, "echo ran > side-effect\n").unwrap();
    let store = w.0.join("store");
    let mut command = support::stoop();
    command
        .arg("sh")
        .arg(script)
        .current_dir(w.0.join("repo"))
        .env("PATH", "/bin:/usr/bin")
        .env("STOOP_STORE", &store)
        .env("STOOP_PORTABLE", w.0.join("allow"))
        .env_remove("STOOP_OFF")
        .env_remove("STOOP_FULL")
        .env_remove("GITHUB_ACTIONS");
    support::fail_overlay_start(&mut command, &w.0);
    let output = command.output().unwrap();
    assert!(!output.status.success());
    assert!(!w.0.join("repo/side-effect").exists());
    assert!(!report.exists() || fs::read_to_string(report).unwrap().is_empty());
    assert_eq!(
        fs::read_dir(store.join("proofs"))
            .into_iter()
            .flatten()
            .count(),
        0
    );
}

#[test]
fn a_native_header_written_in_pieces_refuses() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let script = "printf '\\177' >tool\nprintf 'ELF\\002\\001\\001\\000' >>tool\n";
    let (status, _, stderr, proofs) = w.sh(script, true);
    assert_eq!(status, 0, "{stderr}");
    let line = stderr.lines().find(|line| line.starts_with(REFUSED));
    assert!(line.is_some_and(|line| line.ends_with("tool")), "{stderr}");
    assert!(proofs.is_empty(), "{stderr}");
}

#[test]
fn only_listed_programs_and_loopback_are_reachable() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nloopback");
        }
    });
    // 192.0.2.1 is reserved for documentation; the refusal is immediate, a timeout is not.
    let script = format!(
        "curl -sS -m5 http://localhost:{port}/\necho\n\
         curl -sv -m5 http://192.0.2.1/ 2>&1 || true\n\
         /usr/bin/uname || echo unlisted-denied\n"
    );
    let (status, stdout, stderr, _) = w.sh(&script, true);
    assert_eq!(status, 0, "{stderr}");
    assert!(stdout.starts_with("loopback\n"), "{stdout}\n{stderr}");
    assert!(stdout.contains("Operation not permitted"), "{stdout}");
    assert!(stdout.ends_with("unlisted-denied\n"), "{stdout}\n{stderr}");

    // Without the variable nothing is confined.
    let (status, stdout, stderr, proofs) = w.sh("/usr/bin/uname\n", false);
    assert_eq!((status, stdout.as_str()), (0, "Darwin\n"), "{stderr}");
    assert!(!proofs.is_empty(), "{stderr}");
}

#[test]
fn an_unlisted_shell_is_refused_without_running_the_command() {
    let Some(_serial) = serial() else { return };
    let w = Workspace::new();
    fs::write(w.0.join("allow"), "/bin/cat\n").unwrap();
    let (status, stdout, stderr, proofs) = w.sh("cat foo.txt\nexit 7\n", true);
    assert_eq!((status, stdout.as_str()), (126, ""), "{stderr}");
    let refused = format!("{REFUSED}/bin/bash is not in the allowed list");
    assert!(stderr.contains(&refused), "{stderr}");
    assert!(stderr.contains("the command was not started"), "{stderr}");
    assert!(proofs.is_empty(), "{stderr}");
}

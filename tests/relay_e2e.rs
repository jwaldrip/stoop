#![cfg(unix)]

mod support;
use support::ClearStoopEnv;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
const TOKEN: &str = "relay-test-secret-request-token";
const REQUEST_URL: &str = "https://example.actions.githubusercontent.com/private-request-url";
const SERVICE_URL: &str = "http://127.0.0.1:1";

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
}

impl Fixture {
    fn new(authenticated: bool) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-relay-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root.join(".git")).unwrap();
        let socket = root.join("stoop/relay.sock");
        let fixture = Self { root, socket };
        let mut command = fixture.command();
        command.args(["relay", "start", "--url", SERVICE_URL]);
        command.env("INPUT_PASS_URL", SERVICE_URL);
        if authenticated {
            command
                .env("ACTIONS_ID_TOKEN_REQUEST_URL", REQUEST_URL)
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", TOKEN);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fixture
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        command
            .clear_stoop_env()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("HOME", &self.root)
            .env("TMPDIR", &self.root)
            .env("STOOP_STORE", self.root.join("store"))
            .env("STOOP_REPORT", "off")
            .current_dir(&self.root)
            .env("RUNNER_TEMP", &self.root)
            .env("STOOP_PASS", &self.socket)
            .env("STOOP_PASS_MODE", "on");
        command
    }

    fn request(&self, request: Value) -> Value {
        let mut stream = UnixStream::connect(&self.socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let bytes = serde_json::to_vec(&request).unwrap();
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&bytes).unwrap();
        let mut len = [0; 4];
        stream.read_exact(&mut len).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(len) as usize];
        stream.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.command().args(["relay", "stop"]).output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn fork_is_unauthenticated_and_runs_the_command() {
    let fixture = Fixture::new(false);
    let metadata = fs::symlink_metadata(&fixture.socket).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    let reply = fixture.request(json!({"op":"pathsets", "key":"fork"}));
    assert_eq!(reply["type"], "error");
    assert_eq!(reply["code"], "unauthenticated");
    let output = fixture
        .command()
        .args(["run", "--", "/bin/echo", "fork ran"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("fork ran"));
}

#[test]
fn occupied_socket_symlink_does_not_change_its_target() {
    use std::os::unix::fs::symlink;
    let root = std::env::temp_dir().join(format!(
        "stoop-relay-symlink-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let directory = root.join("stoop");
    fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
    let target = root.join("target");
    fs::write(&target, b"preserved").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&target, directory.join("relay.sock")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .args(["relay", "start", "--url", SERVICE_URL])
        .env("RUNNER_TEMP", &root)
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
        .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read(&target).unwrap(), b"preserved");
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o644);
    assert!(fs::symlink_metadata(directory.join("relay.sock"))
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn relay_start_fails_when_curl_is_missing() {
    let root = std::env::temp_dir().join(format!(
        "stoop-relay-no-curl-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_stoop"))
        .args(["relay", "start", "--url", SERVICE_URL])
        .env("RUNNER_TEMP", &root)
        .env("PATH", &root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot find curl"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn another_binary_can_reach_the_same_uid_relay() {
    let fixture = Fixture::new(true);
    let reply = fixture.request(json!({
        "op":"publish",
        "publication_id":"1".repeat(32),
        "offset":0,
        "total":2,
        "required_blobs":["0".repeat(64),"1".repeat(64)],
        "envelope":{
            "key":"key",
            "signature":format!("s-{}", "2".repeat(64)),
            "pathset":{"id":format!("ps-{}", "0".repeat(64)),"blob_hash":"0".repeat(64)},
            "content":format!("c-{}", "3".repeat(64)),
            "proof_hash":"1".repeat(64),
            "created":1,
            "duration_ms":null
        }
    }));
    assert_eq!(reply["type"], "error");
    assert_eq!(reply["code"], "invalid");
}

#[test]
fn same_uid_other_binary_can_publish_through_the_relay() {
    let root = std::env::temp_dir().join(format!(
        "stoop-relay-publish-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(root.join(".git")).unwrap();
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    let curl = bin.join("curl");
    fs::write(
        &curl,
        "#!/bin/sh\nconfig=$(/bin/cat)\ncase \"$config\" in\n  *actions.githubusercontent.com*) printf '%s\\n200' '{\"value\":\"header.payload.signature\"}' ;;\n  *blobs:missing*) printf '%s\\n200' '{\"exists\":true,\"url\":null,\"headers\":{}}' ;;\n  */v1/passes*) printf '\\n204' ;;\n  *) printf '\\n404' ;;\nesac\n",
    ).unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let fixture = Fixture {
        socket: root.join("stoop/relay.sock"),
        root,
    };
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let output = fixture
        .command()
        .args(["relay", "start", "--url", SERVICE_URL])
        .env("RUNNER_TEMP", ".")
        .env("PATH", path)
        .env("ACTIONS_ID_TOKEN_REQUEST_URL", REQUEST_URL)
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let pathset_hash = blake3::hash(b"[]").to_hex().to_string();
    let proof_hash = blake3::hash(b"proof").to_hex().to_string();
    for (hash, bytes, encoded) in [
        (&pathset_hash, b"[]".as_slice(), "W10"),
        (&proof_hash, b"proof".as_slice(), "cHJvb2Y"),
    ] {
        let response = fixture.request(json!({
            "op":"blob_put", "hash":hash, "offset":0, "total":bytes.len(), "data":encoded
        }));
        assert_eq!(response["type"], "ok");
    }
    let mut required = vec![pathset_hash.clone(), proof_hash.clone()];
    required.sort();
    let response = fixture.request(json!({
        "op":"publish", "publication_id":"1".repeat(32), "offset":0,
        "total":required.len(), "required_blobs":required,
        "envelope":{
            "key":"key", "signature":format!("s-{}", "2".repeat(64)),
            "pathset":{"id":format!("ps-{pathset_hash}"), "blob_hash":pathset_hash},
            "content":format!("c-{}", "3".repeat(64)),
            "proof_hash":proof_hash, "created":1, "duration_ms":null
        }
    }));
    assert_eq!(response["type"], "queued");
    let output = fixture.command().args(["relay", "flush"]).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("published 1"));
}

#[test]
fn only_an_unknown_operation_gets_an_unsupported_reply() {
    let fixture = Fixture::new(false);
    assert_eq!(
        fixture.request(json!({"op":"future_candidates","queries":[]})),
        json!({"type":"error","code":"unsupported","message":"relay does not support this request"})
    );
    for malformed in [
        json!({"op":"batch_candidates","queries":[{"key":"k"}],"deadline_ms":5000}),
        json!({"op":"batch_candidates","queries":[{"key":"k","cursor":null}]}),
        json!({"op":"candidates","key":false}),
        json!({"op":"flush"}),
    ] {
        let mut stream = UnixStream::connect(&fixture.socket).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let data = serde_json::to_vec(&malformed).unwrap();
        stream
            .write_all(&(data.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&data).unwrap();
        assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    }
}

#[test]
fn incomplete_frame_has_an_absolute_deadline() {
    let fixture = Fixture::new(false);
    let mut stream = UnixStream::connect(&fixture.socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream.write_all(&1024u32.to_be_bytes()).unwrap();
    let mut writer = stream.try_clone().unwrap();
    let started = Instant::now();
    let trickle = std::thread::spawn(move || {
        for _ in 0..32 {
            std::thread::sleep(Duration::from_millis(250));
            if writer.write_all(b" ").is_err() {
                break;
            }
        }
    });
    let mut byte = [0u8; 1];
    let result = stream.read(&mut byte);
    assert!(
        matches!(&result, Ok(0))
            || result
                .as_ref()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionReset)
    );
    assert!(started.elapsed() < Duration::from_secs(7));
    trickle.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn daemon_leaves_the_checkout_and_keeps_credentials_and_service_url_private() {
    use std::os::fd::AsRawFd;
    let fixture = Fixture::new(true);
    let stream = UnixStream::connect(&fixture.socket).unwrap();
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    assert_eq!(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                credentials.as_mut_ptr().cast(),
                &mut len,
            )
        },
        0
    );
    let pid = unsafe { credentials.assume_init() }.pid;
    let cwd = fs::read_link(format!("/proc/{pid}/cwd")).unwrap();
    assert!(!cwd.starts_with(fixture.root.canonicalize().unwrap()));
    for name in ["cmdline", "environ"] {
        let contents = fs::read(format!("/proc/{pid}/{name}")).unwrap();
        for secret in [TOKEN, REQUEST_URL, SERVICE_URL] {
            assert!(
                !contents
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "{name} exposed a relay credential or URL"
            );
        }
    }
}

#[test]
fn stopped_relay_fails_open_without_changing_exit_status() {
    let fixture = Fixture::new(false);
    let stopped = fixture.command().args(["relay", "stop"]).output().unwrap();
    assert!(
        stopped.status.success(),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let start = Instant::now();
    let output = fixture
        .command()
        .args(["run", "--", "/bin/echo", "relay down ran"])
        .output()
        .unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("relay down ran"));
}

#[cfg(target_os = "linux")]
#[test]
fn traced_child_does_not_inherit_relay_credentials_or_url() {
    let fixture = Fixture::new(false);
    let checkout = fixture.root.join("checkout");
    fs::create_dir(&checkout).unwrap();
    support::git(&checkout, &["init", "-q"]);
    fs::write(checkout.join("input"), b"relay-child\n").unwrap();
    support::git(&checkout, &["add", "--", "input"]);
    let output = fixture
        .command()
        .current_dir(&checkout)
        .env("STOOP_PASS_MODE", "off")
        .env("ACTIONS_ID_TOKEN_REQUEST_URL", REQUEST_URL)
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", TOKEN)
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "env-check",
            "--",
            "/bin/sh",
            "-c",
            "cat input && exec /usr/bin/env",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.starts_with(b"relay-child\n"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("stoop: recorded ")),
        "expected a recorded child: {}",
        stderr
            .lines()
            .find(|line| line.starts_with("stoop: not "))
            .unwrap_or("no refusal reported")
    );
    for secret in [TOKEN, REQUEST_URL, SERVICE_URL] {
        assert!(!output
            .stdout
            .windows(secret.len())
            .any(|window| window == secret.as_bytes()));
    }
}

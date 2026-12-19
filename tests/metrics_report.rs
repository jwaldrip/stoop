#![cfg(unix)]

mod support;
use support::ClearStoopEnv;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    root: PathBuf,
    temp: PathBuf,
    oidc: Capture,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-private-marker-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let temp = root.join("runner");
        fs::create_dir_all(root.join("work")).unwrap();
        support::git(&root.join("work"), &["init", "-q"]);
        fs::create_dir(&temp).unwrap();
        let bin = root.join("fixture-curl");
        fs::create_dir(&bin).unwrap();
        let curl = bin.join("curl");
        fs::write(&curl, r##"#!/bin/bash
args=()
for arg in "$@"; do
    if [ "$arg" = "=https" ]; then args+=("=http,https"); else args+=("$arg"); fi
done
/usr/bin/sed "s|https://pipelines.actions.githubusercontent.com/token|${STOOP_TEST_OIDC_ENDPOINT}|g" | /usr/bin/curl "${args[@]}"
"##).unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            temp,
            oidc: Capture::new(200),
        }
    }
    fn command(&self, url: &str) -> Command {
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("fixture-curl").display()),
            )
            .env("HOME", &self.root)
            .current_dir(self.root.join("work"))
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &self.temp)
            .env("GITHUB_SERVER_URL", "https://planted-host.example")
            .env("GITHUB_REPOSITORY", "planted-owner/planted-repo")
            .env(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "https://pipelines.actions.githubusercontent.com/token?api-version=2",
            )
            .env("STOOP_TEST_OIDC_ENDPOINT", &self.oidc.url)
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-secret-token")
            .env("STOOP_REPORT_URL", url)
            .env("PLANTED_ENV_NAME", "planted-env-value");
        command
    }
    fn state(&self) -> PathBuf {
        self.temp.join("stoop/metrics-job-v1.json")
    }
    fn seed(&self) {
        let directory = self.temp.join("stoop");
        fs::create_dir_all(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let state = json!({"v":1,"report":"0123456789abcdef0123456789abcdef","project":"d5ff5842e5e50453552bd60a9cc2518eb1ee4b6458f0b51ffaf35990b010eaa1","seq":2,"acked":0,"off":false,"attempts":0,"failures":0,"last_attempt":0,"counters":{"checks":2,"skipped":1,"skipped_unknown":0,"saved_ms":200,"overhead_ms":5,"largest_saved_ms":200,"longest_unchanged_s":3,"inputs_checked":4}});
        fs::write(self.state(), serde_json::to_vec(&state).unwrap()).unwrap();
        fs::set_permissions(self.state(), fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn timing(&self, value: &Value) {
        let path = self.temp.join("stoop/metrics-job-v1-timing.json");
        fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn cli(&self, server: &Capture, args: &[&str]) -> Output {
        self.command(&server.url)
            .env("STOOP_REPORT", "end")
            .args(args)
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct Capture {
    url: String,
    bytes: Arc<Mutex<Vec<Vec<u8>>>>,
    status: Arc<AtomicU16>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Capture {
    fn new(status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/v1/reports", listener.local_addr().unwrap());
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let code = Arc::new(AtomicU16::new(status));
        let stop = Arc::new(AtomicBool::new(false));
        let (saved, status, done) = (bytes.clone(), code.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        socket.set_nonblocking(false).unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut request = Vec::new();
                        let mut buf = [0; 4096];
                        loop {
                            match socket.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => request.extend_from_slice(&buf[..n]),
                            }
                            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head = String::from_utf8_lossy(&request[..end]);
                                let length = head
                                    .lines()
                                    .find_map(|line| {
                                        line.split_once(':').and_then(|(key, value)| {
                                            key.eq_ignore_ascii_case("content-length")
                                                .then(|| value.trim().parse::<usize>().ok())
                                                .flatten()
                                        })
                                    })
                                    .unwrap_or(0);
                                if request.len() >= end + 4 + length {
                                    break;
                                }
                            }
                        }
                        saved.lock().unwrap().push(request);
                        let code = status.load(Ordering::Relaxed);
                        if code == 0 {
                            thread::sleep(Duration::from_millis(2200));
                        } else {
                            let body = if code == 201 {
                                vec![b'x'; 9000]
                            } else if code == 200 {
                                br#"{"value":"header.payload.signature"}"#.to_vec()
                            } else if code == 203 {
                                br#"{"value":"request-secret-token.invalid.jwt.extra"}"#.to_vec()
                            } else {
                                Vec::new()
                            };
                            let reply = format!("HTTP/1.1 {code} Result\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = socket.write_all(reply.as_bytes());
                            let _ = socket.write_all(&body);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            url,
            bytes,
            status: code,
            stop,
            thread: Some(thread),
        }
    }
    fn requests(&self) -> Vec<Vec<u8>> {
        self.bytes.lock().unwrap().clone()
    }
}
impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}
fn body(request: &[u8]) -> &str {
    let start = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("incomplete request: {:?}", String::from_utf8_lossy(request)))
        + 4;
    std::str::from_utf8(&request[start..]).unwrap()
}
fn success(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

#[test]
fn end_sends_once_with_exact_body_and_no_private_data() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    fs::write(fixture.root.join("work/.git/config"), b"[remote \"origin\"]\nurl = https://planted-user:planted-tok3n@github.com/example/repo.git\n").unwrap();
    let dry = fixture.cli(&server, &["report", "--dry-run"]);
    success(&dry);
    assert!(server.requests().is_empty());
    assert!(fixture.oidc.requests().is_empty());
    assert!(stderr(&dry).contains("with a GitHub OIDC token"));
    let sent = fixture.cli(&server, &["report"]);
    success(&sent);
    let requests = server.requests();
    let token_requests = fixture.oidc.requests();
    assert_eq!(token_requests.len(), 1);
    let token_request = String::from_utf8_lossy(&token_requests[0]);
    assert!(token_request.contains("api-version=2&audience=http%3A%2F%2F127.0.0.1%3A"));
    assert!(token_request.contains("%2Fv1%2Freports"));
    assert!(token_request.contains("Authorization: Bearer request-secret-token"));
    assert!(String::from_utf8_lossy(&requests[0])
        .contains("Authorization: Bearer header.payload.signature"));
    for output in [&dry, &sent] {
        for secret in ["request-secret-token", "header.payload.signature"] {
            assert!(!stderr(output).contains(secret));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
        }
    }
    assert_eq!(requests.len(), 1);
    let payload = body(&requests[0]);
    assert!(stderr(&dry).contains(payload));
    assert!(stderr(&sent).contains(payload));
    let schema: Value =
        serde_json::from_str(include_str!("../collector/schema/metrics-report-v1.json")).unwrap();
    let mut last = 0;
    for field in schema["fields"].as_array().unwrap() {
        let needle = format!("\"{}\":", field["name"].as_str().unwrap());
        let next = payload.find(&needle).unwrap();
        assert!(next >= last, "{payload}");
        last = next + needle.len();
    }
    let decoded: Value = serde_json::from_str(payload).unwrap();
    assert_eq!(decoded.as_object().unwrap().len(), 13);
    assert_eq!(decoded["source"], "github-actions");
    assert_eq!(decoded["checks"], 2);
    for marker in [
        "stoop-private-marker",
        "planted-env-value",
        "PLANTED_ENV_NAME",
        "planted-host.example",
        "planted-owner",
        "planted-repo",
        "planted-user",
        "planted-tok3n",
    ] {
        assert!(!String::from_utf8_lossy(&requests[0]).contains(marker));
        assert!(!stderr(&dry).contains(marker));
        assert!(!stderr(&sent).contains(marker));
    }
    let second = fixture.cli(&server, &["report"]);
    success(&second);
    assert!(stderr(&second).contains("nothing to send"));
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn timed_report_wire_is_optional_and_rejects_incomplete_history() {
    let timing =
        json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300});
    let cases = [
        (Some(timing.clone()), Some(300)),
        (None, None),
        (
            Some(
                json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":1,"baseline_ms":300}),
            ),
            None,
        ),
        (
            Some(
                json!({"v":1,"report":"1123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300}),
            ),
            None,
        ),
        (
            Some(
                json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":1209600001_u64}),
            ),
            None,
        ),
        (
            Some(
                json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":199}),
            ),
            None,
        ),
        (
            Some(
                json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300,"extra":true}),
            ),
            None,
        ),
    ];
    for (timing, expected) in cases {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        if let Some(value) = timing {
            fixture.timing(&value);
        }
        let dry = fixture.cli(&server, &["report", "--dry-run"]);
        success(&dry);
        let sent = fixture.cli(&server, &["report"]);
        success(&sent);
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let wire = body(&requests[0]);
        let decoded: Value = serde_json::from_str(wire).unwrap();
        assert_eq!(decoded.get("baseline_ms").and_then(Value::as_u64), expected);
        assert!(decoded.get("work_ms").is_none());
        assert_eq!(
            decoded.as_object().unwrap().len(),
            if expected.is_some() { 14 } else { 13 }
        );
        assert!(stderr(&dry).contains(wire));
        if expected.is_some() {
            assert!(wire.ends_with(",\"baseline_ms\":300}"));
        }
    }
}

#[test]
fn work_timing_is_optional_validated_and_canonical() {
    for (baseline, work, expected) in [
        (300, 100, Some(100)),
        (300, 101, None),
        (300, 301, None),
        (199, 0, None),
    ] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        fixture.timing(&json!({
            "v": 2, "report": "0123456789abcdef0123456789abcdef",
            "checks": 2, "baseline_ms": baseline, "work_ms": work
        }));
        let dry = fixture.cli(&server, &["report", "--dry-run"]);
        success(&dry);
        let sent = fixture.cli(&server, &["report"]);
        success(&sent);
        let requests = server.requests();
        let wire = body(&requests[0]);
        let value: Value = serde_json::from_str(wire).unwrap();
        assert_eq!(value.get("work_ms").and_then(Value::as_u64), expected);
        if let Some(work) = expected {
            assert!(wire.ends_with(&format!(",\"baseline_ms\":{baseline},\"work_ms\":{work}}}")));
        } else if baseline >= 200 {
            assert!(wire.ends_with(&format!(",\"baseline_ms\":{baseline}}}")));
        } else {
            assert!(value.get("baseline_ms").is_none());
        }
        assert!(stderr(&dry).contains(wire));
    }
}

#[test]
fn successive_reports_replace_the_complete_work_total() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    fixture.timing(&json!({
        "v": 2, "report": "0123456789abcdef0123456789abcdef",
        "checks": 2, "baseline_ms": 300, "work_ms": 100
    }));
    success(&fixture.cli(&server, &["report"]));
    let mut state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    state["seq"] = json!(3);
    state["counters"]["checks"] = json!(3);
    fs::write(fixture.state(), serde_json::to_vec(&state).unwrap()).unwrap();
    fixture.timing(&json!({
        "v": 2, "report": "0123456789abcdef0123456789abcdef",
        "checks": 3, "baseline_ms": 420, "work_ms": 220
    }));
    success(&fixture.cli(&server, &["report"]));
    let requests = server.requests();
    assert_eq!(requests.len(), 2);
    let first: Value = serde_json::from_str(body(&requests[0])).unwrap();
    let second: Value = serde_json::from_str(body(&requests[1])).unwrap();
    assert_eq!(
        (first["seq"].as_u64(), second["seq"].as_u64()),
        (Some(2), Some(3))
    );
    assert_eq!(
        (first["baseline_ms"].as_u64(), first["work_ms"].as_u64()),
        (Some(300), Some(100))
    );
    assert_eq!(
        (second["baseline_ms"].as_u64(), second["work_ms"].as_u64()),
        (Some(420), Some(220))
    );
}

#[test]
fn no_skip_work_must_equal_full() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    let mut state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    state["counters"]["skipped"] = json!(0);
    state["counters"]["saved_ms"] = json!(0);
    state["counters"]["largest_saved_ms"] = json!(0);
    fs::write(fixture.state(), serde_json::to_vec(&state).unwrap()).unwrap();
    fixture.timing(&json!({
        "v": 2, "report": "0123456789abcdef0123456789abcdef",
        "checks": 2, "baseline_ms": 300, "work_ms": 299
    }));
    success(&fixture.cli(&server, &["report"]));
    let requests = server.requests();
    let value: Value = serde_json::from_str(body(&requests[0])).unwrap();
    assert_eq!(value["baseline_ms"], 300);
    assert!(value.get("work_ms").is_none());
}

#[test]
fn corrupt_timing_and_unknown_skips_do_not_break_legacy_reporting() {
    for corrupt_file in [true, false] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        if corrupt_file {
            let path = fixture.temp.join("stoop/metrics-job-v1-timing.json");
            fs::write(&path, b"{broken").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        } else {
            fixture.timing(&json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300}));
            let mut state: Value =
                serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
            state["counters"]["skipped_unknown"] = json!(1);
            state["counters"]["saved_ms"] = json!(0);
            state["counters"]["largest_saved_ms"] = json!(0);
            fs::write(fixture.state(), serde_json::to_vec(&state).unwrap()).unwrap();
        }
        let output = fixture.cli(&server, &["report"]);
        success(&output);
        let requests = server.requests();
        let decoded: Value = serde_json::from_str(body(&requests[0])).unwrap();
        assert_eq!(decoded["checks"], 2);
        assert!(decoded.get("baseline_ms").is_none());
    }
}

#[test]
fn custom_endpoint_and_fallback_keep_legacy_wire() {
    let server = Capture::new(503);
    let fixture = Fixture::new();
    fixture.seed();
    fixture.timing(
        &json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300}),
    );
    let dry = fixture
        .command("https://custom.example/v1/reports")
        .env("STOOP_REPORT", "end")
        .args(["report", "--dry-run"])
        .output()
        .unwrap();
    success(&dry);
    assert!(!stderr(&dry).contains("baseline_ms"));
    let sent = fixture.cli(&server, &["report"]);
    success(&sent);
    let stdout = String::from_utf8_lossy(&sent.stdout);
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("stoop: metrics-v1 "))
        .unwrap();
    let legacy: Value = serde_json::from_str(line).unwrap();
    assert_eq!(legacy.as_object().unwrap().len(), 13);
    assert!(legacy.get("baseline_ms").is_none());
    assert!(body(&server.requests()[0]).contains("\"baseline_ms\":300"));
}

#[test]
fn pending_lines_include_only_complete_allowed_timing() {
    for (url, timing, unknown, has_timing) in [
        (
            "loopback",
            Some(
                json!({"v":2,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300,"work_ms":100}),
            ),
            false,
            true,
        ),
        (
            "https://custom.example/v1/reports",
            Some(
                json!({"v":2,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300,"work_ms":100}),
            ),
            false,
            false,
        ),
        (
            "loopback",
            Some(
                json!({"v":1,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300}),
            ),
            false,
            false,
        ),
        (
            "loopback",
            Some(
                json!({"v":2,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300,"work_ms":101}),
            ),
            false,
            false,
        ),
        (
            "loopback",
            Some(
                json!({"v":2,"report":"0123456789abcdef0123456789abcdef","checks":2,"baseline_ms":300,"work_ms":100}),
            ),
            true,
            false,
        ),
        ("loopback", None, false, false),
    ] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        if let Some(value) = timing {
            fixture.timing(&value);
        }
        if unknown {
            let mut state: Value =
                serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
            state["counters"]["skipped_unknown"] = json!(1);
            state["counters"]["saved_ms"] = json!(0);
            state["counters"]["largest_saved_ms"] = json!(0);
            fs::write(fixture.state(), serde_json::to_vec(&state).unwrap()).unwrap();
        }
        let endpoint = if url == "loopback" { &server.url } else { url };
        let output = fixture
            .command(endpoint)
            .env("STOOP_REPORT", "end")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .arg("report")
            .output()
            .unwrap();
        success(&output);
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), if has_timing { 2 } else { 1 });
        let base = lines[0].strip_prefix("stoop: metrics-v1 ").unwrap();
        let canonical: Value = serde_json::from_str(base).unwrap();
        assert_eq!(canonical.as_object().unwrap().len(), 13);
        if has_timing {
            let timed = lines[1].strip_prefix("stoop: metrics-v1-timed ").unwrap();
            assert_eq!(
                timed,
                format!(
                    "{},\"baseline_ms\":300,\"work_ms\":100}}",
                    base.strip_suffix('}').unwrap()
                )
            );
        }
        assert!(server.requests().is_empty());
        assert!(fixture.oidc.requests().is_empty());
    }
}

#[test]
fn missing_oidc_disables_reporting_without_network() {
    for dry in [false, true] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        let mut command = fixture.command(&server.url);
        command
            .env("STOOP_REPORT", "end")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .arg("report");
        if dry {
            command.arg("--dry-run");
        }
        let output = command.output().unwrap();
        success(&output);
        assert!(
            stderr(&output).contains("a stoop-report workflow can send its stoop: metrics-v1 line")
        );
        assert!(!stderr(&output).contains("grant id-token"));
        let stdout = String::from_utf8_lossy(&output.stdout);
        if dry {
            assert!(stdout.is_empty());
        } else {
            assert!(stdout.starts_with("stoop: metrics-v1 {"));
            assert!(stdout.ends_with("}\n"));
            assert_eq!(stdout.lines().count(), 1);
        }
        assert!(server.requests().is_empty());
        assert!(fixture.oidc.requests().is_empty());
        let later = fixture.cli(&server, &["report"]);
        success(&later);
        assert!(stderr(&later).is_empty());
        assert!(later.stdout.is_empty());
        assert!(fixture.oidc.requests().is_empty());
    }
}

#[test]
fn dry_run_and_send_reject_malformed_oidc_credentials_without_network() {
    let oversized = "x".repeat(8193);
    for (endpoint, token, reason) in [
        (
            "https://evil.example/token",
            "request-secret-token",
            "invalid token request URL",
        ),
        (
            "https://pipelines.actions.githubusercontent.com/token",
            "bad secret",
            "invalid token request credentials",
        ),
        (
            "https://pipelines.actions.githubusercontent.com/token",
            "bad\nsecret",
            "invalid token request credentials",
        ),
        (
            "https://pipelines.actions.githubusercontent.com/token",
            oversized.as_str(),
            "invalid token request credentials",
        ),
    ] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        let before = fs::read(fixture.state()).unwrap();
        let spy = fixture.root.join("spy");
        fs::create_dir(&spy).unwrap();
        let curl = spy.join("curl");
        fs::write(&curl, b"#!/bin/sh\nexit 77\n").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        for dry in [true, false] {
            let mut command = fixture.command(&server.url);
            command
                .env("PATH", &spy)
                .env("ACTIONS_ID_TOKEN_REQUEST_URL", endpoint)
                .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", token)
                .env("STOOP_REPORT", "end")
                .arg("report");
            if dry {
                command.arg("--dry-run");
            }
            let output = command.output().unwrap();
            success(&output);
            let message = stderr(&output);
            assert!(
                message.contains(&format!("OIDC token request failed: {reason}")),
                "{message}"
            );
            assert!(!message.contains("would send"));
            assert!(!message.contains(token));
            assert!(!String::from_utf8_lossy(&output.stdout).contains(token));
            assert!(server.requests().is_empty());
            assert!(fixture.oidc.requests().is_empty());
            if dry {
                assert_eq!(fs::read(fixture.state()).unwrap(), before);
            }
        }
    }
}

#[test]
fn untrusted_oidc_endpoints_never_receive_credentials() {
    for endpoint in [
        "http://127.0.0.1:12345/token",
        "https://evil.example/token",
        "https://pipelines.actions.githubusercontent.com.evil.example/token",
        "https://pipelines.actions.githubusercontent.com@evil.example/token",
        "https://pipelines.actions.githubusercontent.com:8443/token",
    ] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        let spy = fixture.root.join("spy");
        fs::create_dir(&spy).unwrap();
        let curl = spy.join("curl");
        fs::write(&curl, b"#!/bin/sh\nexit 77\n").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        let output = fixture
            .command(&server.url)
            .env("PATH", &spy)
            .env("ACTIONS_ID_TOKEN_REQUEST_URL", endpoint)
            .env("STOOP_REPORT", "end")
            .arg("report")
            .output()
            .unwrap();
        success(&output);
        assert!(stderr(&output).contains("OIDC token request failed: invalid token request URL"));
        assert!(!stderr(&output).contains("request-secret-token"));
        assert!(fixture.oidc.requests().is_empty());
        assert!(server.requests().is_empty());
    }
}

#[test]
fn oidc_failure_does_not_send_or_retry_http_errors() {
    for (code, reason) in [
        (401, "HTTP 401"),
        (202, "invalid token response"),
        (203, "invalid token response"),
        (201, "invalid token response"),
    ] {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        fixture.oidc.status.store(code, Ordering::Relaxed);
        let output = fixture.cli(&server, &["report"]);
        success(&output);
        assert!(stderr(&output).contains(&format!("OIDC token request failed: {reason}")));
        assert!(!stderr(&output).contains("request-secret-token"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("request-secret-token"));
        assert_eq!(fixture.oidc.requests().len(), 1);
        assert!(server.requests().is_empty());
        let state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
        assert_eq!(state["failures"], 1);
        assert_eq!(state["acked"], 0);
    }
}

#[test]
fn oidc_timeout_is_bounded_and_retried() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    fixture.oidc.status.store(0, Ordering::Relaxed);
    let started = std::time::Instant::now();
    let output = fixture.cli(&server, &["report"]);
    success(&output);
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(stderr(&output).contains("OIDC token request failed: timed out after 2s"));
    assert_eq!(fixture.oidc.requests().len(), 2);
    assert!(server.requests().is_empty());
}

#[test]
fn default_github_reports_and_failed_end_emits_once() {
    for status in [204, 400, 503] {
        let server = Capture::new(status);
        let fixture = Fixture::new();
        fixture.seed();
        let output = fixture
            .command(&server.url)
            .env("GITHUB_SERVER_URL", "https://GitHub.com/")
            .args(["report", "--quiet"])
            .output()
            .unwrap();
        success(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        if status == 503 {
            assert!(stdout.starts_with("stoop: metrics-v1 {"));
            assert_eq!(stdout.lines().count(), 1);
            assert_eq!(server.requests().len(), 2);
        } else {
            assert!(stdout.is_empty());
            assert_eq!(server.requests().len(), 1);
        }
        let second = fixture
            .command(&server.url)
            .env("GITHUB_SERVER_URL", "https://github.com")
            .args(["report", "--quiet"])
            .output()
            .unwrap();
        assert!(second.stdout.is_empty());
        assert!(!stderr(&second).contains("nothing to send"));
    }
}

#[test]
fn defaults_opt_out_and_non_actions_do_not_connect() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    let default = fixture
        .command(&server.url)
        .args(["report"])
        .output()
        .unwrap();
    success(&default);
    assert!(server.requests().is_empty());
    let blocked = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "on")
        .env("ACT", "true")
        .args(["report"])
        .output()
        .unwrap();
    success(&blocked);
    assert!(stderr(&blocked).contains("ACT is set"));
    assert!(server.requests().is_empty());
    let off = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "off")
        .args(["report"])
        .output()
        .unwrap();
    success(&off);
    let later = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "on")
        .args(["report"])
        .output()
        .unwrap();
    success(&later);
    assert!(server.requests().is_empty());
    let state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    assert_eq!(state["off"], true);
}

#[test]
fn do_not_track_sticks_and_untrusted_state_is_not_followed() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    success(
        &fixture
            .command(&server.url)
            .env("STOOP_REPORT", "on")
            .env("DO_NOT_TRACK", "1")
            .args(["report"])
            .output()
            .unwrap(),
    );
    success(&fixture.cli(&server, &["report"]));
    assert!(server.requests().is_empty());
    fs::remove_file(fixture.state()).unwrap();
    let outside = fixture.root.join("outside");
    fs::write(&outside, b"untouched").unwrap();
    symlink(&outside, fixture.state()).unwrap();
    success(&fixture.cli(&server, &["report"]));
    assert_eq!(fs::read(outside).unwrap(), b"untouched");
    assert!(server.requests().is_empty());
}

#[test]
fn collector_refusal_sticks_and_invalid_transport_is_not_used() {
    let server = Capture::new(410);
    let fixture = Fixture::new();
    fixture.seed();
    let first = fixture.cli(&server, &["report"]);
    success(&first);
    assert!(stderr(&first).contains("collector is not accepting reports"));
    server.status.store(204, Ordering::Relaxed);
    success(&fixture.cli(&server, &["report"]));
    assert_eq!(server.requests().len(), 1);
    let state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    assert_eq!(state["off"], true);

    let other = Fixture::new();
    other.seed();
    let invalid = other
        .command("http://127.0.0.1.example/v1/reports")
        .env("STOOP_REPORT", "end")
        .arg("report")
        .output()
        .unwrap();
    success(&invalid);
    assert!(stderr(&invalid).contains("invalid reporting URL"));
    let other = Fixture::new();
    other.seed();
    let no_curl = other
        .command(&server.url)
        .env("PATH", "/nonexistent")
        .env("STOOP_REPORT", "end")
        .arg("report")
        .output()
        .unwrap();
    success(&no_curl);
    assert!(stderr(&no_curl).contains("curl not found"));
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn report_rejects_bad_arguments() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    for args in [
        &["report", "--other"][..],
        &["report", "--dry-run", "--dry-run"][..],
    ] {
        assert_eq!(fixture.cli(&server, args).status.code(), Some(2));
    }
    assert!(server.requests().is_empty());
}

#[test]
fn off_and_passed_credentials_run_without_ci_timings() {
    let fixture = Fixture::new();
    for off in [true, false] {
        let mut command = fixture.command("http://127.0.0.1:1/v1/reports");
        command.env("STOOP_REPORT", "end").arg("run");
        if off {
            command.env("STOOP_OFF", "1");
        } else {
            command
                .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                .arg("--allow-id-token");
        }
        let output = command
            .args(["--key", "private", "--", "sh", "-c", "printf ran"])
            .output()
            .unwrap();
        success(&output);
        assert_eq!(output.stdout, b"ran");
        let log = stderr(&output);
        assert!(!log.contains("stoop: ci-time-"), "{log}");
        assert!(!log.contains("request-secret-token"));
    }
}

#[cfg(target_os = "linux")]
mod traced {
    use super::*;
    #[test]
    fn automatic_token_timeout_respects_job_deadline() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.oidc.status.store(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let output = fixture
            .command(&server.url)
            .env("STOOP_REPORT", "on")
            .args(["run", "--key", "oidc-timeout", "--", "true"])
            .output()
            .unwrap();
        success(&output);
        assert!(started.elapsed() < Duration::from_millis(3000));
        assert!(stderr(&output).contains("OIDC token request failed: timed out after 2s"));
        assert_eq!(fixture.oidc.requests().len(), 1);
        assert!(server.requests().is_empty());
    }

    #[test]
    fn complete_timing_tracks_real_run_and_known_skip_then_excludes_unknown() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        let run = || {
            let output = fixture.cli(
                &server,
                &["run", "--no-outputs", "--key", "timed", "--", "true"],
            );
            success(&output);
        };
        run();
        let first: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
        let timing_path = fixture.temp.join("stoop/metrics-job-v1-timing.json");
        let first_timing: Value = serde_json::from_slice(&fs::read(&timing_path).unwrap()).unwrap();
        assert_eq!(first_timing["checks"], first["counters"]["checks"]);

        let proof_path = fixture.root.join("work/.stoop/proofs/timed.json");
        let mut proof: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
        proof["proofs"][0]["duration_ms"] = json!(180_000);
        fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
        run();
        let known: Value = serde_json::from_slice(&fs::read(&timing_path).unwrap()).unwrap();
        assert_eq!(
            known["baseline_ms"].as_u64().unwrap(),
            first_timing["baseline_ms"].as_u64().unwrap() + 180_000
        );
        let dry = fixture.cli(&server, &["report", "--dry-run"]);
        assert!(stderr(&dry).contains(&format!("\"baseline_ms\":{}", known["baseline_ms"])));

        proof["proofs"][0]
            .as_object_mut()
            .unwrap()
            .remove("duration_ms");
        fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
        run();
        let unknown: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
        assert_eq!(unknown["counters"]["skipped_unknown"], 1);
        let stale: Value = serde_json::from_slice(&fs::read(&timing_path).unwrap()).unwrap();
        assert_eq!(stale, known);
        let dry = fixture.cli(&server, &["report", "--dry-run"]);
        assert!(!stderr(&dry).contains("baseline_ms"));
    }

    #[test]
    fn unavailable_pass_service_still_reports_executions_only() {
        let collector = Capture::new(204);
        let fixture = Fixture::new();
        for status in [0, 17] {
            let output = fixture
                .command(&collector.url)
                .env("STOOP_REPORT", "end")
                .env("STOOP_PASS_MODE", "on")
                .env("STOOP_PASS", fixture.temp.join("unavailable.sock"))
                .args([
                    "run",
                    "--",
                    "sh",
                    "-c",
                    &format!("printf ran; exit {status}"),
                ])
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(status), "{}", stderr(&output));
            assert_eq!(output.stdout, b"ran");
            let log = stderr(&output);
            assert!(log.contains("pass store unavailable"));
            assert!(!log.lines().any(|l| l.starts_with("stoop: run ")), "{log}");
            assert_eq!(log.matches("stoop: ci-time-v1 ").count(), 1, "{log}");
            let mut timings = log
                .lines()
                .filter_map(|l| l.strip_prefix("stoop: ci-time-v3 "));
            let pair: Value = serde_json::from_str(timings.next().unwrap()).unwrap();
            assert!(timings.next().is_none(), "{log}");
            assert_eq!(pair.as_object().unwrap().len(), 4);
            assert_eq!(pair["decision"], "run");
            assert!(pair["full_ms"].is_u64());
            assert_eq!(pair["full_ms"], pair["work_ms"]);
        }
        success(&fixture.cli(&collector, &["report"]));
        let requests = collector.requests();
        assert_eq!(requests.len(), 1);
        let counters: Value = serde_json::from_str(body(&requests[0])).unwrap();
        assert_eq!(counters["checks"], 2);
        assert_eq!(counters["skipped"], 0);
        assert_eq!(counters["saved_ms"], 0);
        assert!(counters["baseline_ms"].is_u64());
        assert!(!body(&requests[0]).contains("unavailable.sock"));
    }

    #[test]
    fn on_reports_record_and_skip_with_project_hash() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        for _ in 0..2 {
            let output = fixture
                .command(&server.url)
                .env("STOOP_REPORT", "on")
                .args(["run", "--key", "slow", "--", "sh", "-c", "sleep 0.3"])
                .output()
                .unwrap();
            success(&output);
        }
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        let decoded: Value = serde_json::from_str(body(&requests[1])).unwrap();
        assert_eq!(decoded["checks"], 2);
        assert_eq!(decoded["skipped"], 1);
        assert!(decoded["saved_ms"].as_u64().unwrap() > 0);
        assert_eq!(decoded["source"], "github-actions");
        assert_eq!(
            decoded["project"],
            "b46b8d69f8f376eb66670afcc027bf109c76edd9a273991210476c21f064d10d"
        );
        for request in requests {
            let wire = String::from_utf8_lossy(&request);
            for marker in [
                "planted-host.example",
                "planted-owner",
                "planted-repo",
                "planted-env-value",
                "stoop-private-marker",
                "sleep 0.3",
            ] {
                assert!(!wire.contains(marker), "{marker}");
            }
        }
    }

    #[test]
    fn skip_savings_match_the_ledger_and_wire_even_when_local_stats_are_locked() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        let run = || {
            let output = fixture.cli(
                &server,
                &["run", "--no-outputs", "--key", "build", "--", "true"],
            );
            success(&output);
            stderr(&output)
        };
        assert!(run().contains("stoop: recorded "));
        let store = fixture.root.join("work/.stoop");
        let path = store.join("proofs/build.json");
        let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file["proofs"][0]["duration_ms"] = json!(180_000);
        fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
        let before: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();

        // The stats writer times out on this lock. Its wait must not reduce reported savings.
        let lock = fs::File::open(store.join("metrics/v1/days.lock")).unwrap();
        lock.lock().unwrap();
        let held = run();
        drop(lock);
        let free = run();
        let rows: Vec<Value> = fs::read_to_string(fixture.temp.join("stoop/ledger-v1.jsonl"))
            .unwrap()
            .lines()
            .map(|row| serde_json::from_str(row).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        let clock = |ms: u64| format!("{}:{:02}.{:03}", ms / 60_000, ms / 1000 % 60, ms % 1000);
        let mut savings = Vec::new();
        for (row, log) in rows[1..].iter().zip([held, free]) {
            assert_eq!(row["decision"], "skipped");
            let saved = row["saved_ms"].as_u64().unwrap();
            assert!(saved > 0 && saved <= 180_000);
            let expected = format!(
                "stoop: saved {} for build (3:00.000 recorded, {} spent)",
                clock(saved),
                clock(180_000 - saved)
            );
            let lines: Vec<_> = log
                .lines()
                .filter(|s| s.starts_with("stoop: saved "))
                .collect();
            assert_eq!(lines, [expected]);
            savings.push(saved);
        }

        let stats = fixture.cli(&server, &["stats", "--json"]);
        success(&stats);
        let stats: Value = serde_json::from_slice(&stats.stdout).unwrap();
        assert_eq!(stats["windows"][0]["saved_ms"], savings[1]);
        let summary = fixture.cli(&server, &["summary"]);
        success(&summary);
        let totals: Value = serde_json::from_str(
            std::str::from_utf8(&summary.stdout)
                .unwrap()
                .strip_prefix("stoop: totals ")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(totals["saved_ms"], savings[0] + savings[1]);
        success(&fixture.cli(&server, &["report"]));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let wire: Value = serde_json::from_str(body(&requests[0])).unwrap();
        assert_eq!(wire["saved_ms"], totals["saved_ms"]);
        assert_eq!(wire["largest_saved_ms"], savings[0].max(savings[1]));
        assert_eq!(wire["overhead_ms"], before["counters"]["overhead_ms"]);
    }

    #[test]
    fn end_and_off_keep_local_counts_but_only_end_sends() {
        let server = Capture::new(204);
        let end = Fixture::new();
        for _ in 0..2 {
            let output = end
                .command(&server.url)
                .env("STOOP_REPORT", "end")
                .args(["run", "--key", "slow", "--", "sh", "-c", "sleep 0.3"])
                .output()
                .unwrap();
            success(&output);
        }
        assert!(server.requests().is_empty());
        success(&end.cli(&server, &["report"]));
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        let report: Value = serde_json::from_str(body(&requests[0])).unwrap();
        assert_eq!(report["checks"], 2);
        assert_eq!(report["skipped"], 1);
        success(&end.cli(&server, &["report"]));
        assert_eq!(server.requests().len(), 1);

        let off = Fixture::new();
        for _ in 0..2 {
            let output = off
                .command(&server.url)
                .env("STOOP_REPORT", "off")
                .args(["run", "--key", "slow", "--", "sh", "-c", "sleep 0.3"])
                .output()
                .unwrap();
            success(&output);
        }
        let output = off
            .command(&server.url)
            .env("STOOP_REPORT", "off")
            .args(["stats", "--json"])
            .output()
            .unwrap();
        success(&output);
        let stats: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(stats["windows"][0]["checks"], 2);
        assert_eq!(stats["windows"][0]["skipped"], 1);
        success(
            &off.command(&server.url)
                .env("STOOP_REPORT", "on")
                .arg("report")
                .output()
                .unwrap(),
        );
        assert_eq!(server.requests().len(), 1);
    }

    #[test]
    fn concurrent_checks_publish_the_latest_total() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        let mut children = Vec::new();
        for index in 0..16 {
            children.push(
                fixture
                    .command(&server.url)
                    .env("STOOP_REPORT", "on")
                    .args([
                        "run",
                        "--no-record",
                        "--key",
                        &format!("check-{index}"),
                        "--",
                        "true",
                    ])
                    .spawn()
                    .unwrap(),
            );
        }
        for mut child in children {
            assert!(child.wait().unwrap().success());
        }
        let requests = server.requests();
        let highest = requests
            .iter()
            .map(|r| serde_json::from_str::<Value>(body(r)).unwrap())
            .max_by_key(|v| v["seq"].as_u64().unwrap())
            .unwrap();
        assert_eq!(highest["checks"], 16);
    }

    #[test]
    fn successful_reports_do_not_suppress_a_new_total() {
        let server = Capture::new(204);
        let fixture = Fixture::new();
        fixture.seed();
        let mut state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
        state["project"] = json!("");
        state["attempts"] = json!(10);
        state["failures"] = json!(0);
        state["last_attempt"] = json!(std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs());
        fs::write(fixture.state(), serde_json::to_vec(&state).unwrap()).unwrap();
        let output = fixture
            .command(&server.url)
            .env("STOOP_REPORT", "on")
            .args([
                "run",
                "--no-record",
                "--key",
                "after-successes",
                "--",
                "true",
            ])
            .output()
            .unwrap();
        success(&output);
        let requests = server.requests();
        assert!(
            !requests.is_empty(),
            "a successful history suppressed the new total"
        );
        let report: Value = serde_json::from_str(body(requests.last().unwrap())).unwrap();
        assert_eq!(report["checks"], 3);
    }
}

#[test]
fn timeout_retries_once_then_stops_for_the_job() {
    let server = Capture::new(0);
    let fixture = Fixture::new();
    fixture.seed();
    let started = std::time::Instant::now();
    let first = fixture.cli(&server, &["report"]);
    success(&first);
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(stderr(&first).contains("no more attempts in this job"));
    assert_eq!(server.requests().len(), 2);
    let second = fixture.cli(&server, &["report"]);
    success(&second);
    assert_eq!(server.requests().len(), 2);
}

#[test]
fn opt_out_sticks_even_if_the_state_lock_is_busy() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    let path = fixture.temp.join("stoop/metrics-job-v1.lock");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    file.try_lock().unwrap();
    let off = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "off")
        .arg("report")
        .output()
        .unwrap();
    success(&off);
    drop(file);
    let state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    assert_eq!(state["off"], false);
    success(
        &fixture
            .command(&server.url)
            .env("STOOP_REPORT", "on")
            .arg("report")
            .output()
            .unwrap(),
    );
    assert!(server.requests().is_empty());
}

#[test]
fn curl_output_held_open_cannot_hold_the_report_open() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    let bin = fixture.root.join("bin");
    fs::create_dir(&bin).unwrap();
    let curl = bin.join("curl");
    fs::write(
        &curl,
        b"#!/bin/sh\n/bin/cat >/dev/null\n/bin/sleep 30 &\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
    let started = std::time::Instant::now();
    let output = fixture
        .command(&server.url)
        .env("PATH", &bin)
        .env("STOOP_REPORT", "end")
        .arg("report")
        .output()
        .unwrap();
    success(&output);
    assert!(started.elapsed() < Duration::from_secs(6));
    assert!(stderr(&output).contains("timed out after 2s"));
    assert!(server.requests().is_empty());
}

#[test]
fn opt_out_applies_to_other_commands_but_read_only_explain_stays_read_only() {
    let server = Capture::new(204);
    let fixture = Fixture::new();
    fixture.seed();
    let version = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "off")
        .arg("--version")
        .output()
        .unwrap();
    success(&version);
    let later = fixture
        .command(&server.url)
        .env("STOOP_REPORT", "on")
        .arg("report")
        .output()
        .unwrap();
    success(&later);
    assert!(server.requests().is_empty());

    let read_only = Fixture::new();
    let _ = read_only
        .command(&server.url)
        .env("STOOP_REPORT", "off")
        .args(["explain", "--no-metrics", "--", "true"])
        .output()
        .unwrap();
    assert!(!read_only.temp.join("stoop").exists());
    let _ = read_only
        .command(&server.url)
        .env("STOOP_REPORT", "off")
        .args(["mcp", "--help"])
        .output()
        .unwrap();
    assert!(!read_only.temp.join("stoop").exists());
}

#[test]
fn oversized_collector_response_is_rejected() {
    let server = Capture::new(201);
    let fixture = Fixture::new();
    fixture.seed();
    let output = fixture.cli(&server, &["report"]);
    success(&output);
    assert!(
        stderr(&output).contains("curl failed (exit 63)"),
        "{}",
        stderr(&output)
    );
    let state: Value = serde_json::from_slice(&fs::read(fixture.state()).unwrap()).unwrap();
    assert_eq!(state["failures"], 1);
    assert_eq!(state["acked"], 0);
}

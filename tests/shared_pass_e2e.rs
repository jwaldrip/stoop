#![cfg(unix)]

mod support;
#[allow(dead_code)]
#[path = "../src/pass.rs"]
mod wire;

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SCRIPT: &str = "cat input >/dev/null; printf ran; test \"$FAIL\" != 1";

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-pass-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Clone)]
struct Record {
    envelope: wire::Envelope,
    contested: bool,
}
#[derive(Default)]
struct State {
    blobs: HashMap<String, Vec<u8>>,
    partial: HashMap<String, (u64, Vec<u8>)>,
    records: HashMap<String, Record>,
    unauthenticated: bool,
    corrupt: Option<String>,
    publish_calls: usize,
}
struct Relay {
    path: PathBuf,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Relay {
    fn new(path: PathBuf) -> Self {
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (server_state, server_stop) = (Arc::clone(&state), Arc::clone(&stop));
        let handle = thread::spawn(move || {
            while !server_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if let Ok(request) = wire::read_frame::<wire::Request>(&mut stream) {
                            let response = serve(&server_state, request);
                            let _ = wire::write_frame(&mut stream, &response);
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(error) => panic!("relay accept: {error}"),
                }
            }
        });
        Self {
            path,
            state,
            stop,
            thread: Some(handle),
        }
    }
    fn request(&self, request: wire::Request) -> wire::Response {
        let mut stream = UnixStream::connect(&self.path).unwrap();
        wire::write_frame(&mut stream, &request).unwrap();
        wire::read_frame(&mut stream).unwrap()
    }
    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            handle.join().unwrap();
        }
        let _ = fs::remove_file(&self.path);
    }
    fn alter_proof(&self, mutate: impl FnOnce(&mut serde_json::Value), resign: bool) {
        let mut state = self.state.lock().unwrap();
        let (old_signature, record) = state
            .records
            .iter()
            .next()
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut document: serde_json::Value =
            serde_json::from_slice(&state.blobs[&record.envelope.proof_hash]).unwrap();
        mutate(&mut document["proof"]);
        let bytes = serde_json::to_vec(&document).unwrap();
        let hash = blake3::hash(&bytes).to_hex().to_string();
        state.blobs.insert(hash.clone(), bytes);
        let mut record = state.records.remove(&old_signature).unwrap();
        record.envelope.proof_hash = hash;
        if resign {
            let p = &document["proof"];
            let value = |name: &str| p.get(name).cloned().unwrap_or(serde_json::Value::Null);
            let fields = serde_json::json!([
                record.envelope.key,
                value("provenance"),
                value("cwd"),
                value("scope"),
                value("inputs"),
                value("priors"),
                value("env"),
                value("env_relevance"),
                value("env_excluded"),
                value("env_learned"),
                value("probes"),
                value("ignore"),
                value("allow_network"),
                value("unplannable")
            ]);
            record.envelope.signature = format!(
                "s-{}",
                blake3::hash(&serde_json::to_vec(&fields).unwrap()).to_hex()
            );
        }
        state
            .records
            .insert(record.envelope.signature.clone(), record);
    }
}
impl Drop for Relay {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn origin() -> wire::Origin {
    wire::Origin {
        run_id: "42".into(),
        run_attempt: 1,
    }
}
fn error(code: &str) -> wire::Response {
    wire::Response::Error {
        code: code.into(),
        message: code.into(),
    }
}
fn serve(state: &Mutex<State>, request: wire::Request) -> wire::Response {
    let mut state = state.lock().unwrap();
    if state.unauthenticated {
        return error("unauthenticated");
    }
    match request {
        wire::Request::Pathsets { key } => {
            let mut sets = HashMap::new();
            for record in state
                .records
                .values()
                .filter(|record| record.envelope.key == key)
            {
                sets.insert(
                    record.envelope.pathset.id.clone(),
                    record.envelope.pathset.clone(),
                );
            }
            wire::Response::Pathsets {
                pathsets: sets.into_values().collect(),
            }
        }
        wire::Request::Find { key, probes } => wire::Response::Found {
            passes: state
                .records
                .values()
                .filter(|record| {
                    record.envelope.key == key
                        && probes.iter().any(|probe| {
                            probe.pathset == record.envelope.pathset.id
                                && probe.content == record.envelope.content
                        })
                })
                .map(|record| wire::Pass {
                    signature: record.envelope.signature.clone(),
                    proof_hash: record.envelope.proof_hash.clone(),
                    origin: origin(),
                    contested_by: record.contested.then(origin),
                })
                .collect(),
        },
        wire::Request::BlobPut {
            hash,
            offset,
            total,
            data,
        } => {
            let Ok(bytes) = wire::decode_chunk(&data) else {
                return error("invalid");
            };
            if total > wire::MAX_BLOB_SIZE {
                return error("too_large");
            }
            let entry = state
                .partial
                .entry(hash.clone())
                .or_insert_with(|| (total, Vec::new()));
            if entry.0 != total
                || entry.1.len() as u64 != offset
                || offset + bytes.len() as u64 > total
            {
                return error("invalid");
            }
            entry.1.extend_from_slice(&bytes);
            if entry.1.len() as u64 == total {
                let (_, bytes) = state.partial.remove(&hash).unwrap();
                if blake3::hash(&bytes).to_hex().as_str() != hash {
                    return error("damaged");
                }
                state.blobs.insert(hash, bytes);
            }
            wire::Response::Ok
        }
        wire::Request::BlobGet {
            hash,
            offset,
            length,
        } => {
            let Some(blob) = state.blobs.get(&hash) else {
                return error("missing");
            };
            let start = offset as usize;
            if start > blob.len() {
                return error("invalid");
            }
            let end = start.saturating_add(length as usize).min(blob.len());
            let mut bytes = blob[start..end].to_vec();
            if state.corrupt.as_deref() == Some(&hash) && !bytes.is_empty() {
                bytes[0] ^= 1;
            }
            wire::Response::Blob {
                hash,
                offset,
                total: blob.len() as u64,
                data: wire::encode_chunk(&bytes),
            }
        }
        wire::Request::Publish { envelope } => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if envelope.created > now + 600 {
                return error("created_in_future");
            }
            if !state.blobs.contains_key(&envelope.proof_hash) {
                return error("missing");
            }
            state.publish_calls += 1;
            state
                .records
                .entry(envelope.signature.clone())
                .or_insert(Record {
                    envelope,
                    contested: false,
                });
            wire::Response::Queued
        }
        wire::Request::Contradict { signature, .. } => {
            if let Some(record) = state.records.get_mut(&signature) {
                record.contested = true;
            }
            wire::Response::Queued
        }
        _ => wire::Response::Ok,
    }
}

fn workspace(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("input"), b"same bytes").unwrap();
    path
}
fn command(root: &Path, relay: &Path, script: &str, opts: &[&str]) -> Command {
    let mut command = support::stoop();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("STOOP_REPORT", "off")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env("STOOP_PASS", relay)
        .env("STOOP_PASS_MODE", "on")
        .env("FAIL", "0")
        .current_dir(root)
        .args([
            "run",
            "--root",
            ".",
            "--ignore-env",
            "FAIL",
            "--ignore-env",
            "STOOP_FULL",
        ])
        .args(opts)
        .args(["--", "sh", "-c", script]);
    command
}
fn output(root: &Path, relay: &Path, script: &str, opts: &[&str]) -> Output {
    command(root, relay, script, opts).output().unwrap()
}
fn stderr(result: &Output) -> String {
    String::from_utf8_lossy(&result.stderr).into_owned()
}
fn recorded(result: &Output) {
    assert!(result.status.success(), "{}", stderr(result));
    assert!(
        stderr(result).contains("stoop: recorded"),
        "{}",
        stderr(result)
    );
    assert_eq!(result.stdout, b"ran");
}
fn skipped(result: &Output) {
    assert!(result.status.success(), "{}", stderr(result));
    assert!(stderr(result).contains("stoop: skip"), "{}", stderr(result));
    assert!(result.stdout.is_empty());
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn pass_reused_across_workspaces_and_byte_change_runs() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let second = output(&b, &relay.path, SCRIPT, &[]);
    skipped(&second);
    assert!(stderr(&second).contains("pass from run 42 attempt 1"));
    fs::write(b.join("input"), b"same byteS").unwrap();
    recorded(&output(&b, &relay.path, SCRIPT, &[]));
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn shared_rejects_wrong_argv() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    relay.alter_proof(|proof| proof["argv"][2] = "different command".into(), false);
    let result = output(&b, &relay.path, SCRIPT, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn shared_rechecks_inputs_after_index_match() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    relay.alter_proof(
        |proof| {
            let input = proof["inputs"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|item| item["path"] == "input")
                .unwrap();
            input["id"] = format!("f:{}", "0".repeat(64)).into();
        },
        true,
    );
    let result = output(&b, &relay.path, SCRIPT, &[]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn failed_full_run_contests_signature_and_next_reader_runs() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let failed = command(&a, &relay.path, SCRIPT, &[])
        .env("STOOP_FULL", "1")
        .env("FAIL", "1")
        .output()
        .unwrap();
    assert!(!failed.status.success(), "{}", stderr(&failed));
    assert!(
        stderr(&failed).contains("would-skip-failed"),
        "{}",
        stderr(&failed)
    );
    assert!(relay
        .state
        .lock()
        .unwrap()
        .records
        .values()
        .any(|r| r.contested));
    let next = output(&b, &relay.path, SCRIPT, &[]);
    assert_eq!(next.stdout, b"ran", "{}", stderr(&next));
    assert!(
        stderr(&next).contains("pass contested by run 42"),
        "{}",
        stderr(&next)
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn unauthenticated_fork_runs_with_populated_local_store_and_writes_nothing() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let proof_dir = a.join(".stoop/proofs");
    let file = fs::read_dir(&proof_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let before = fs::read(&file).unwrap();
    relay.state.lock().unwrap().unauthenticated = true;
    let result = output(&a, &relay.path, SCRIPT, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(file).unwrap(), before);
    assert_eq!(relay.state.lock().unwrap().publish_calls, 1);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn future_and_expired_proofs_run_instead() {
    for future in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let a = workspace(&temp.0, "a");
        let b = workspace(&temp.0, "b");
        recorded(&output(&a, &relay.path, SCRIPT, &[]));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        relay.alter_proof(
            |p| p["created"] = (if future { now + 3600 } else { 1 }).into(),
            false,
        );
        let result = output(&b, &relay.path, SCRIPT, &[]);
        assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
        if !future {
            assert!(stderr(&result).contains("expired"), "{}", stderr(&result));
        }
    }
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn damaged_blob_is_rejected_and_remote_output_corruption_runs_command() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let wrong = "0".repeat(64);
    assert!(matches!(
        relay.request(wire::Request::BlobPut {
            hash: wrong,
            offset: 0,
            total: 1,
            data: wire::encode_chunk(b"x")
        }),
        wire::Response::Error { .. }
    ));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    let script = "cat input >/dev/null; mkdir -p output; printf payload > output/file; printf ran";
    recorded(&output(&a, &relay.path, script, &["--restore", "output"]));
    relay.state.lock().unwrap().corrupt = Some(blake3::hash(b"payload").to_hex().to_string());
    let result = output(&b, &relay.path, script, &["--restore", "output"]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(b.join("output/file")).unwrap(), b"payload");
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn duplicate_publish_keeps_one_signature() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let envelope = relay
        .state
        .lock()
        .unwrap()
        .records
        .values()
        .next()
        .unwrap()
        .envelope
        .clone();
    assert!(matches!(
        relay.request(wire::Request::Publish { envelope }),
        wire::Response::Queued
    ));
    let state = relay.state.lock().unwrap();
    assert_eq!(state.publish_calls, 2);
    assert_eq!(state.records.len(), 1);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn relay_disappearance_runs_despite_a_local_proof() {
    let temp = Temp::new();
    let mut relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    relay.shutdown();
    let result = command(&a, &relay.path, SCRIPT, &[])
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "https://example.invalid/oidc",
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "test-token")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        stderr(&result).contains("pass store unavailable"),
        "{}",
        stderr(&result)
    );
    assert!(
        stderr(&result).contains("could not publish pass"),
        "{}",
        stderr(&result)
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn unavailable_relay_without_oidc_does_not_touch_existing_store() {
    let temp = Temp::new();
    let mut relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let file = fs::read_dir(a.join(".stoop/proofs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let before = fs::read(&file).unwrap();
    relay.shutdown();
    let result = output(&a, &relay.path, SCRIPT, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(file).unwrap(), before);
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn local_refusal_wins_over_a_matching_shared_pass() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let key = relay
        .state
        .lock()
        .unwrap()
        .records
        .values()
        .next()
        .unwrap()
        .envelope
        .key
        .clone();
    let refused = b.join(".stoop/proofs").join(format!("{key}.refused"));
    fs::create_dir_all(&refused).unwrap();
    fs::write(refused.join("mark"), b"").unwrap();
    let result = output(&b, &relay.path, SCRIPT, &[]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
fn failed_and_cancelled_leaders_publish_nothing() {
    for cancelled in [false, true] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let a = workspace(&temp.0, "a");
        let b = workspace(&temp.0, "b");
        let script =
            "cat input >/dev/null; if [ \"$FAIL\" = 1 ]; then exit 17; fi; sleep 30; printf ran";
        let mut leader = command(&a, &relay.path, script, &[])
            .env("FAIL", if cancelled { "0" } else { "1" })
            .spawn()
            .unwrap();
        if cancelled {
            thread::sleep(Duration::from_millis(250));
            // SAFETY: kill targets only the child spawned by this test.
            assert_eq!(unsafe { libc::kill(leader.id() as i32, libc::SIGTERM) }, 0);
        }
        assert!(!leader.wait().unwrap().success());
        assert!(relay.state.lock().unwrap().records.is_empty());
        let follower = output(&b, &relay.path, SCRIPT, &[]);
        recorded(&follower);
    }
}

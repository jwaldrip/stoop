#![cfg(unix)]

mod support;
use support::ClearStoopEnv;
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
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SCRIPT: &str = "cat input >/dev/null; printf ran; test \"$FAIL\" != 1";
const THROTTLE_DETAIL: &str = "private-relay-error-detail";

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
    origin: wire::Origin,
    contested: bool,
}
#[derive(Default)]
struct State {
    blobs: HashMap<String, Vec<u8>>,
    partial: HashMap<String, (u64, Vec<u8>)>,
    publications: HashMap<String, (wire::Envelope, u32, Vec<String>)>,
    records: HashMap<String, Record>,
    unauthenticated: bool,
    lie_index: bool,
    corrupt: Option<String>,
    publish_calls: usize,
    candidate_keys: Vec<String>,
    reads_at_listing: Vec<usize>,
    blob_reads: Vec<String>,
    contest_on_relist: Option<String>,
    throttle_continuation: usize,
    stall_discovery_blob: bool,
    find_probes: Vec<Vec<wire::Probe>>,
    uses: Vec<wire::Request>,
    rewrite_during_find: Option<(PathBuf, Vec<u8>)>,
    rewrite_during_blob: Option<(String, PathBuf, Vec<u8>)>,
    contest_during_blob: Option<String>,
    duplicate_find_contest: Option<bool>,
    fail_blob_put: bool,
    blob_put_calls: usize,
}

#[derive(Default)]
struct PreflightGate {
    arrived: Mutex<usize>,
    changed: Condvar,
}

impl PreflightGate {
    fn meet(&self) {
        let mut arrived = self.arrived.lock().unwrap();
        if *arrived >= 2 {
            return;
        }
        *arrived += 1;
        self.changed.notify_all();
        let _ = self
            .changed
            .wait_timeout_while(arrived, Duration::from_secs(2), |count| *count < 2)
            .unwrap();
    }
}
struct Relay {
    path: PathBuf,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Relay {
    fn new(path: PathBuf) -> Self {
        Self::start(path, false)
    }

    fn concurrent(path: PathBuf) -> Self {
        Self::start(path, true)
    }

    fn start(path: PathBuf, gate_enabled: bool) -> Self {
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (server_state, server_stop) = (Arc::clone(&state), Arc::clone(&stop));
        let gate = gate_enabled.then(|| Arc::new(PreflightGate::default()));
        let handle = thread::spawn(move || {
            while !server_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let server_state = Arc::clone(&server_state);
                        let gate = gate.clone();
                        thread::spawn(move || {
                            if let Ok(request) = wire::read_frame::<wire::Request>(&mut stream) {
                                let preflight =
                                    matches!(&request, wire::Request::Candidates { .. });
                                if matches!(&request, wire::Request::BlobGet { .. })
                                    && server_state.lock().unwrap().stall_discovery_blob
                                {
                                    // Hold just the lookup connection until its client stops
                                    // waiting. A subsequent publication can still complete.
                                    let _ = std::io::Read::read(&mut stream, &mut [0]);
                                    return;
                                }
                                let response = serve(&server_state, request);
                                if preflight {
                                    if let Some(gate) = gate {
                                        gate.meet();
                                    }
                                }
                                let _ = wire::write_frame(&mut stream, &response);
                            }
                        });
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
    fn alter_proof(&self, mutate: impl FnOnce(&mut serde_json::Value)) {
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
    if let wire::Request::Candidates { key, cursor } = &request {
        state.candidate_keys.push(key.clone());
        if cursor.is_none() {
            let reads = state.blob_reads.len();
            state.reads_at_listing.push(reads);
            // Let the watcher verify the winner, then veto it on the next live listing.
            if !state.find_probes.is_empty() {
                if let Some(signature) = state.contest_on_relist.take() {
                    state.records.get_mut(&signature).unwrap().contested = true;
                }
            }
        }
        if state.throttle_continuation > 0 {
            if cursor.is_none() {
                // An empty first page is legal when its rows have expired.
                return wire::Response::Candidates {
                    candidates: Vec::new(),
                    next_cursor: Some(format!("s-{:064x}", 0)),
                };
            }
            state.throttle_continuation -= 1;
            return wire::Response::Error {
                code: "rate_limited".into(),
                message: THROTTLE_DETAIL.into(),
            };
        }
    }
    if let wire::Request::Find { probes, .. } = &request {
        state.find_probes.push(probes.clone());
    }
    if matches!(&request, wire::Request::Find { .. }) {
        if let Some((path, body)) = state.rewrite_during_find.take() {
            fs::write(path, body).unwrap();
        }
    }
    if let wire::Request::BlobGet { hash, .. } = &request {
        if state
            .rewrite_during_blob
            .as_ref()
            .is_some_and(|(target, _, _)| target == hash)
        {
            let (_, path, body) = state.rewrite_during_blob.take().unwrap();
            fs::write(path, body).unwrap();
        }
        if state.contest_during_blob.as_deref() == Some(hash.as_str()) {
            state.contest_during_blob = None;
            for record in state.records.values_mut() {
                record.contested = true;
            }
        }
    }
    if matches!(&request, wire::Request::Use { .. }) {
        state.uses.push(request);
        // An older relay has no use operation. It must not invalidate a skip.
        return error("unsupported");
    }
    if state.unauthenticated {
        return error("unauthenticated");
    }
    match request {
        wire::Request::Candidates { key, cursor } => {
            let mut records: Vec<_> = state
                .records
                .values()
                .filter(|record| {
                    record.envelope.key == key
                        && cursor
                            .as_ref()
                            .is_none_or(|after| record.envelope.signature > *after)
                })
                .collect();
            records.sort_by(|a, b| a.envelope.signature.cmp(&b.envelope.signature));
            let next_cursor = if records.len() > wire::MAX_CANDIDATES_PER_PAGE {
                records.truncate(wire::MAX_CANDIDATES_PER_PAGE);
                records
                    .last()
                    .map(|record| record.envelope.signature.clone())
            } else {
                None
            };
            let candidates = records
                .into_iter()
                .map(|record| wire::Candidate {
                    witness: None,
                    pr_checkout: None,
                    recorded_checkout: None,
                    producers: Vec::new(),
                    reuses: Vec::new(),
                    pass: wire::Pass {
                        signature: record.envelope.signature.clone(),
                        proof_hash: record.envelope.proof_hash.clone(),
                        origin: record.origin.clone(),
                        contested_by: record.contested.then(origin),
                    },
                    pathset: record.envelope.pathset.clone(),
                    content: record.envelope.content.clone(),
                })
                .collect();
            wire::Response::Candidates {
                candidates,
                next_cursor,
            }
        }
        wire::Request::Pathsets { key, cursor } => {
            let mut sets = std::collections::BTreeMap::new();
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
            let mut sets: Vec<_> = sets
                .into_values()
                .filter(|set| cursor.as_ref().is_none_or(|after| set.id > *after))
                .collect();
            let next_cursor = if sets.len() > wire::MAX_PATHSETS_PER_PAGE {
                sets.truncate(wire::MAX_PATHSETS_PER_PAGE);
                sets.last().map(|set| set.id.clone())
            } else {
                None
            };
            wire::Response::Pathsets {
                pathsets: sets,
                next_cursor,
            }
        }
        wire::Request::Find { key, probes } => {
            let mut passes: Vec<_> = state
                .records
                .values()
                .filter(|record| {
                    record.envelope.key == key
                        && (state.lie_index
                            || probes.iter().any(|probe| {
                                probe.pathset == record.envelope.pathset.id
                                    && probe.content == record.envelope.content
                            }))
                })
                .map(|record| wire::Pass {
                    signature: record.envelope.signature.clone(),
                    proof_hash: record.envelope.proof_hash.clone(),
                    origin: record.origin.clone(),
                    contested_by: record.contested.then(origin),
                })
                .collect();
            if let (Some(contested_first), Some(first)) =
                (state.duplicate_find_contest, passes.first().cloned())
            {
                let mut contested = first;
                contested.contested_by = Some(origin());
                if contested_first {
                    passes.insert(0, contested);
                } else {
                    passes.push(contested);
                }
            }
            wire::Response::Found { passes }
        }
        wire::Request::BlobPut {
            hash,
            offset,
            total,
            data,
        } => {
            state.blob_put_calls += 1;
            if state.fail_blob_put {
                return error("unavailable");
            }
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
            if offset == 0 {
                state.blob_reads.push(hash.clone());
            }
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
        wire::Request::Publish {
            publication_id,
            envelope,
            offset,
            total,
            required_blobs,
        } => {
            if total == 0
                || total as usize > wire::MAX_PUBLISH_HASHES_PER_PAGE * wire::MAX_PUBLISH_PAGES
                || required_blobs.is_empty()
                || required_blobs.len() > wire::MAX_PUBLISH_HASHES_PER_PAGE
            {
                return error("invalid");
            }
            let entry = state
                .publications
                .entry(publication_id.clone())
                .or_insert_with(|| (envelope.clone(), total, Vec::new()));
            if entry.0 != envelope
                || entry.1 != total
                || entry.2.len() != offset as usize
                || entry.2.len() + required_blobs.len() > total as usize
            {
                return error("invalid");
            }
            entry.2.extend(required_blobs);
            if entry.2.len() < total as usize {
                return wire::Response::Ok;
            }
            let (envelope, _, hashes) = state.publications.remove(&publication_id).unwrap();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            if envelope.created > now + 600 {
                return error("created_in_future");
            }
            if hashes.windows(2).any(|pair| pair[0] >= pair[1])
                || !hashes.contains(&envelope.proof_hash)
                || !hashes.contains(&envelope.pathset.blob_hash)
                || hashes.iter().any(|hash| !state.blobs.contains_key(hash))
            {
                return error("missing");
            }
            state.publish_calls += 1;
            state
                .records
                .entry(envelope.signature.clone())
                .or_insert(Record {
                    envelope,
                    origin: origin(),
                    contested: false,
                });
            wire::Response::Queued {
                instance_id: "1".repeat(32),
            }
        }
        wire::Request::Contradict { signature, .. } => {
            if let Some(record) = state.records.get_mut(&signature) {
                record.contested = true;
            }
            wire::Response::Queued {
                instance_id: "1".repeat(32),
            }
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
    invocation("run", root, relay, script, opts)
}

fn invocation(action: &str, root: &Path, relay: &Path, script: &str, opts: &[&str]) -> Command {
    let mut command = support::stoop();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("STOOP_REPORT", "off")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env("STOOP_PASS", relay)
        .env("STOOP_PASS_MODE", "on")
        // These are about how passes move, not about the log a run keeps: a pass carries none yet,
        // so a run that kept logs would never take one.
        .env("STOOP_NO_OUTPUTS", "1")
        .env("FAIL", "0")
        .current_dir(root)
        .args([
            action,
            "--root",
            ".",
            "--ignore-env",
            "FAIL",
            "--ignore-env",
            "STOOP_FULL",
        ])
        .args(opts)
        .args(["--", "sh", "-c", script]);
    support::preserve_observer(&mut command);
    command
}

fn shell_command(root: &Path, relay: &Path, script: &Path, job: &str, matrix: &str) -> Command {
    let mut command = support::stoop();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("STOOP_REPORT", "off")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env("STOOP_PASS", relay)
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_NO_OUTPUTS", "1")
        .env("GITHUB_WORKFLOW", "workflow")
        .env("GITHUB_JOB", job)
        .env("STOOP_MATRIX", matrix)
        .current_dir(root)
        .arg("sh")
        .arg(script);
    support::preserve_observer(&mut command);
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
fn shared_log_fetch_rechecks_input_and_contest() {
    for contest in [false, true] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let producer = workspace(&temp.0, "producer");
        let consumer = workspace(&temp.0, "consumer");
        let first = command(&producer, &relay.path, SCRIPT, &[])
            .env_remove("STOOP_NO_OUTPUTS")
            .output()
            .unwrap();
        recorded(&first);
        let log_hash = {
            let state = relay.state.lock().unwrap();
            let record = state.records.values().next().unwrap();
            assert!(record.envelope.repair_logless);
            let proof: serde_json::Value =
                serde_json::from_slice(&state.blobs[&record.envelope.proof_hash]).unwrap();
            proof["proof"]["log"]["object"].as_str().unwrap().to_owned()
        };
        {
            let mut state = relay.state.lock().unwrap();
            if contest {
                state.contest_during_blob = Some(log_hash);
            } else {
                state.rewrite_during_blob =
                    Some((log_hash, consumer.join("input"), b"changed".to_vec()));
            }
        }
        let result = command(&consumer, &relay.path, SCRIPT, &[])
            .env_remove("STOOP_NO_OUTPUTS")
            .env("GITHUB_ACTIONS", "true")
            .output()
            .unwrap();
        ran_without_skipping(&result);
        let log = stderr(&result);
        let scans: Vec<serde_json::Value> = log
            .lines()
            .filter_map(|line| line.strip_prefix("stoop: pass-lookup-v1 "))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(!scans.is_empty(), "{log}");
        assert!(scans.iter().all(|s| s["outcome"] != "hit"), "{log}");
        let state = relay.state.lock().unwrap();
        assert!(state.uses.is_empty());
        if contest {
            assert!(state.contest_during_blob.is_none());
            assert!(state.records.values().any(|record| record.contested));
        } else {
            assert!(state.rewrite_during_blob.is_none());
            assert_eq!(fs::read(consumer.join("input")).unwrap(), b"changed");
        }
    }
}

#[test]
fn only_proofs_with_a_validated_log_request_logless_repair() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let legacy = workspace(&temp.0, "legacy");
    recorded(&output(&legacy, &relay.path, SCRIPT, &[]));
    assert!(
        !relay
            .state
            .lock()
            .unwrap()
            .records
            .values()
            .next()
            .unwrap()
            .envelope
            .repair_logless
    );

    let empty = workspace(&temp.0, "empty");
    let result = command(&empty, &relay.path, "cat input >/dev/null", &[])
        .env_remove("STOOP_NO_OUTPUTS")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert!(result.stdout.is_empty());
    let state = relay.state.lock().unwrap();
    let record = state
        .records
        .values()
        .find(|record| record.envelope.repair_logless)
        .unwrap();
    let proof: serde_json::Value =
        serde_json::from_slice(&state.blobs[&record.envelope.proof_hash]).unwrap();
    assert!(proof["proof"]["log"]["object"].is_null());
}

#[test]
fn customer_log_precedes_unavailable_outputs_cache() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    let consumer = workspace(&temp.0, "consumer");
    recorded(
        &command(&producer, &relay.path, SCRIPT, &[])
            .env_remove("STOOP_NO_OUTPUTS")
            .output()
            .unwrap(),
    );
    let result = command(&consumer, &relay.path, SCRIPT, &[])
        .env_remove("STOOP_NO_OUTPUTS")
        .env("STOOP_OUTPUTS_RELAY", temp.0.join("missing-cache.sock"))
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert!(
        stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    assert_eq!(result.stdout, b"ran");
}

#[test]
fn pass_reused_across_workspaces_and_byte_change_runs() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    skipped(&output(&a, &relay.path, SCRIPT, &[]));
    let explanation = invocation("explain", &a, &relay.path, SCRIPT, &[])
        .output()
        .unwrap();
    assert!(explanation.status.success(), "{}", stderr(&explanation));
    assert!(relay.state.lock().unwrap().uses.is_empty());
    let second = output(&b, &relay.path, SCRIPT, &[]);
    skipped(&second);
    assert!(stderr(&second).contains("pass from run 42 attempt 1"));
    assert!(!stderr(&second).contains("unsupported"));
    {
        let state = relay.state.lock().unwrap();
        let published = &state.records.values().next().unwrap().envelope;
        assert_eq!(
            state.uses,
            [wire::Request::Use {
                key: published.key.clone(),
                signature: published.signature.clone(),
                proof_hash: published.proof_hash.clone(),
                replay: false,
                environment: None,
            }]
        );
        assert!(!state.find_probes.is_empty());
        assert!(state.find_probes.iter().flatten().all(|probe| {
            probe.pathset == published.pathset.id && probe.content == published.content
        }));
    }
    fs::write(b.join("input"), b"same byteS").unwrap();
    recorded(&output(&b, &relay.path, SCRIPT, &[]));
    assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
}

#[test]
fn transient_protected_write_reuses_only_on_matching_disk_absence() {
    for git in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let producer = workspace(&temp.0, "producer");
        let clean = workspace(&temp.0, "clean");
        let changed = workspace(&temp.0, "changed");
        if git {
            for root in [&producer, &clean, &changed] {
                for args in [["init", "-q"], ["add", "input"]] {
                    assert!(Command::new("git")
                        .current_dir(root)
                        .env("GIT_CONFIG_NOSYSTEM", "1")
                        .env("GIT_CONFIG_GLOBAL", "/dev/null")
                        .args(args)
                        .status()
                        .unwrap()
                        .success());
                }
            }
        }
        let script = "printf temp > fixture.key; rm fixture.key; cat input >/dev/null; printf ran";
        recorded(&output(&producer, &relay.path, script, &[]));
        skipped(&output(&clean, &relay.path, script, &[]));
        fs::write(changed.join("fixture.key"), b"present").unwrap();
        let miss = output(&changed, &relay.path, script, &[]);
        assert!(miss.status.success(), "{}", stderr(&miss));
        assert_eq!(miss.stdout, b"ran");
        let log = stderr(&miss);
        let reason = log.lines().find(|s| s.starts_with("stoop: run ")).unwrap();
        assert!(
            reason.ends_with("shared input or prior changed"),
            "{reason}"
        );
        assert!(!reason.contains("fixture.key"));
        assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    }
}

#[test]
fn a_missing_protected_leaf_still_needs_its_untracked_parent() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    let consumer = workspace(&temp.0, "consumer");
    for root in [&producer, &consumer] {
        for args in [["init", "-q"], ["add", "input"]] {
            assert!(Command::new("git")
                .current_dir(root)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .args(args)
                .status()
                .unwrap()
                .success());
        }
    }
    let script = "printf temp > scratch/fixture.key && rm scratch/fixture.key && printf ran";
    fs::create_dir(producer.join("scratch")).unwrap();
    recorded(&output(&producer, &relay.path, script, &[]));
    let missing = output(&consumer, &relay.path, script, &[]);
    assert!(!missing.status.success(), "{}", stderr(&missing));
    assert!(relay.state.lock().unwrap().uses.is_empty());
    fs::create_dir(consumer.join("scratch")).unwrap();
    skipped(&output(&consumer, &relay.path, script, &[]));
    assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    fs::remove_dir(consumer.join("scratch")).unwrap();
    assert!(!output(&consumer, &relay.path, script, &[]).status.success());
}
#[test]
fn unsupported_protected_directory_is_not_uploaded_as_a_reusable_pass() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    fs::create_dir(producer.join("credentials-fixture")).unwrap();
    let result = output(
        &producer,
        &relay.path,
        "ls credentials-fixture >/dev/null; printf ran",
        &[],
    );
    recorded(&result);
    let log = stderr(&result);
    let reason = log
        .lines()
        .find(|s| s.starts_with("stoop: could not publish pass:"))
        .unwrap();
    // A listing is the negative control: it carries the names beneath the directory, so it is
    // refused as a listing and never reduced to the directory's own name.
    assert!(
        reason.contains("protected input has an unverifiable kind (directory listing)"),
        "{reason}"
    );
    assert!(!reason.contains("credentials-fixture"));
    assert!(relay.state.lock().unwrap().records.is_empty());
}

/// Marks `patterns` git-ignored in this checkout only, so their names stay out of Git's listing.
fn git_ignore(root: &Path, patterns: &str) {
    fs::write(root.join(".git/info/exclude"), format!("{patterns}\n")).unwrap();
}

fn git_repo(root: &Path) {
    for args in [["init", "-q"], ["add", "input"]] {
        assert!(Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()
            .unwrap()
            .success());
    }
}

/// A directory with exactly these permission bits, whatever the umask of the run.
fn mode_dir(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

const CHANGED: &str = "shared input or prior changed";
const UNVERIFIED: &str =
    "shared input or prior could not be verified (protected-identity-unavailable)";

/// The inputs of the one pass the relay holds, as they were published.
fn published_inputs(relay: &Relay) -> Vec<serde_json::Value> {
    let state = relay.state.lock().unwrap();
    assert_eq!(state.records.len(), 1, "one pass was published");
    let record = state.records.values().next().unwrap();
    let shared: serde_json::Value =
        serde_json::from_slice(&state.blobs[&record.envelope.proof_hash]).unwrap();
    shared["proof"]["inputs"].as_array().unwrap().clone()
}

/// Look a pass up from `root` without recording the run, and return the reason the lookup gave.
fn lookup_miss(root: &Path, relay: &Path, script: &str) -> String {
    let result = command(root, relay, script, &["--no-record"])
        .output()
        .unwrap();
    let log = stderr(&result);
    assert!(!log.contains("stoop: skip"), "{log}");
    log.lines()
        .find(|line| line.starts_with("stoop: run "))
        .unwrap_or_else(|| panic!("the lookup gave no reason:\n{log}"))
        .to_owned()
}

#[test]
fn a_protected_name_directory_looked_at_not_listed_is_reused_by_name_and_bits_alone() {
    use std::os::unix::fs::symlink;

    for git in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let root = |name: &str| {
            let root = workspace(&temp.0, name);
            if git {
                git_repo(&root);
            }
            root
        };
        let script = "test -d credentials-fixture && printf ran";
        let producer = root("producer");
        mode_dir(&producer.join("credentials-fixture"), 0o755);
        let first = output(&producer, &relay.path, script, &[]);
        recorded(&first);
        assert!(
            !stderr(&first).contains("could not publish pass"),
            "git={git}: {}",
            stderr(&first)
        );

        // The pass holds the directory by its name and permission bits: no listing, no entries.
        let inputs = published_inputs(&relay);
        let held: Vec<_> = inputs
            .iter()
            .filter(|input| input["path"] == "credentials-fixture")
            .collect();
        assert_eq!(held.len(), 1, "git={git}: {inputs:?}");
        assert_eq!(held[0]["id"], "pd:0755", "git={git}: {inputs:?}");
        assert!(
            inputs
                .iter()
                .all(|input| !input["id"].as_str().unwrap().starts_with("dl:")),
            "git={git}: {inputs:?}"
        );

        // A checkout that holds the same real directory, with the same bits, reuses it.
        let clean = root("clean");
        mode_dir(&clean.join("credentials-fixture"), 0o755);
        let hit = output(&clean, &relay.path, script, &[]);
        skipped(&hit);
        assert!(
            stderr(&hit).contains("pass from run 42 attempt 1"),
            "git={git}: {}",
            stderr(&hit)
        );
        assert_eq!(relay.state.lock().unwrap().uses.len(), 1);

        // Every other state misses, and the reason names a class and never a name. Other permission
        // bits are another directory. A plain file where the directory was is the same absence as no
        // directory at all, and a link is never followed, so it cannot be verified.
        let missing = root("missing");
        let tight = root("tight");
        mode_dir(&tight.join("credentials-fixture"), 0o700);
        let open = root("open");
        mode_dir(&open.join("credentials-fixture"), 0o775);
        let replaced = root("replaced");
        fs::write(replaced.join("credentials-fixture"), b"bytes").unwrap();
        let linked = root("linked");
        fs::create_dir(linked.join("elsewhere")).unwrap();
        symlink("elsewhere", linked.join("credentials-fixture")).unwrap();
        for (state, consumer, reason) in [
            ("absent", &missing, CHANGED),
            ("other bits, tighter", &tight, CHANGED),
            ("other bits, wider", &open, CHANGED),
            ("replaced by a file", &replaced, CHANGED),
            ("a link to a directory", &linked, UNVERIFIED),
        ] {
            let line = lookup_miss(consumer, &relay.path, script);
            assert!(line.ends_with(reason), "git={git} {state}: {line}");
            assert!(
                !line.contains("credentials-fixture"),
                "git={git} {state}: {line}"
            );
        }
        assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    }
}

#[test]
fn a_missing_or_replaced_level_above_a_protected_name_directory_is_never_reused() {
    use std::os::unix::fs::symlink;

    for git in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let root = |name: &str| {
            let root = workspace(&temp.0, name);
            if git {
                git_repo(&root);
            }
            root
        };
        let script = "test -d nest/credentials-fixture && printf ran";
        let producer = root("producer");
        mode_dir(&producer.join("nest/credentials-fixture"), 0o755);
        let first = output(&producer, &relay.path, script, &[]);
        recorded(&first);
        assert!(
            !stderr(&first).contains("could not publish pass"),
            "git={git}: {}",
            stderr(&first)
        );
        let inputs = published_inputs(&relay);
        let held = inputs
            .iter()
            .find(|input| input["path"] == "nest/credentials-fixture")
            .unwrap_or_else(|| panic!("git={git}: {inputs:?}"));
        assert_eq!(held["id"], "pd:0755", "git={git}: {inputs:?}");

        let clean = root("clean");
        mode_dir(&clean.join("nest/credentials-fixture"), 0o755);
        let hit = output(&clean, &relay.path, script, &[]);
        skipped(&hit);
        assert!(
            stderr(&hit).contains("pass from run 42 attempt 1"),
            "git={git}: {}",
            stderr(&hit)
        );

        // The first mismatch wins. A recorded directory changes to a link. A parent held as
        // absent now differs, because Git lists the link. If the parent was not observed, the
        // protected leaf refuses that link.
        let parent_link_reason = match inputs.iter().find(|input| input["path"] == "nest") {
            Some(parent) if parent["id"] == "d" => CHANGED,
            Some(parent) if parent["id"] == "a" && git => CHANGED,
            None => UNVERIFIED,
            Some(parent) => panic!("unexpected parent observation: {parent}"),
        };
        let no_parent = root("no-parent");
        let no_leaf = root("no-leaf");
        fs::create_dir(no_leaf.join("nest")).unwrap();
        let file_parent = root("file-parent");
        fs::write(file_parent.join("nest"), b"bytes").unwrap();
        let link_parent = root("link-parent");
        mode_dir(&link_parent.join("beyond/credentials-fixture"), 0o755);
        symlink("beyond", link_parent.join("nest")).unwrap();
        assert!(link_parent.join("nest/credentials-fixture").is_dir());
        for (state, consumer, reason) in [
            ("no parent", &no_parent, CHANGED),
            ("no leaf", &no_leaf, CHANGED),
            ("a file for a parent", &file_parent, CHANGED),
            ("a link for a parent", &link_parent, parent_link_reason),
        ] {
            let line = lookup_miss(consumer, &relay.path, script);
            assert!(line.ends_with(reason), "git={git} {state}: {line}");
            assert!(
                !line.contains("credentials-fixture") && !line.contains("nest"),
                "git={git} {state}: {line}"
            );
        }
        assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    }
}

/// A directory the run looked at and never listed, holding a file Git does not track that the run
/// read. Git's absence marker at the directory is what makes a later `git add` of that file change the
/// proof. Holding the directory by its name would take the key and drop the marker, so it stays as it
/// was, and the pass is not shared.
#[test]
fn a_git_ignored_child_of_a_protected_name_directory_keeps_the_pass_local() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let script =
        "test -d credentials-fixture && cat credentials-fixture/child >/dev/null; printf ran";
    let producer = workspace(&temp.0, "producer");
    git_repo(&producer);
    git_ignore(&producer, "credentials-fixture/child");
    mode_dir(&producer.join("credentials-fixture"), 0o755);
    fs::write(producer.join("credentials-fixture/child"), b"untracked").unwrap();
    let first = output(&producer, &relay.path, script, &[]);
    recorded(&first);
    let log = stderr(&first);
    let reason = log
        .lines()
        .find(|s| s.starts_with("stoop: could not publish pass:"))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(
        reason.contains("protected input has an unverifiable kind (directory)"),
        "{reason}"
    );
    assert!(!reason.contains("credentials-fixture"), "{reason}");
    assert!(relay.state.lock().unwrap().records.is_empty());

    // A checkout that tracks that file, with other bytes, is offered nothing to skip with.
    let consumer = workspace(&temp.0, "consumer");
    git_repo(&consumer);
    mode_dir(&consumer.join("credentials-fixture"), 0o755);
    fs::write(
        consumer.join("credentials-fixture/child"),
        b"tracked, other bytes",
    )
    .unwrap();
    support::git(&consumer, &["add", "--", "credentials-fixture/child"]);
    let result = output(&consumer, &relay.path, script, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran");
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    let state = relay.state.lock().unwrap();
    assert!(state.records.is_empty());
    assert!(state.uses.is_empty());
}

/// A git-ignored dependency tree holds a directory with a protected name, which the run looks at and
/// never lists. The tree is held by its topmost ignored name, the directory by its name and bits,
/// and nothing sits beneath the directory, so the pass is shared and reused.
#[test]
fn a_protected_name_directory_inside_an_ignored_tree_is_shared() {
    for git in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let root = |name: &str| {
            let root = workspace(&temp.0, name);
            if git {
                git_repo(&root);
                git_ignore(&root, "deps/");
            }
            mode_dir(&root.join("deps/pkg/credentials-dir"), 0o755);
            fs::write(root.join("deps/pkg/index.js"), b"module.exports = 1").unwrap();
            root
        };
        let script =
            "cat deps/pkg/index.js >/dev/null; test -d deps/pkg/credentials-dir && printf ran";
        let producer = root("producer");
        let first = output(&producer, &relay.path, script, &[]);
        recorded(&first);
        assert!(
            !stderr(&first).contains("could not publish pass"),
            "git={git}: {}",
            stderr(&first)
        );
        let inputs = published_inputs(&relay);
        let held = inputs
            .iter()
            .find(|input| input["path"] == "deps/pkg/credentials-dir")
            .unwrap_or_else(|| panic!("git={git}: {inputs:?}"));
        assert_eq!(held["id"], "pd:0755", "git={git}: {inputs:?}");
        assert!(
            inputs.iter().all(|input| !input["path"]
                .as_str()
                .unwrap()
                .starts_with("deps/pkg/credentials-dir/")),
            "git={git}: {inputs:?}"
        );

        let clean = root("clean");
        let hit = output(&clean, &relay.path, script, &[]);
        skipped(&hit);
        assert!(
            stderr(&hit).contains("pass from run 42 attempt 1"),
            "git={git}: {}",
            stderr(&hit)
        );

        // Without the directory the pass does not apply, and the reason names no directory.
        let missing = root("missing");
        fs::remove_dir(missing.join("deps/pkg/credentials-dir")).unwrap();
        let line = lookup_miss(&missing, &relay.path, script);
        assert!(line.ends_with(CHANGED), "git={git}: {line}");
        assert!(!line.contains("credentials-dir"), "git={git}: {line}");
        assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    }
}

/// What a run saw beneath a directory held by its name cannot travel with it, and leaving it out would
/// let the pass skip a run whose files changed. A file, a link, a tracked name and an untracked one
/// all keep the pass local, and the reason names a class and never a name.
#[test]
fn nothing_beneath_a_protected_name_directory_is_shared_with_it() {
    use std::os::unix::fs::symlink;

    for git in [true, false] {
        for (what, script) in [
            (
                "a file",
                "test -d credentials-fixture && cat credentials-fixture/child >/dev/null; printf ran",
            ),
            (
                "a link",
                "test -d credentials-fixture && cat credentials-fixture/link >/dev/null; printf ran",
            ),
        ] {
            let temp = Temp::new();
            let relay = Relay::new(temp.0.join("relay.sock"));
            let producer = workspace(&temp.0, "producer");
            if git {
                git_repo(&producer);
            }
            mode_dir(&producer.join("credentials-fixture"), 0o755);
            fs::write(producer.join("credentials-fixture/child"), b"child bytes").unwrap();
            symlink("../input", producer.join("credentials-fixture/link")).unwrap();
            if git {
                support::git(
                    &producer,
                    &[
                        "add",
                        "--",
                        "credentials-fixture/child",
                        "credentials-fixture/link",
                    ],
                );
            }
            let result = output(&producer, &relay.path, script, &[]);
            recorded(&result);
            let log = stderr(&result);
            let reason = log
                .lines()
                .find(|s| s.starts_with("stoop: could not publish pass:"))
                .unwrap_or_else(|| panic!("git={git} {what}: {log}"));
            assert!(
                reason.contains("protected directory has an observation beneath it"),
                "git={git} {what}: {reason}"
            );
            assert!(
                !reason.contains("credentials-fixture"),
                "git={git} {what}: {reason}"
            );
            assert!(
                relay.state.lock().unwrap().records.is_empty(),
                "git={git} {what}"
            );
        }
    }
}

/// `stoop <action>` against a local store, with no shared pass service.
fn local(action: &str, root: &Path, store: &Path, script: &str) -> Output {
    let mut command = support::stoop();
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("STOOP_REPORT", "off")
        .env("STOOP_LEARN_VOLATILE", "0")
        .env("STOOP_STORE", store)
        .env("STOOP_NO_OUTPUTS", "1")
        .env("FAIL", "0")
        .current_dir(root)
        .args([
            action,
            "--root",
            ".",
            "--key",
            "local",
            "--ignore-env",
            "FAIL",
            "--ignore-env",
            "STOOP_FULL",
            "--",
            "sh",
            "-c",
            script,
        ]);
    support::preserve_observer(&mut command);
    command.output().unwrap()
}

/// A directory held by its name and bits is compared on the machine that recorded it too, so another
/// mode is a miss there, and the lookup and the explanation name a class and never the directory.
#[test]
fn a_local_miss_on_a_protected_name_directory_names_a_class_and_not_the_directory() {
    let temp = Temp::new();
    let root = workspace(&temp.0, "root");
    let store = temp.0.join("store");
    // The name is spelled out of two pieces so that nothing the command line shows contains it.
    let script = "d=credentials-; d=${d}fixture; test -d \"$d\" && printf ran";
    mode_dir(&root.join("credentials-fixture"), 0o755);
    recorded(&local("run", &root, &store, script));
    skipped(&local("run", &root, &store, script));

    mode_dir(&root.join("credentials-fixture"), 0o700);
    let explained = local("explain", &root, &store, script);
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&explained.stdout),
        stderr(&explained)
    );
    assert!(text.contains("[protected directory]"), "{text}");
    assert!(!text.contains("credentials-fixture"), "{text}");

    let miss = local("run", &root, &store, script);
    assert!(miss.status.success(), "{}", stderr(&miss));
    assert_eq!(miss.stdout, b"ran");
    let log = stderr(&miss);
    let line = log
        .lines()
        .find(|line| line.starts_with("stoop: run "))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(line.contains("[protected directory] changed"), "{line}");
    assert!(!log.contains("credentials-fixture"), "{log}");
}

#[test]
fn a_directory_that_a_directory_rule_protects_is_still_refused_as_a_directory() {
    for name in [".aws", ".docker/config.json"] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let producer = workspace(&temp.0, "producer");
        fs::create_dir_all(producer.join(name)).unwrap();
        let result = output(
            &producer,
            &relay.path,
            &format!("test -d {name} && printf ran"),
            &[],
        );
        recorded(&result);
        let log = stderr(&result);
        let reason = log
            .lines()
            .find(|s| s.starts_with("stoop: could not publish pass:"))
            .unwrap_or_else(|| panic!("{name}: {log}"));
        assert!(
            reason.contains("protected input has an unverifiable kind (directory)"),
            "{name}: {reason}"
        );
        assert!(!reason.contains(name), "{name}: {reason}");
        assert!(relay.state.lock().unwrap().records.is_empty(), "{name}");
    }
}

#[test]
fn missing_shared_identity_runs_without_disclosing_the_observation() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    let consumer = workspace(&temp.0, "consumer");
    let name = "comparison-sentinel";
    fs::write(producer.join(name), b"private-bytes").unwrap();
    let script =
        "if test -f comparison-sentinel; then cat comparison-sentinel >/dev/null; fi; printf ran";
    recorded(&output(&producer, &relay.path, script, &[]));

    // A socket has no comparable file identity, even when running as root.
    let _listener = UnixListener::bind(consumer.join(name)).unwrap();
    let miss = output(&consumer, &relay.path, script, &[]);
    assert!(miss.status.success(), "{}", stderr(&miss));
    assert_eq!(miss.stdout, b"ran");
    let log = stderr(&miss);
    let reason = log
        .lines()
        .find(|line| line.starts_with("stoop: run "))
        .unwrap();
    assert!(
        reason.ends_with("shared input or prior could not be verified (identity-unavailable)"),
        "{reason}"
    );
    assert!(!reason.contains(name) && !reason.contains("private-bytes"));
    assert!(relay.state.lock().unwrap().uses.is_empty());
}

#[test]
fn fresh_git_checkout_reuses_a_pass_with_ignored_dependencies() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let git = |root: &Path, args: &[&str]| {
        assert!(Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args(args)
            .status()
            .unwrap()
            .success());
    };
    let producer = workspace(&temp.0, "producer");
    let consumer = workspace(&temp.0, "consumer");
    for root in [&producer, &consumer] {
        git(root, &["init", "-q"]);
        git_ignore(root, "lib/local\ndeps/");
        fs::create_dir(root.join("lib")).unwrap();
        fs::write(root.join("lib/tracked"), b"tracked").unwrap();
        git(root, &["add", "--", "input", "lib"]);
        fs::write(root.join("lib/local"), b"generated").unwrap();
        fs::create_dir(root.join("deps")).unwrap();
        fs::write(root.join("deps/installed"), b"installed").unwrap();
    }
    let script = "cat deps/installed input >/dev/null; ls lib >/dev/null; printf ran";
    recorded(&output(&producer, &relay.path, script, &[]));
    let hit = output(&consumer, &relay.path, script, &[]);
    skipped(&hit);
    assert!(stderr(&hit).contains("pass from run 42 attempt 1"));
    git(&consumer, &["add", "-f", "--", "deps/installed"]);
    let changed = output(&consumer, &relay.path, script, &[]);
    recorded(&changed);
    assert!(
        !stderr(&changed).contains("no proof yet"),
        "{}",
        stderr(&changed)
    );
    assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
}

#[test]
fn a_tracked_file_miss_does_not_hide_an_older_git_absence() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let setup = |name, bytes: &[u8], tracked| {
        let root = workspace(&temp.0, name);
        support::git(&root, &["init", "-q"]);
        fs::write(root.join("optional"), bytes).unwrap();
        support::git(&root, &["add", "--", "input"]);
        if tracked {
            support::git(&root, &["add", "--", "optional"]);
        } else {
            git_ignore(&root, "optional");
        }
        root
    };
    let script = "cat input optional >/dev/null; printf ran";
    let older = setup("untracked", b"local", false);
    let newer = setup("tracked", b"tracked", true);
    let current = setup("current", b"local", false);
    recorded(&output(&older, &relay.path, script, &[]));
    relay
        .state
        .lock()
        .unwrap()
        .records
        .values_mut()
        .next()
        .unwrap()
        .origin
        .run_id = "41".into();
    recorded(&output(&newer, &relay.path, script, &[]));
    let expected_reads = {
        let mut state = relay.state.lock().unwrap();
        state.blob_reads.clear();
        let mut records: Vec<_> = state.records.values().collect();
        records.sort_by(|a, b| b.origin.run_id.cmp(&a.origin.run_id));
        let [new, old] = records.as_slice() else {
            panic!("expected both recordings");
        };
        assert_eq!(new.envelope.key, old.envelope.key);
        assert_ne!(new.envelope.content, old.envelope.content);
        [
            new.envelope.proof_hash.clone(),
            old.envelope.proof_hash.clone(),
        ]
    };
    let hit = output(&current, &relay.path, script, &[]);
    assert_eq!(relay.state.lock().unwrap().blob_reads, expected_reads);
    skipped(&hit);
    assert!(
        stderr(&hit).contains("pass from run 41 attempt 1"),
        "{}",
        stderr(&hit)
    );
}

#[test]
fn slow_discovery_after_admission_runs_and_publishes_the_new_result() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    let consumer = workspace(&temp.0, "consumer");
    recorded(&output(&producer, &relay.path, SCRIPT, &[]));
    relay.state.lock().unwrap().stall_discovery_blob = true;
    let result = command(&consumer, &relay.path, SCRIPT, &[])
        .env("GITHUB_ACTIONS", "true")
        .env("STOOP_LOOKUP_TIMEOUT", "1s")
        .output()
        .unwrap();
    recorded(&result);
    let log = stderr(&result);
    let scan: serde_json::Value = serde_json::from_str(
        log.lines()
            .find_map(|line| line.strip_prefix("stoop: pass-lookup-v1 "))
            .expect("deadline scan"),
    )
    .unwrap();
    assert_eq!(scan["rows"], 1, "{log}");
    assert_eq!(scan["proof_downloads"], 1, "{log}");
    assert_ne!(scan["outcome"], "hit", "{log}");
    assert!(
        stderr(&result).contains("relay deadline elapsed"),
        "{}",
        stderr(&result)
    );
    let state = relay.state.lock().unwrap();
    assert_eq!(state.publish_calls, 2);
    assert!(state.uses.is_empty());
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn paused_lookup_advances_while_running_and_rechecks_a_late_older_pass() {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::Stdio;
    use std::time::Instant;

    const ROWS: usize = 20;
    fn foreground_scan(result: &Output) -> serde_json::Value {
        let log = stderr(result);
        assert!(result.status.success(), "{log}");
        assert!(!log.contains("pass store unavailable"), "{log}");
        assert!(!log.contains("lookup timed out"), "{log}");
        serde_json::from_str(
            log.lines()
                .find_map(|line| line.strip_prefix("stoop: pass-lookup-v1 "))
                .unwrap_or_else(|| panic!("missing foreground scan: {log}")),
        )
        .unwrap()
    }

    fn assert_paused(result: &Output) {
        let scan = foreground_scan(result);
        assert_eq!(scan["outcome"], "paused", "{scan}");
        assert_eq!(scan["rows"], ROWS, "{scan}");
        assert_eq!(scan["proof_downloads"], 16, "{scan}");
        assert_eq!(scan["unread"], ROWS - 16, "{scan}");
        assert!(scan["check_ms"].is_u64(), "{scan}");
    }

    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let script = temp.0.join("step.sh");
    fs::write(
        &script,
        r#"read -r branch < input
cat "part-$branch" >/dev/null
read -r -t 60 gate < ../gate || exit 73
printf '%s' "$gate"
"#,
    )
    .unwrap();
    let job = |name: &str, branch: &str| {
        let root = workspace(&temp.0, name);
        fs::write(root.join("input"), format!("{branch}\n")).unwrap();
        fs::write(root.join(format!("part-{branch}")), "data").unwrap();
        let mut job = shell_command(&root, &relay.path, &script, "checks", "{}");
        job.env_remove("STOOP_NO_OUTPUTS")
            .env("GITHUB_ACTIONS", "true")
            .env("STOOP_LOOKUP_TIMEOUT", "30s")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        job
    };

    // Each run reads a distinct path list. Hold its row out of the index while
    // recording the others so setup does not itself scan a growing history.
    fs::write(temp.0.join("gate"), "ran\n").unwrap();
    let mut history = Vec::new();
    let mut launch = String::new();
    for i in 0..ROWS {
        let branch = format!("old-{i}");
        let mut producer = job(&branch, &branch);
        if i == 0 {
            // Discover the actual launcher under this test run's tier selection. Debug
            // disables peer stopping, so use it only on the first history producer.
            producer.env("STOOP_DEBUG", "1");
        }
        let result = producer.output().unwrap();
        recorded(&result);
        if i == 0 {
            launch = stderr(&result);
        }
        let mut state = relay.state.lock().unwrap();
        let (signature, mut row) = state.records.drain().next().expect("published row");
        row.origin.run_id = (100 - i).to_string();
        history.push((signature, row));
    }
    let hashes: Vec<_> = history
        .iter()
        .map(|(_, row)| row.envelope.proof_hash.clone())
        .collect();
    relay.state.lock().unwrap().records.extend(history);

    // A host-only lookup cannot hand off. It must find the oldest recording before
    // launch even on a runner where the default launcher can stop a command.
    fs::write(temp.0.join("gate"), "unexpected launch\n").unwrap();
    let deep = job("host-only", &format!("old-{}", ROWS - 1))
        .env("STOOP_OVERLAY_TIERS", "fuse-host")
        .output()
        .unwrap();
    let scan = foreground_scan(&deep);
    assert_eq!(scan["outcome"], "hit", "{scan}");
    assert_eq!(scan["rows"], ROWS, "{scan}");
    assert_eq!(scan["proof_downloads"], ROWS, "{scan}");
    assert!(stderr(&deep).contains("stoop: skip"), "{deep:?}");
    assert!(!stderr(&deep).contains("stoop: exited early"), "{deep:?}");
    assert_eq!(deep.stdout, b"ran", "{deep:?}");
    assert!(relay.state.lock().unwrap().blob_reads.starts_with(&hashes));

    // Only the namespace launchers register a stopper. An unknown or missing
    // launch diagnostic must not silently drop the watcher assertions.
    let tier = launch.lines().rev().find_map(|line| {
        line.strip_prefix("stoop: overlay frontend=")?
            .split_once(" tier=")
            .map(|(_, tier)| tier)
    });
    let tier = match tier {
        _ if launch.contains("recording with the ptrace tracer instead") => {
            eprintln!("ptrace fallback: checked foreground lookup only");
            return;
        }
        Some("fuse-host") => {
            eprintln!("fuse-host: checked foreground lookup only");
            return;
        }
        Some(tier @ ("fuse-userns" | "fuse-sudo" | "nfs-sudo")) => tier,
        _ => panic!("unknown launcher: {launch}"),
    };
    let start = |name: &str| {
        {
            let mut state = relay.state.lock().unwrap();
            state.blob_reads.clear();
            state.reads_at_listing.clear();
            state.find_probes.clear();
        }
        let mut job = job(&format!("{name}/checkout"), "current");
        job.env("STOOP_OVERLAY_TIERS", tier);
        let path = temp.0.join(name).join("gate");
        let fifo = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let mut child = job.spawn().unwrap();
        // A writer can connect only once the command has read both inputs.
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            match fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
            {
                Ok(writer) => return (child, writer),
                Err(e) if e.raw_os_error() == Some(libc::ENXIO) => {}
                Err(e) => panic!("open gate: {e}"),
            }
            if child.try_wait().unwrap().is_some() || Instant::now() >= end {
                let _ = child.kill();
                panic!("command never reached gate: {:?}", child.wait_with_output());
            }
            thread::sleep(Duration::from_millis(10));
        }
    };

    // Keep a true miss silent through two watcher reads, then finish normally.
    let (mut child, mut writer) = start("miss");
    let end = Instant::now() + Duration::from_secs(20);
    while relay.state.lock().unwrap().blob_reads.len() < 18 {
        if child.try_wait().unwrap().is_some() || Instant::now() >= end {
            drop(writer);
            panic!("watcher made no progress: {:?}", child.wait_with_output());
        }
        thread::sleep(Duration::from_millis(10));
    }
    writer.write_all(b"ran\n").unwrap();
    let result = child.wait_with_output().unwrap();
    recorded(&result);
    assert_paused(&result);
    assert!(!stderr(&result).contains("stoop: pass-missed-v1 "));
    let mut winner = {
        let mut state = relay.state.lock().unwrap();
        assert!(
            state.reads_at_listing.starts_with(&[0, 16, 17]),
            "{:?}",
            state.reads_at_listing
        );
        assert!(
            hashes.starts_with(&state.blob_reads),
            "{:?}",
            state.blob_reads
        );
        assert_eq!(state.publish_calls, ROWS + 1);
        assert_eq!(state.records.len(), ROWS + 1);
        let signature = state
            .records
            .iter()
            .find(|(_, row)| !hashes.contains(&row.envelope.proof_hash))
            .expect("the miss published its result")
            .0
            .clone();
        state.records.remove(&signature).unwrap()
    };

    // Even a producer with a lower run id takes precedence over queued history.
    // Do not release the first invocation: only a clean retry can print "retry".
    winner.origin.run_id = "1".into();
    for (name, contest) in [("hit", false), ("contested", true)] {
        let (child, hold) = start(name);
        let gate = temp.0.join(name).join("gate");
        fs::remove_file(&gate).unwrap();
        fs::write(&gate, if contest { "retry\n" } else { "ran\n" }).unwrap();
        let signature = &winner.envelope.signature;
        let max_history = {
            let mut state = relay.state.lock().unwrap();
            state.records.insert(signature.clone(), winner.clone());
            state.contest_on_relist = contest.then(|| signature.clone());
            // Only an in-flight poll can still start a read of an old row.
            let before = state.blob_reads.len();
            before + usize::from(state.reads_at_listing.last() == Some(&before))
        };
        let result = child.wait_with_output().unwrap();
        drop(hold);
        assert_paused(&result);
        let log = stderr(&result);
        let mut state = relay.state.lock().unwrap();
        let reads = &state.blob_reads;
        let first = reads
            .iter()
            .position(|hash| hash == &winner.envelope.proof_hash)
            .unwrap_or_else(|| panic!("winner never read: {reads:?}, {log}"));
        assert!(
            first <= max_history && hashes.starts_with(&reads[..first]),
            "{reads:?}"
        );
        assert!(
            reads[first..].iter().all(|hash| !hashes.contains(hash)),
            "{reads:?}"
        );
        assert!(!state.find_probes.is_empty(), "{log}");
        if contest {
            assert!(state.records[signature].contested, "{log}");
            assert!(!log.contains("stoop: exited early"), "{log}");
            assert!(!log.contains("stoop: skip"), "{log}");
            assert_eq!(result.stdout, b"retry", "{log}");
        } else {
            assert!(log.contains("stoop: exited early"), "{log}");
            assert!(!log.contains("stoop: recorded"), "{log}");
            assert_eq!(result.stdout, b"ran", "{log}");
            assert!(
                reads[first + 1..].contains(&winner.envelope.proof_hash),
                "{reads:?}"
            );
            state.records.remove(signature);
        }
    }
}

#[test]
fn a_cold_lookup_checks_all_pages_but_does_not_fetch_every_recording() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "producer");
    recorded(&output(&producer, &relay.path, SCRIPT, &[]));
    let recorded_hash = {
        let mut state = relay.state.lock().unwrap();
        let current = state.records.values().next().unwrap().clone();
        // Older rows sort before the live recording. Their blobs are
        // unavailable. Reading even one would turn this hit into a miss.
        for n in 1..=2 * wire::MAX_CANDIDATES_PER_PAGE {
            let mut old = current.clone();
            old.origin.run_id = "9".into();
            old.envelope.signature = format!("s-{n:064x}");
            old.envelope.proof_hash = format!("{n:064x}");
            state.records.insert(old.envelope.signature.clone(), old);
        }
        state.candidate_keys.clear();
        current.envelope.proof_hash
    };

    let consumer = workspace(&temp.0, "consumer");
    skipped(&output(&consumer, &relay.path, SCRIPT, &[]));
    {
        let mut state = relay.state.lock().unwrap();
        assert_eq!(state.candidate_keys.len(), 3);
        assert_eq!(state.blob_reads, std::slice::from_ref(&recorded_hash));
        assert_eq!(state.uses.len(), 1);
        assert!(!state.find_probes.is_empty());
        state.blob_reads.clear();
        state.find_probes.clear();
        state.candidate_keys.clear();
    }

    // One verified path list rules out every recording for the old bytes.
    let changed = workspace(&temp.0, "changed");
    fs::write(changed.join("input"), b"changed").unwrap();
    let result = output(&changed, &relay.path, SCRIPT, &[]);
    recorded(&result);
    assert!(!stderr(&result).contains("pass store unavailable"));
    let state = relay.state.lock().unwrap();
    assert_eq!(state.candidate_keys.len(), 3);
    assert_eq!(state.blob_reads, [recorded_hash]);
    assert!(state.find_probes.is_empty());
    assert_eq!(state.uses.len(), 1);
}

/// A command that takes one of three paths through its script, so each state of the checkout reads a
/// different list of paths.
const BRANCHING: &str = "if test -f s1; then cat p1 >/dev/null; elif test -f s2; then cat p2 >/dev/null; else cat p3 >/dev/null; fi; printf ran";

/// A row for the same path list as `like`, with a signature and a content of its own and no blob behind
/// it. A lookup that asks the relay for the blob fails, so a test that holds one shows the lookup did not.
fn dead_row(like: &Record, n: usize, run: usize) -> Record {
    let mut row = like.clone();
    row.envelope.signature = format!("s-{n:064x}");
    row.envelope.proof_hash = format!("{n:064x}");
    row.envelope.content = format!("c-{n:064x}");
    row.origin.run_id = run.to_string();
    row
}

/// Record `script` from `root`, and return the row it published, as run `run`.
fn record_row(relay: &Relay, root: &Path, script: &str, opts: &[&str], run: usize) -> Record {
    let before: std::collections::HashSet<String> = relay
        .state
        .lock()
        .unwrap()
        .records
        .keys()
        .cloned()
        .collect();
    recorded(&output(root, &relay.path, script, opts));
    let mut state = relay.state.lock().unwrap();
    let signature = state
        .records
        .keys()
        .find(|signature| !before.contains(*signature))
        .expect("the run published a pass")
        .clone();
    let row = state.records.get_mut(&signature).unwrap();
    row.origin.run_id = run.to_string();
    row.clone()
}

/// A relay holding `dead` rows that nothing serves, ahead of four that are real: one for each of two path
/// lists, and two for a third, of which the older matches a checkout whose `p3` holds "p3 bytes".
fn branching_rows(temp: &Temp, relay: &Relay, dead: usize) -> Vec<Record> {
    let root = |name: &str, files: &[(&str, &str)]| {
        let root = workspace(&temp.0, name);
        for (file, bytes) in files {
            fs::write(root.join(file), bytes).unwrap();
        }
        root
    };
    let first = root("first", &[("s1", "1"), ("p1", "one")]);
    let second = root("second", &[("s2", "2"), ("p2", "two")]);
    let third_other = root("third-other", &[("p3", "other bytes")]);
    let third = root("third", &[("p3", "p3 bytes")]);
    let rows: Vec<Record> = [
        (first, 9004),
        (second, 9003),
        (third_other, 9002),
        (third, 1),
    ]
    .iter()
    .map(|(root, run)| record_row(relay, root, BRANCHING, &[], *run))
    .collect();
    let mut state = relay.state.lock().unwrap();
    for n in 0..dead {
        let row = dead_row(&rows[n % 3], n, 2000 - n);
        state.records.insert(row.envelope.signature.clone(), row);
    }
    rows
}

#[test]
fn a_thousand_rows_over_three_path_lists_cost_one_read_each_and_the_match() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let rows = branching_rows(&temp, &relay, 996);
    assert_eq!(relay.state.lock().unwrap().records.len(), 1000);
    let hashes: Vec<String> = rows
        .iter()
        .map(|row| row.envelope.proof_hash.clone())
        .collect();
    for matching in [true, false] {
        let consumer = workspace(&temp.0, if matching { "hit" } else { "miss" });
        let bytes = if matching { "p3 bytes" } else { "changed" };
        fs::write(consumer.join("p3"), bytes).unwrap();
        relay.state.lock().unwrap().blob_reads.clear();
        let started = std::time::Instant::now();
        let result = output(&consumer, &relay.path, BRANCHING, &[]);
        let took = started.elapsed();
        let reads = relay.state.lock().unwrap().blob_reads.clone();
        eprintln!(
            "1000 rows, match={matching}: {} reads, {took:?}",
            reads.len()
        );
        if matching {
            // The first row of each path list, and the match: no other row is asked for.
            skipped(&result);
            assert_eq!(reads, hashes);
        } else {
            // One read for each path list, and the rest are ruled out.
            recorded(&result);
            assert_eq!(reads, hashes[..3]);
        }
    }
}

#[test]
fn a_lookup_in_github_actions_prints_one_line_of_counts_and_no_other_does() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    branching_rows(&temp, &relay, 6);
    let consumer = workspace(&temp.0, "consumer");
    fs::write(consumer.join("p3"), "p3 bytes").unwrap();
    let lookup = |env: &[(&str, &str)]| {
        let mut command = command(&consumer, &relay.path, BRANCHING, &["--no-record"]);
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().unwrap()
    };
    let counted = |result: &Output| -> Vec<String> {
        stderr(result)
            .lines()
            .filter(|line| line.starts_with("stoop: pass-lookup-v1 "))
            .map(str::to_owned)
            .collect()
    };
    let result = lookup(&[("GITHUB_ACTIONS", "true")]);
    skipped(&result);
    let lines = counted(&result);
    assert_eq!(lines.len(), 1, "{}", stderr(&result));
    let json = lines[0].trim_start_matches("stoop: pass-lookup-v1 ");
    assert!(
        json.starts_with(
            r#"{"rows":10,"seeds":3,"views_exact":3,"views_empty":0,"views_primary":0,"views_unknown":0,"prefiltered":6,"deferred":0,"proof_downloads":4,"listing_ms":"#
        ),
        "{json}"
    );
    let counts: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(counts["outcome"], "hit");
    assert!(counts["scan_ms"].is_u64());
    // The line is counts only: nothing names a key, a path or a file.
    assert!(!json.contains("p3") && !json.contains("sh-"), "{json}");
    // Quiet, and outside GitHub Actions, a lookup prints none.
    for env in [
        &[("GITHUB_ACTIONS", "true"), ("STOOP_QUIET", "1")][..],
        &[][..],
    ] {
        let result = lookup(env);
        assert!(result.status.success(), "{}", stderr(&result));
        assert!(counted(&result).is_empty(), "{}", stderr(&result));
    }
    // A lookup that misses says so.
    fs::write(consumer.join("p3"), "changed").unwrap();
    let result = lookup(&[("GITHUB_ACTIONS", "true")]);
    let lines = counted(&result);
    assert_eq!(lines.len(), 1, "{}", stderr(&result));
    let counts: serde_json::Value =
        serde_json::from_str(lines[0].trim_start_matches("stoop: pass-lookup-v1 ")).unwrap();
    assert_eq!(counts["outcome"], "miss");
    assert_eq!(counts["proof_downloads"], 3);
}

/// A Git checkout with a tracked directory `lib` and a tracked `input` holding `bytes`.
fn listed_checkout(parent: &Path, name: &str, bytes: &str) -> PathBuf {
    let root = workspace(parent, name);
    fs::write(root.join("input"), bytes).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::write(root.join("lib/tracked"), b"tracked").unwrap();
    support::git(&root, &["init", "-q"]);
    support::git(&root, &["add", "--", "input", "lib"]);
    root
}

const LISTED: &str = "ls lib >/dev/null; cat input >/dev/null; printf ran";

fn ran_without_skipping(result: &Output) {
    assert!(result.status.success(), "{}", stderr(result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(result));
    assert!(
        !stderr(result).contains("stoop: skip"),
        "{}",
        stderr(result)
    );
}

#[test]
fn what_a_listed_directory_holds_decides_which_rows_are_read() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    // One path list, recorded twice: the newer for other bytes, and the older for the bytes below.
    let other = record_row(
        &relay,
        &listed_checkout(&temp.0, "other", "other bytes"),
        LISTED,
        &[],
        43,
    );
    let matching = record_row(
        &relay,
        &listed_checkout(&temp.0, "matching", "same bytes"),
        LISTED,
        &[],
        41,
    );
    let dead = dead_row(&matching, 1, 42);
    relay
        .state
        .lock()
        .unwrap()
        .records
        .insert(dead.envelope.signature.clone(), dead);
    let reads = || relay.state.lock().unwrap().blob_reads.clone();
    relay.state.lock().unwrap().blob_reads.clear();

    // A file Git ignores is not in the listing, so the older row still matches. The row between
    // them has a content the directory cannot give, and is not read.
    let untracked = listed_checkout(&temp.0, "untracked", "same bytes");
    git_ignore(&untracked, "lib/extra");
    fs::write(untracked.join("lib/extra"), b"untracked").unwrap();
    skipped(&output(&untracked, &relay.path, LISTED, &["--no-record"]));
    assert_eq!(
        reads(),
        [&other, &matching].map(|row| row.envelope.proof_hash.clone())
    );

    // A tracked file is, so no row matches. One read, for the first row, rules out the rest.
    relay.state.lock().unwrap().blob_reads.clear();
    let tracked = listed_checkout(&temp.0, "tracked", "same bytes");
    fs::write(tracked.join("lib/extra"), b"tracked").unwrap();
    support::git(&tracked, &["add", "--", "lib/extra"]);
    ran_without_skipping(&output(&tracked, &relay.path, LISTED, &["--no-record"]));
    assert_eq!(reads(), std::slice::from_ref(&other.envelope.proof_hash));
}

#[test]
fn a_recording_made_under_other_ignore_rules_is_never_a_hit() {
    let temp = Temp::new();
    // One recording whose rules leave out a file the command lists, and one whose rules touch nothing it
    // reads. Both ran for the bytes the consumer has, so only their rules say they are not a match.
    for (variant, ignore) in [("moved", "lib/extra"), ("same", "unrelated-name")] {
        let relay = Relay::new(temp.0.join(format!("relay-{variant}.sock")));
        let tree = |name: &str, bytes: &str| {
            let root = listed_checkout(&temp.0, &format!("{variant}-{name}"), bytes);
            fs::write(root.join("lib/extra"), b"tracked").unwrap();
            support::git(&root, &["add", "--", "lib/extra"]);
            root
        };
        let other = record_row(&relay, &tree("other", "other bytes"), LISTED, &[], 43);
        let ignoring = record_row(
            &relay,
            &tree("ignoring", "same bytes"),
            LISTED,
            &["--ignore", ignore],
            42,
        );
        relay.state.lock().unwrap().blob_reads.clear();
        let consumer = tree("consumer", "same bytes");
        ran_without_skipping(&output(&consumer, &relay.path, LISTED, &["--no-record"]));
        let reads = relay.state.lock().unwrap().blob_reads.clone();
        // No row is asked for twice, and none outside the two.
        let mut once = reads.clone();
        once.sort();
        once.dedup();
        assert_eq!(once.len(), reads.len(), "{variant}: {reads:?}");
        assert!(
            reads.iter().all(|hash| {
                *hash == other.envelope.proof_hash || *hash == ignoring.envelope.proof_hash
            }),
            "{variant}: {reads:?}"
        );
        if variant == "same" {
            // The same path list and the same content as the consumer's: the row is let through to the
            // comparison, and the rules it ran under are what turn it away.
            assert_eq!(other.envelope.pathset.id, ignoring.envelope.pathset.id);
            assert_eq!(
                reads,
                [&other, &ignoring].map(|row| row.envelope.proof_hash.clone())
            );
        }
    }
}

#[test]
fn a_path_list_is_read_again_once_a_download_has_changed_the_files() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let consumer = workspace(&temp.0, "consumer");
    fs::write(consumer.join("input"), b"neither").unwrap();
    // Three rows for one path list, newest first. The second is ruled out as soon as the files are read.
    let rows: Vec<Record> = [("first", 104), ("third", 103), ("second", 101)]
        .iter()
        .map(|(name, run)| {
            let root = workspace(&temp.0, name);
            fs::write(root.join("input"), name).unwrap();
            record_row(&relay, &root, SCRIPT, &[], *run)
        })
        .collect();
    let invalid = {
        let mut state = relay.state.lock().unwrap();
        // Between the second and the third, a recording for another path list that cannot be used. The
        // bytes the last row needs arrive while it is in flight, so what the files were when they were
        // read for the second row no longer says what they are.
        let mut row = rows[0].clone();
        let hash = blake3::hash(b"invalid").to_hex().to_string();
        row.origin.run_id = "102".into();
        row.envelope.pathset.id = format!("ps-{hash}");
        row.envelope.pathset.blob_hash = hash.clone();
        row.envelope.signature = format!("s-{hash}");
        row.envelope.proof_hash = hash.clone();
        state.records.insert(row.envelope.signature.clone(), row);
        state.blobs.insert(hash.clone(), b"invalid".to_vec());
        state.blob_reads.clear();
        state.rewrite_during_blob =
            Some((hash.clone(), consumer.join("input"), b"second".to_vec()));
        hash
    };
    skipped(&output(&consumer, &relay.path, SCRIPT, &[]));
    assert_eq!(fs::read(consumer.join("input")).unwrap(), b"second");
    // The row the first reading ruled out was never read, and the last was read once the files had changed.
    assert_eq!(
        relay.state.lock().unwrap().blob_reads,
        [
            rows[0].envelope.proof_hash.clone(),
            invalid,
            rows[2].envelope.proof_hash.clone(),
        ]
    );
}

#[test]
fn a_contested_row_that_matches_is_never_read() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let other_root = workspace(&temp.0, "other");
    fs::write(other_root.join("input"), "other bytes").unwrap();
    let other = record_row(&relay, &other_root, SCRIPT, &[], 43);
    let matching = record_row(&relay, &workspace(&temp.0, "matching"), SCRIPT, &[], 42);
    relay
        .state
        .lock()
        .unwrap()
        .records
        .get_mut(&matching.envelope.signature)
        .unwrap()
        .contested = true;
    relay.state.lock().unwrap().blob_reads.clear();
    let consumer = workspace(&temp.0, "consumer");
    let result = output(&consumer, &relay.path, SCRIPT, &["--no-record"]);
    ran_without_skipping(&result);
    assert_eq!(
        relay.state.lock().unwrap().blob_reads,
        std::slice::from_ref(&other.envelope.proof_hash)
    );
    assert!(
        stderr(&result).contains("pass contested by run 42"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn throttled_command_lookup_retries_once_then_runs_if_still_limited() {
    for throttles in [1, 2] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let producer = workspace(&temp.0, "producer");
        let consumer = workspace(&temp.0, "consumer");
        recorded(&output(&producer, &relay.path, SCRIPT, &[]));
        let key = {
            let mut state = relay.state.lock().unwrap();
            state.candidate_keys.clear();
            state.throttle_continuation = throttles;
            state.records.values().next().unwrap().envelope.key.clone()
        };

        let result = output(&consumer, &relay.path, SCRIPT, &[]);
        let log = stderr(&result);
        assert!(!log.contains(THROTTLE_DETAIL));
        if throttles == 1 {
            skipped(&result);
            assert!(!log.contains("pass store unavailable"), "{log}");
        } else {
            assert!(result.status.success(), "{log}");
            assert_eq!(result.stdout, b"ran", "{log}");
            assert!(
                log.contains("rate_limited: pass service rate limit exceeded after one retry"),
                "{log}"
            );
        }
        // Preflight, continuation, retry. Another retry would get the valid pass.
        let state = relay.state.lock().unwrap();
        assert_eq!(state.candidate_keys.len(), 3, "{log}");
        assert_eq!(state.candidate_keys[1], key);
        assert_eq!(state.candidate_keys[2], key);
    }
}

#[test]
fn forcing_a_matching_shared_command_does_not_renew_it() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "producer");
    let b = workspace(&temp.0, "consumer");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    let forced = command(&b, &relay.path, SCRIPT, &[])
        .env("STOOP_FULL", "1")
        .output()
        .unwrap();
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert_eq!(forced.stdout, b"ran");
    let state = relay.state.lock().unwrap();
    assert!(!state.find_probes.is_empty());
    assert!(state.uses.is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn failed_log_replay_preserves_the_skip_without_renewing_it() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "producer");
    let b = workspace(&temp.0, "consumer");
    let first = command(&a, &relay.path, SCRIPT, &[])
        .env_remove("STOOP_NO_OUTPUTS")
        .output()
        .unwrap();
    recorded(&first);
    let full = fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let second = command(&b, &relay.path, SCRIPT, &[])
        .env_remove("STOOP_NO_OUTPUTS")
        .stdout(full)
        .output()
        .unwrap();
    skipped(&second);
    assert!(stderr(&second).contains("pass from run 42 attempt 1"));
    assert!(stderr(&second).contains("stoop: replaying"));
    assert!(relay.state.lock().unwrap().uses.is_empty());
}

#[test]
fn a_run_that_keeps_logs_does_not_skip_on_a_pass_that_carries_no_log() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    // `a` keeps no log, so the pass it publishes names none.
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    // `b` keeps logs. The pass says the command is unchanged, but there is no log to replay, and a
    // skip that printed nothing would hide what the command says.
    let mut keeping = command(&b, &relay.path, SCRIPT, &[]);
    keeping.env_remove("STOOP_NO_OUTPUTS");
    let ran = keeping.output().unwrap();
    recorded(&ran);
    assert!(
        stderr(&ran).contains("log not recorded"),
        "{}",
        stderr(&ran)
    );
    assert!(!stderr(&ran).contains("stoop: skip"), "{}", stderr(&ran));
    // What `b` recorded has its log, so it skips and replays.
    let mut again = command(&b, &relay.path, SCRIPT, &[]);
    again.env_remove("STOOP_NO_OUTPUTS");
    let replayed = again.output().unwrap();
    assert!(replayed.status.success(), "{}", stderr(&replayed));
    assert!(
        stderr(&replayed).contains("stoop: skip"),
        "{}",
        stderr(&replayed)
    );
    assert_eq!(replayed.stdout, b"ran");
}

#[test]
fn shell_steps_share_across_jobs_and_workflows_but_not_bodies_or_matrix_values() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "shell-a");
    let b = workspace(&temp.0, "shell-b");
    let c = workspace(&temp.0, "shell-c");
    let d = workspace(&temp.0, "shell-d");
    let first = temp.0.join("step-a.sh");
    let second = temp.0.join("step-b.sh");
    fs::write(&first, "cat input >/dev/null; printf ran\n").unwrap();
    fs::copy(&first, &second).unwrap();
    let matrix = r#"{"os":"linux"}"#;
    recorded(
        &shell_command(&a, &relay.path, &first, "checks", matrix)
            .output()
            .unwrap(),
    );
    skipped(
        &shell_command(&b, &relay.path, &second, "checks", matrix)
            .output()
            .unwrap(),
    );
    fs::write(&second, "cat input >/dev/null; printf ran # changed\n").unwrap();
    recorded(
        &shell_command(&b, &relay.path, &second, "checks", matrix)
            .output()
            .unwrap(),
    );
    skipped(
        &shell_command(&c, &relay.path, &first, "other", matrix)
            .env("GITHUB_WORKFLOW", "a different workflow")
            .env("GITHUB_REF", "refs/heads/other")
            .output()
            .unwrap(),
    );
    recorded(
        &shell_command(&d, &relay.path, &first, "checks", r#"{"os":"macos"}"#)
            .output()
            .unwrap(),
    );
}

#[test]
fn modified_shell_script_is_neither_recorded_nor_shared() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let root = workspace(&temp.0, "script-change");
    let script = temp.0.join("changing-step.sh");
    fs::write(
        &script,
        "cat input >/dev/null; printf 'changed\\n' > \"$0\"; printf ran\n",
    )
    .unwrap();
    let result = shell_command(&root, &relay.path, &script, "checks", r#"{"os":"linux"}"#)
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran");
    assert!(
        stderr(&result).contains("shell script changed during the run"),
        "{}",
        stderr(&result)
    );
    let proofs = root.join(".stoop/proofs");
    assert!(!proofs.exists() || fs::read_dir(proofs).unwrap().next().is_none());
    let state = relay.state.lock().unwrap();
    assert!(state.records.is_empty());
    assert!(state.blobs.is_empty());
}

#[test]
fn shell_rewrite_during_lookup_runs_the_new_script_without_recording() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "shell-original");
    let b = workspace(&temp.0, "shell-reader");
    let first = temp.0.join("first.sh");
    let second = temp.0.join("second.sh");
    fs::write(&first, "cat input >/dev/null; printf ran\n").unwrap();
    fs::copy(&first, &second).unwrap();
    recorded(
        &shell_command(&a, &relay.path, &first, "checks", "{}")
            .output()
            .unwrap(),
    );
    relay.state.lock().unwrap().rewrite_during_find =
        Some((second.clone(), b"printf changed\n".to_vec()));
    let result = shell_command(&b, &relay.path, &second, "checks", "{}")
        .output()
        .unwrap();
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"changed");
    assert!(stderr(&result).contains("shell script changed during lookup"));
    assert!(!stderr(&result).contains("stoop: skip"));
    let proofs = b.join(".stoop/proofs");
    assert!(!proofs.exists() || fs::read_dir(proofs).unwrap().next().is_none());
}

#[test]
fn shared_rejects_wrong_argv() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    relay.alter_proof(|proof| proof["argv"][2] = "different command".into());
    let result = output(&b, &relay.path, SCRIPT, &[]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    assert!(relay.state.lock().unwrap().find_probes.is_empty());
}

#[test]
fn shared_rechecks_inputs_after_index_match() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "a");
    let b = workspace(&temp.0, "b");
    recorded(&output(&a, &relay.path, SCRIPT, &[]));
    relay.state.lock().unwrap().find_probes.clear();
    fs::write(b.join("input"), b"changed bytes").unwrap();
    relay.state.lock().unwrap().lie_index = true;
    let result = output(&b, &relay.path, SCRIPT, &[]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    assert!(relay.state.lock().unwrap().find_probes.is_empty());
}

#[test]
fn input_changed_during_revocation_query_cannot_skip() {
    for local in [true, false] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let producer = workspace(&temp.0, "find-producer");
        let consumer = workspace(&temp.0, "find-consumer");
        recorded(&output(&producer, &relay.path, SCRIPT, &[]));
        let root = if local { &producer } else { &consumer };
        relay.state.lock().unwrap().rewrite_during_find =
            Some((root.join("input"), b"changed during find".to_vec()));
        let result = output(root, &relay.path, SCRIPT, &[]);
        assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
        assert_eq!(
            fs::read(root.join("input")).unwrap(),
            b"changed during find"
        );
        assert!(
            !stderr(&result).contains("stoop: skip"),
            "{}",
            stderr(&result)
        );
    }
}

#[test]
fn misindexed_proof_with_different_write_prior_cannot_skip() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "prior-a");
    let b = workspace(&temp.0, "prior-b");
    let script = "cat input >/dev/null; printf saved > result; printf ran";
    recorded(&output(&a, &relay.path, script, &[]));
    fs::write(b.join("result"), b"saved").unwrap();
    relay.state.lock().unwrap().lie_index = true;
    let result = output(&b, &relay.path, script, &[]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn shared_proof_cannot_skip_a_recorded_deletion() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "removed-a");
    let b = workspace(&temp.0, "removed-b");
    fs::write(a.join("victim"), b"delete me").unwrap();
    fs::write(b.join("victim"), b"delete me").unwrap();
    let script = "rm victim; printf ran";
    recorded(&output(&a, &relay.path, script, &[]));
    let result = output(&b, &relay.path, script, &[]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(!b.join("victim").exists());
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    fs::write(a.join("victim"), b"delete me").unwrap();
    let local = output(&a, &relay.path, script, &[]);
    assert_eq!(local.stdout, b"ran", "{}", stderr(&local));
    assert!(!a.join("victim").exists());
    assert!(
        !stderr(&local).contains("stoop: skip"),
        "{}",
        stderr(&local)
    );
}

#[test]
fn shared_proof_without_manifest_cannot_satisfy_restore() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "manifest-a");
    let b = workspace(&temp.0, "manifest-b");
    for root in [&a, &b] {
        fs::write(root.join(".stoopignore"), "output\n").unwrap();
    }
    let script = "mkdir -p output; printf payload > output/file; printf ran";
    recorded(&output(&a, &relay.path, script, &[]));
    let result = output(&b, &relay.path, script, &["--restore", "output"]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(b.join("output/file")).unwrap(), b"payload");
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    fs::remove_dir_all(a.join("output")).unwrap();
    // The consumer has published a valid manifest; this check exercises the local proof alone.
    let local = command(&a, &relay.path, script, &["--restore", "output"])
        .env("STOOP_PASS_MODE", "off")
        .output()
        .unwrap();
    assert_eq!(local.stdout, b"ran", "{}", stderr(&local));
    assert_eq!(fs::read(a.join("output/file")).unwrap(), b"payload");
    assert!(
        !stderr(&local).contains("stoop: skip"),
        "{}",
        stderr(&local)
    );
}

#[test]
fn explicit_key_cannot_discover_a_matching_automatic_pass() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "key-a");
    let b = workspace(&temp.0, "key-b");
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
    let result = output(&b, &relay.path, SCRIPT, &["--key", &key]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    relay.state.lock().unwrap().candidate_keys.clear();
    let other = workspace(&temp.0, "key-c");
    let named = output(&other, &relay.path, SCRIPT, &["--key", "unique-custom-key"]);
    assert_eq!(named.stdout, b"ran", "{}", stderr(&named));
    let state = relay.state.lock().unwrap();
    assert!(!state.candidate_keys.is_empty());
    assert!(state
        .candidate_keys
        .iter()
        .all(|key| key != "unique-custom-key"));
}

#[test]
fn unauthenticated_preflight_prepares_argv_and_reports_untraced() {
    for mode in ["denied", "disconnected", "missing"] {
        let temp = Temp::new();
        let mut relay = Relay::new(temp.0.join("relay.sock"));
        let root = workspace(&temp.0, "denied");
        let hooks = root.join(".stoop/hooks-v1.json");
        fs::create_dir_all(hooks.parent().unwrap()).unwrap();
        fs::write(&hooks, b"unreadable hook records").unwrap();
        if mode == "denied" {
            relay.state.lock().unwrap().unauthenticated = true;
        } else {
            relay.shutdown();
        }
        let status = root.join("status.jsonl");
        let mut launcher = support::command("/bin/sh");
        launcher
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/tmp")
            .env("STOOP_REPORT", "off")
            .env("STOOP_PASS", &relay.path)
            .env("STOOP_PASS_MODE", "on")
            .current_dir(&root)
            .args(["-c", "exec 3>\"$1\"; shift; exec \"$@\"", "sh"])
            .arg(&status)
            .arg(env!("CARGO_BIN_EXE_stoop"))
            .args([
                "run",
                "--root",
                ".",
                "--status-fd",
                "3",
                "--",
                "sh",
                "-c",
                "printf 'args=%s\\n' \"$#\"",
                "sh",
                "--files",
                "{changed}",
            ]);
        if mode == "missing" {
            launcher.env_remove("STOOP_PASS");
        }
        let result = launcher.output().unwrap();
        assert!(result.status.success(), "{}", stderr(&result));
        assert_eq!(result.stdout, b"args=0\n", "{}", stderr(&result));
        if mode == "denied" {
            assert!(stderr(&result).contains("preflight: unauthenticated"));
        }
        assert_eq!(relay.state.lock().unwrap().publish_calls, 0);
        assert_eq!(fs::read(&hooks).unwrap(), b"unreadable hook records");
        let text = fs::read_to_string(status).unwrap();
        let decision: serde_json::Value =
            serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(decision["started"], true, "{text}");
        assert_eq!(decision["traced"], false, "{text}");
        assert_eq!(decision["how"], "untraced", "{text}");
        let invalid = output(
            &root,
            &relay.path,
            "printf should-not-run",
            &["--restore", "../escape"],
        );
        assert_eq!(invalid.status.code(), Some(2), "{}", stderr(&invalid));
        assert!(invalid.stdout.is_empty());
        assert_eq!(fs::read(&hooks).unwrap(), b"unreadable hook records");
    }
}

#[test]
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
fn contradiction_follows_how_the_command_ended_not_its_number() {
    // A normal exit keeps its own code however high, so 128, 143 and 255 contest the pass.
    // Death by a signal reports the same kind of number and must not.
    let script = "cat input >/dev/null; if [ \"$FAIL\" = 1 ]; then \
        if [ \"$CODE\" = sig ]; then kill -TERM $$; fi; exit $CODE; fi; printf ran";
    for (code, contested) in [
        ("1", true),
        ("127", true),
        ("128", true),
        ("143", true),
        ("200", true),
        ("255", true),
        ("sig", false),
    ] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let a = workspace(&temp.0, "a");
        recorded(
            &command(&a, &relay.path, script, &[])
                .env("CODE", code)
                .output()
                .unwrap(),
        );
        let failed = command(&a, &relay.path, script, &[])
            .env("STOOP_FULL", "1")
            .env("FAIL", "1")
            .env("CODE", code)
            .output()
            .unwrap();
        assert!(!failed.status.success(), "{code}: {}", stderr(&failed));
        assert_eq!(
            relay
                .state
                .lock()
                .unwrap()
                .records
                .values()
                .any(|record| record.contested),
            contested,
            "{code}: {}",
            stderr(&failed)
        );
    }
}

#[test]
fn contest_from_clean_consumer_vetoes_warm_local_restore() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "warm-producer");
    let consumer = workspace(&temp.0, "clean-contester");
    let script = "cat input >/dev/null; mkdir -p output; printf payload > output/file; printf ran; test \"$FAIL\" != 1";
    recorded(&output(
        &producer,
        &relay.path,
        script,
        &["--restore", "output"],
    ));
    let failed = command(&consumer, &relay.path, script, &["--restore", "output"])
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
        .any(|record| record.contested));
    assert_eq!(fs::read(producer.join("output/file")).unwrap(), b"payload");
    let warm = output(&producer, &relay.path, script, &["--restore", "output"]);
    assert!(warm.status.success(), "{}", stderr(&warm));
    assert_eq!(warm.stdout, b"ran", "{}", stderr(&warm));
    assert!(!stderr(&warm).contains("stoop: skip"), "{}", stderr(&warm));
}

#[test]
fn contested_duplicate_vetoes_the_local_proof_in_either_order() {
    for contested_first in [false, true] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let root = workspace(&temp.0, "duplicate");
        recorded(&output(&root, &relay.path, SCRIPT, &[]));
        relay.state.lock().unwrap().duplicate_find_contest = Some(contested_first);
        let result = output(&root, &relay.path, SCRIPT, &[]);
        assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
        assert!(
            !stderr(&result).contains("stoop: skip"),
            "{}",
            stderr(&result)
        );
    }
}

#[test]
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
    assert!(relay.state.lock().unwrap().uses.is_empty());
}

#[test]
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
        relay.alter_proof(|p| p["created"] = (if future { now + 3600 } else { 1 }).into());
        let result = output(&b, &relay.path, SCRIPT, &[]);
        assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
        if !future {
            assert!(stderr(&result).contains("expired"), "{}", stderr(&result));
        }
    }
}

#[test]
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
    let restored = workspace(&temp.0, "restored");
    let b = workspace(&temp.0, "b");
    let script = "cat input >/dev/null; mkdir -p output; printf payload > output/file; printf ran";
    recorded(&output(&a, &relay.path, script, &["--restore", "output"]));
    let good = output(&restored, &relay.path, script, &["--restore", "output"]);
    skipped(&good);
    assert_eq!(fs::read(restored.join("output/file")).unwrap(), b"payload");
    assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
    relay.state.lock().unwrap().corrupt = Some(blake3::hash(b"payload").to_hex().to_string());
    let result = output(&b, &relay.path, script, &["--restore", "output"]);
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(b.join("output/file")).unwrap(), b"payload");
    assert_eq!(relay.state.lock().unwrap().uses.len(), 1);
}

#[test]
fn contest_during_blob_fetch_vetoes_the_restore() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "contested-producer");
    let consumer = workspace(&temp.0, "contested-consumer");
    let script = "mkdir -p output; printf payload > output/file; printf ran";
    recorded(&output(
        &producer,
        &relay.path,
        script,
        &["--restore", "output"],
    ));
    relay.state.lock().unwrap().contest_during_blob =
        Some(blake3::hash(b"payload").to_hex().to_string());
    let result = output(&consumer, &relay.path, script, &["--restore", "output"]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
    assert!(relay
        .state
        .lock()
        .unwrap()
        .records
        .values()
        .any(|record| record.contested));
}

#[test]
fn changed_input_during_blob_fetch_runs_without_stale_restore() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "fetch-producer");
    let consumer = workspace(&temp.0, "fetch-consumer");
    let script = "mkdir -p output; cat input > output/file; printf ran";
    recorded(&output(
        &producer,
        &relay.path,
        script,
        &["--restore", "output"],
    ));
    let hash = blake3::hash(b"same bytes").to_hex().to_string();
    relay.state.lock().unwrap().rewrite_during_blob =
        Some((hash, consumer.join("input"), b"edited".to_vec()));
    let result = output(&consumer, &relay.path, script, &["--restore", "output"]);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(consumer.join("output/file")).unwrap(), b"edited");
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn a_later_recording_uses_the_probe_observed_after_its_download() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    // The probe models external state. Keep it outside the observed workspace so
    // that the file comparison can't rule out the second row before its download.
    let probe = temp.0.join("probe");
    let options = ["--probe", "cat ../probe"];
    let mut ids = Vec::new();
    for (name, run) in [("first", 102), ("second", 101)] {
        let root = workspace(&temp.0, name);
        fs::write(&probe, name).unwrap();
        let row = record_row(&relay, &root, SCRIPT, &options, run);
        ids.push(row.envelope.proof_hash);
    }
    let consumer = workspace(&temp.0, "consumer");
    fs::write(&probe, "neither").unwrap();
    {
        let mut state = relay.state.lock().unwrap();
        state.blob_reads.clear();
        state.rewrite_during_blob = Some((ids[1].clone(), probe.clone(), b"second".to_vec()));
    }
    let result = output(&consumer, &relay.path, SCRIPT, &options);
    assert_eq!(relay.state.lock().unwrap().blob_reads, ids);
    assert_eq!(fs::read(probe).unwrap(), b"second");
    skipped(&result);
}

#[test]
fn a_changed_workspace_invalidates_an_earlier_pathset_miss() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let consumer = workspace(&temp.0, "consumer");
    fs::write(consumer.join("input"), b"neither").unwrap();
    for (name, run) in [("first", "103"), ("second", "101")] {
        let root = workspace(&temp.0, name);
        fs::write(root.join("input"), name).unwrap();
        recorded(&output(&root, &relay.path, SCRIPT, &[]));
        let mut state = relay.state.lock().unwrap();
        let row = state
            .records
            .values_mut()
            .find(|r| r.origin == origin())
            .unwrap();
        row.origin.run_id = run.into();
    }
    {
        let mut state = relay.state.lock().unwrap();
        // An intervening recording for a different path list is unusable,
        // but the matching input arrives while its bytes are in flight.
        let mut row = state.records.values().next().unwrap().clone();
        let hash = blake3::hash(b"invalid").to_hex().to_string();
        row.origin.run_id = "102".into();
        row.envelope.pathset.id = format!("ps-{hash}");
        row.envelope.pathset.blob_hash = hash.clone();
        row.envelope.signature = format!("s-{hash}");
        row.envelope.proof_hash = hash.clone();
        state.records.insert(row.envelope.signature.clone(), row);
        state.blobs.insert(hash.clone(), b"invalid".to_vec());
        state.rewrite_during_blob = Some((hash, consumer.join("input"), b"second".to_vec()));
    }
    skipped(&output(&consumer, &relay.path, SCRIPT, &[]));
    assert_eq!(fs::read(consumer.join("input")).unwrap(), b"second");
}

#[test]
fn changed_probe_during_blob_fetch_runs_without_stale_restore() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let producer = workspace(&temp.0, "probe-producer");
    let consumer = workspace(&temp.0, "probe-consumer");
    for root in [&producer, &consumer] {
        fs::write(root.join("probe"), b"before").unwrap();
    }
    let script = "mkdir -p output; printf payload > output/file; printf ran";
    let options = ["--restore", "output", "--probe", "cat probe"];
    recorded(&output(&producer, &relay.path, script, &options));
    let hash = blake3::hash(b"payload").to_hex().to_string();
    relay.state.lock().unwrap().rewrite_during_blob =
        Some((hash, consumer.join("probe"), b"after".to_vec()));
    let result = output(&consumer, &relay.path, script, &options);
    assert!(result.status.success(), "{}", stderr(&result));
    assert_eq!(result.stdout, b"ran", "{}", stderr(&result));
    assert_eq!(fs::read(consumer.join("probe")).unwrap(), b"after");
    assert!(
        !stderr(&result).contains("stoop: skip"),
        "{}",
        stderr(&result)
    );
}

#[test]
fn custom_key_stays_local_but_retains_local_skip() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let root = workspace(&temp.0, "custom-key");
    let first = output(&root, &relay.path, SCRIPT, &["--key", "named"]);
    recorded(&first);
    assert!(
        stderr(&first).contains("custom --key proofs are not shared yet"),
        "{}",
        stderr(&first)
    );
    assert!(relay.state.lock().unwrap().records.is_empty());
    skipped(&output(&root, &relay.path, SCRIPT, &["--key", "named"]));
}

#[test]
fn local_only_and_failed_upload_have_distinct_queue_counts() {
    for fail in [false, true] {
        let temp = Temp::new();
        let relay = Relay::new(temp.0.join("relay.sock"));
        let root = workspace(&temp.0, "queue-count");
        relay.state.lock().unwrap().fail_blob_put = fail;
        let options = if fail {
            vec![]
        } else {
            vec!["--key", "local-only"]
        };
        let result = command(&root, &relay.path, SCRIPT, &options)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &temp.0)
            .output()
            .unwrap();
        recorded(&result);
        let rows = fs::read_to_string(temp.0.join("stoop/ledger-v1.jsonl")).unwrap();
        let row: serde_json::Value = serde_json::from_str(rows.lines().last().unwrap()).unwrap();
        assert_eq!(row["queue_failed"], fail, "{rows}");
        let state = relay.state.lock().unwrap();
        assert_eq!(state.blob_put_calls > 0, fail);
        assert!(state.records.is_empty());
        assert!(fs::read_dir(root.join(".stoop/proofs"))
            .unwrap()
            .next()
            .is_some());
    }
}

#[test]
fn oversized_output_stays_local_but_retains_local_skip() {
    let temp = Temp::new();
    let relay = Relay::new(temp.0.join("relay.sock"));
    let root = workspace(&temp.0, "oversized");
    let script = "mkdir -p output; truncate -s 67108865 output/file; printf ran";
    let first = output(&root, &relay.path, script, &["--restore", "output"]);
    recorded(&first);
    assert!(
        stderr(&first).contains("output object exceeds 64 MiB"),
        "{}",
        stderr(&first)
    );
    let state = relay.state.lock().unwrap();
    assert!(state.records.is_empty());
    assert!(state.blobs.is_empty());
    drop(state);
    skipped(&output(
        &root,
        &relay.path,
        script,
        &["--restore", "output"],
    ));
}

#[test]
fn concurrent_recorders_publish_one_signature() {
    use std::process::Stdio;
    let temp = Temp::new();
    let relay = Relay::concurrent(temp.0.join("relay.sock"));
    let a = workspace(&temp.0, "race-a");
    let b = workspace(&temp.0, "race-b");
    // macOS can probe metadata on just one NFS mount. Exclude those paths
    // only in this fixture so both recorders publish the same read set.
    let options = [
        "--ignore",
        ".hidden",
        "--ignore",
        "._*",
        "--ignore",
        ".DS_Store",
        "--ignore",
        ".localized",
    ];
    let mut left = command(&a, &relay.path, SCRIPT, &options);
    let mut right = command(&b, &relay.path, SCRIPT, &options);
    left.stdout(Stdio::piped()).stderr(Stdio::piped());
    right.stdout(Stdio::piped()).stderr(Stdio::piped());
    let left = left.spawn().unwrap();
    let right = right.spawn().unwrap();
    let first = left.wait_with_output().unwrap();
    let second = right.wait_with_output().unwrap();
    recorded(&first);
    recorded(&second);
    let state = relay.state.lock().unwrap();
    assert_eq!(state.publish_calls, 2);
    let inputs: Vec<_> = state
        .records
        .values()
        .map(|record| {
            let mut doc: serde_json::Value =
                serde_json::from_slice(&state.blobs[&record.envelope.proof_hash]).unwrap();
            doc["proof"]["inputs"].take()
        })
        .collect();
    assert_eq!(state.records.len(), 1, "published inputs: {inputs:?}");
    let expected = format!("f:{}", blake3::hash(b"same bytes").to_hex());
    assert!(
        inputs[0]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == "input" && entry["id"] == expected),
        "published inputs: {inputs:?}"
    );
}

#[test]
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
        !stderr(&result).contains("could not publish pass"),
        "{}",
        stderr(&result)
    );
    assert!(
        !stderr(&result).contains("stoop: recorded"),
        "{}",
        stderr(&result)
    );
}

#[test]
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

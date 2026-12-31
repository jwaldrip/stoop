#![cfg(unix)]

mod support;
use support::ClearStoopEnv;

use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct FakeService {
    origin: String,
    stop: Arc<AtomicBool>,
    corrupt: Arc<Mutex<Option<String>>>,
    reservation_status: Arc<AtomicU16>,
    find_status: Arc<AtomicU16>,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    candidate_status: Arc<AtomicU16>,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    blob_get_status: Arc<AtomicU16>,
    candidate_requests: Arc<Mutex<Vec<Value>>>,
    forge_batch_echo: Arc<AtomicBool>,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    candidate_events: Arc<Mutex<Vec<(String, u16, usize)>>>,
    published_passes: Arc<Mutex<Vec<Value>>>,
    reject_blobs: Arc<AtomicU16>,
    use_requests: Arc<Mutex<Vec<Value>>>,
    use_status: Arc<AtomicU16>,
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    blob_get_requests: Arc<AtomicU64>,
    pass_publish_requests: Arc<AtomicU64>,
    candidate_contested: Arc<AtomicBool>,
    contradiction_requests: Arc<Mutex<Vec<Value>>>,
    log_hash: Arc<Mutex<Option<String>>>,
    sealed_uploads: Arc<AtomicU64>,
    collide: Arc<AtomicBool>,
    run_id: Arc<Mutex<String>>,
    receipts: Arc<Mutex<Vec<Value>>>,
    /// Every request, and the body of each session request among them.
    requests: Arc<AtomicU64>,
    sessions: Arc<Mutex<Vec<Value>>>,
    /// 0 admits the job, 403 refuses its custody and anything else refuses the tenant.
    session_status: Arc<AtomicU16>,
    /// Every job report sent to the report service, and what it answers (0 accepts).
    job_reports: Arc<Mutex<Vec<Value>>>,
    job_report_status: Arc<AtomicU16>,
    /// Every sign-in request: its path, bearer credential and body.
    identity: Arc<Mutex<Vec<(String, String, Value)>>>,
    /// Refuses every Stoop token, as a revoked one is refused.
    revoked: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl FakeService {
    fn start() -> Self {
        Self::with_sealing(false)
    }

    fn with_sealing(sealed: bool) -> Self {
        let sealed_uploads = Arc::new(AtomicU64::new(0));
        let server_uploads = Arc::clone(&sealed_uploads);
        let collide = Arc::new(AtomicBool::new(false));
        let server_collide = Arc::clone(&collide);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let address = origin.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = Arc::clone(&stop);
        let corrupt = Arc::new(Mutex::new(None::<String>));
        let server_corrupt = Arc::clone(&corrupt);
        let reservation_status = Arc::new(AtomicU16::new(0));
        let server_reservation_status = Arc::clone(&reservation_status);
        let find_status = Arc::new(AtomicU16::new(0));
        let server_find_status = Arc::clone(&find_status);
        let candidate_status = Arc::new(AtomicU16::new(0));
        let server_candidate_status = Arc::clone(&candidate_status);
        let blob_get_status = Arc::new(AtomicU16::new(0));
        let server_blob_get_status = Arc::clone(&blob_get_status);
        let candidate_requests = Arc::new(Mutex::new(Vec::new()));
        let server_candidate_requests = Arc::clone(&candidate_requests);
        let forge_batch_echo = Arc::new(AtomicBool::new(false));
        let server_forge_batch_echo = Arc::clone(&forge_batch_echo);
        let candidate_events = Arc::new(Mutex::new(Vec::new()));
        let server_candidate_events = Arc::clone(&candidate_events);
        let published_passes = Arc::new(Mutex::new(Vec::new()));
        let server_published_passes = Arc::clone(&published_passes);
        let reject_blobs = Arc::new(AtomicU16::new(0));
        let server_reject_blobs = Arc::clone(&reject_blobs);
        let use_requests = Arc::new(Mutex::new(Vec::new()));
        let server_use_requests = Arc::clone(&use_requests);
        let use_status = Arc::new(AtomicU16::new(204));
        let server_use_status = Arc::clone(&use_status);
        let blob_get_requests = Arc::new(AtomicU64::new(0));
        let server_blob_get_requests = Arc::clone(&blob_get_requests);
        let pass_publish_requests = Arc::new(AtomicU64::new(0));
        let server_pass_publish_requests = Arc::clone(&pass_publish_requests);
        let candidate_contested = Arc::new(AtomicBool::new(false));
        let server_candidate_contested = Arc::clone(&candidate_contested);
        let contradiction_requests = Arc::new(Mutex::new(Vec::new()));
        let server_contradiction_requests = Arc::clone(&contradiction_requests);
        let log_hash = Arc::new(Mutex::new(None));
        let server_log_hash = Arc::clone(&log_hash);
        let run_id = Arc::new(Mutex::new("42".to_owned()));
        let server_run_id = Arc::clone(&run_id);
        let receipts = Arc::new(Mutex::new(Vec::<Value>::new()));
        let server_receipts = Arc::clone(&receipts);
        let requests = Arc::new(AtomicU64::new(0));
        let server_requests = Arc::clone(&requests);
        let sessions = Arc::new(Mutex::new(Vec::new()));
        let server_sessions = Arc::clone(&sessions);
        let session_status = Arc::new(AtomicU16::new(0));
        let server_session_status = Arc::clone(&session_status);
        let job_reports = Arc::new(Mutex::new(Vec::new()));
        let server_job_reports = Arc::clone(&job_reports);
        let job_report_status = Arc::new(AtomicU16::new(0));
        let server_job_report_status = Arc::clone(&job_report_status);
        let identity = Arc::new(Mutex::new(Vec::new()));
        let server_identity = Arc::clone(&identity);
        let revoked = Arc::new(AtomicBool::new(false));
        let server_revoked = Arc::clone(&revoked);
        let polls = AtomicU64::new(0);
        let thread = thread::spawn(move || {
            let mut staged = HashMap::<String, Vec<u8>>::new();
            let mut blobs = HashMap::<String, Vec<u8>>::new();
            let mut passes = Vec::<Value>::new();
            while !server_stop.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(error) => panic!("fake service accept: {error}"),
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let Some((method, path, headers, body)) = read_request(&mut stream) else {
                    continue;
                };
                server_requests.fetch_add(1, Ordering::AcqRel);
                let authenticated = headers.lines().any(|line| {
                    line.eq_ignore_ascii_case("authorization: Bearer header.payload.signature")
                        || line.eq_ignore_ascii_case(&format!(
                            "authorization: Bearer {BITBUCKET_TOKEN}"
                        ))
                });
                if path == "/v1/jobs" {
                    server_job_reports
                        .lock()
                        .unwrap()
                        .push(serde_json::from_slice(&body).unwrap());
                    match server_job_report_status.load(Ordering::Acquire) {
                        0 => reply(
                            &mut stream,
                            200,
                            br#"{"url":"https://reports.stoop.build/?echo=report.job.token"}"#,
                        ),
                        status => reply(&mut stream, status, b""),
                    }
                    continue;
                }
                if ["/v1/exchange", "/v1/login/", "/v1/logout", "/v1/tokens"]
                    .iter()
                    .any(|route| path.starts_with(route))
                {
                    let bearer = headers
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                        .and_then(|(_, value)| value.trim().strip_prefix("Bearer"))
                        .map_or_else(String::new, |value| value.trim().to_owned());
                    server_identity.lock().unwrap().push((
                        path.clone(),
                        bearer,
                        serde_json::from_slice(&body).unwrap_or_default(),
                    ));
                    let (status, answer) = match path.as_str() {
                        "/v1/exchange" if server_revoked.load(Ordering::Acquire) => {
                            (401, json!({"refusal":"token"}))
                        }
                        "/v1/logout" if server_revoked.load(Ordering::Acquire) => {
                            (503, Value::Null)
                        }
                        "/v1/exchange" => (
                            200,
                            json!({"token":"header.payload.signature","expires_in":600}),
                        ),
                        "/v1/login/start" => (
                            200,
                            json!({"device_code":"CODE.secret","user_code":"BCDF-GHJK","verify_url":"https://reports.stoop.build/auth/device","interval":1,"expires_in":30}),
                        ),
                        "/v1/login/poll" if polls.fetch_add(1, Ordering::AcqRel) == 0 => {
                            (200, json!({"pending":true}))
                        }
                        "/v1/login/poll" => (
                            200,
                            json!({"token":"stoop_lt1_fresh","host":"gitlab.example.com"}),
                        ),
                        "/v1/tokens" => (200, json!({"token":"stoop_pt1_new","id":"abc"})),
                        "/v1/tokens/list" => (
                            200,
                            json!({"tokens":[{"id":"abc","name":"jenkins","created":"2026-12-30T00:00:00Z"}]}),
                        ),
                        _ => (204, Value::Null),
                    };
                    let answer = if status == 204 {
                        Vec::new()
                    } else {
                        serde_json::to_vec(&answer).unwrap()
                    };
                    reply(&mut stream, status, &answer);
                    continue;
                }
                if path.starts_with("/v1/") && !authenticated {
                    reply(&mut stream, 401, b"");
                    continue;
                }
                let parsed = || serde_json::from_slice::<Value>(&body).unwrap();
                if path == "/v1/session" {
                    let request = parsed();
                    server_sessions.lock().unwrap().push(request.clone());
                    match server_session_status.load(Ordering::Acquire) {
                        0 => {
                            let mut answer = json!({"tenant":"gitlab:gitlab.example:1"});
                            answer["custody"] = if request["custody"] == "none" {
                                // A public project: the service holds its key.
                                answer["key"] = json!(service_held_key());
                                json!("stoop")
                            } else {
                                json!("customer")
                            };
                            reply(&mut stream, 200, &serde_json::to_vec(&answer).unwrap());
                        }
                        403 => reply(&mut stream, 403, br#"{"refusal":"custody"}"#),
                        status => reply(&mut stream, status, br#"{"refusal":"tenant"}"#),
                    }
                    continue;
                }
                if sealed {
                    for private in [
                        "stoopsk1_",
                        "private-output-",
                        "private-log-",
                        "private-batch-",
                    ] {
                        assert!(!body.windows(private.len()).any(|b| b == private.as_bytes()));
                    }
                    if path.starts_with("/v1/blobs:") || path.starts_with("/v1/receipts") {
                        assert_eq!(parsed()["sealed"], true);
                    } else if path.starts_with("/v1/") {
                        let request = parsed();
                        let entries = if path == "/v1/passes:batchCandidates" {
                            assert_eq!(request.as_object().unwrap().len(), 1);
                            request["entries"].as_array().unwrap().as_slice()
                        } else {
                            std::slice::from_ref(&request)
                        };
                        for entry in entries {
                            let index = entry["key"].as_str().unwrap();
                            assert!(index.starts_with("sk1-") && index.len() == 68);
                        }
                    }
                }
                let (status, output) = match (method.as_str(), path.as_str()) {
                    ("POST", "/v1/receipts") => {
                        server_receipts.lock().unwrap().push(parsed());
                        (204, Vec::new())
                    }
                    ("POST", "/v1/receipts:batchGet") => {
                        let request = parsed();
                        let receipt = server_receipts.lock().unwrap().last().cloned();
                        let results: Vec<Value> = request["jobs"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|id| {
                                let mut row = id.clone();
                                if id["run_id"] == "10"
                                    && id["run_attempt"] == 1
                                    && id["job_id"] == "20"
                                {
                                    if let Some(receipt) = &receipt {
                                        row["receipt"] = receipt["receipt"].clone();
                                        row["sha"] = json!("a".repeat(40));
                                    }
                                }
                                row
                            })
                            .collect();
                        (
                            200,
                            serde_json::to_vec(&json!({"results":results})).unwrap(),
                        )
                    }
                    ("POST", "/v1/blobs:missing") => {
                        let status = server_reservation_status.load(Ordering::Acquire);
                        if status != 0 {
                            (status, Vec::new())
                        } else {
                            let request = parsed();
                            let hash = request["hash"].as_str().unwrap();
                            let size = request["size"].as_u64().unwrap();
                            let result = if blobs.contains_key(hash) {
                                json!({"exists":true,"url":null,"headers":{}})
                            } else {
                                json!({"exists":false,"url":format!("{address}/upload/{hash}"),"headers":{"Content-Length":size.to_string(),"x-goog-if-generation-match":"0"}})
                            };
                            (200, serde_json::to_vec(&result).unwrap())
                        }
                    }
                    ("POST", "/v1/blobs:finalize") => {
                        let request = parsed();
                        let hash = request["hash"].as_str().unwrap();
                        let expected = if sealed {
                            request["digest"].as_str().unwrap()
                        } else {
                            hash
                        };
                        match staged.remove(hash) {
                            Some(bytes) if blake3::hash(&bytes).to_hex().as_str() == expected => {
                                blobs.insert(hash.into(), bytes);
                                (204, Vec::new())
                            }
                            _ => (422, Vec::new()),
                        }
                    }
                    ("POST", "/v1/blobs:get") => {
                        server_blob_get_requests.fetch_add(1, Ordering::AcqRel);
                        let request = parsed();
                        let hash = request["hash"].as_str().unwrap();
                        let status = server_blob_get_status.load(Ordering::Acquire);
                        if status != 0 {
                            (status, Vec::new())
                        } else if blobs.contains_key(hash) {
                            (
                                200,
                                serde_json::to_vec(
                                    &json!({"url":format!("{address}/object/{hash}"),"headers":{}}),
                                )
                                .unwrap(),
                            )
                        } else {
                            (404, Vec::new())
                        }
                    }
                    ("POST", "/v1/pathsets") => {
                        let request = parsed();
                        let key = request["key"].as_str().unwrap();
                        let mut references: Vec<Value> = passes
                            .iter()
                            .filter(|pass| pass["key"].as_str() == Some(key))
                            .map(|pass| pass["pathset"].clone())
                            .collect();
                        references.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                        references.dedup();
                        if references.is_empty() {
                            (404, Vec::new())
                        } else {
                            (
                                200,
                                serde_json::to_vec(&json!({"pathsets":references})).unwrap(),
                            )
                        }
                    }
                    ("POST", "/v1/passes:candidates" | "/v1/passes:batchCandidates") => {
                        let request = parsed();
                        server_candidate_requests
                            .lock()
                            .unwrap()
                            .push(request.clone());
                        let status = server_candidate_status.load(Ordering::Acquire);
                        if status != 0 {
                            if let Some(key) = request["key"].as_str() {
                                server_candidate_events.lock().unwrap().push((
                                    key.to_owned(),
                                    status,
                                    0,
                                ));
                            }
                            reply(&mut stream, status, b"");
                            continue;
                        }
                        let page = |query: &Value| {
                            let key = query["key"].as_str().unwrap();
                            let after = query["cursor"].as_str();
                            let mut rows: Vec<Value> = passes.iter()
                                .filter(|pass| pass["key"].as_str() == Some(key))
                                .filter(|pass| after.is_none_or(|cursor| pass["signature"].as_str().unwrap() > cursor))
                                .map(|pass| json!({
                                    "signature":pass["signature"],"proof_hash":pass["proof_hash"],
                                    "origin":{"run_id":*server_run_id.lock().unwrap(),"run_attempt":1},
                                    "contested_by":if server_candidate_contested.load(Ordering::Acquire) {
                                        json!({"run_id":"43","run_attempt":1})
                                    } else { Value::Null },
                                    "pathset":pass["pathset"],"content":pass["content"]
                                }))
                                .collect();
                            rows.sort_by(|a, b| {
                                a["signature"].as_str().cmp(&b["signature"].as_str())
                            });
                            server_candidate_events.lock().unwrap().push((
                                key.to_owned(),
                                200,
                                rows.len(),
                            ));
                            let next_cursor = if rows.len() > 16 {
                                rows.truncate(16);
                                rows.last().map(|row| row["signature"].clone())
                            } else {
                                None
                            };
                            json!({"candidates":rows,"next_cursor":next_cursor})
                        };
                        let answer = if path == "/v1/passes:batchCandidates" {
                            let mut results: Vec<Value> = request["entries"].as_array().unwrap()
                                .iter()
                                .map(|entry| json!({
                                    "key":entry["key"], "cursor":entry["cursor"], "page":page(entry)
                                }))
                                .collect();
                            if server_forge_batch_echo.load(Ordering::Acquire) {
                                results[0]["key"] = json!("key");
                            }
                            json!({"results":results})
                        } else {
                            page(&request)
                        };
                        (200, serde_json::to_vec(&answer).unwrap())
                    }
                    ("POST", "/v1/contradictions") => {
                        let request = parsed();
                        server_contradiction_requests
                            .lock()
                            .unwrap()
                            .push(request.clone());
                        if passes.iter().any(|pass| {
                            pass["key"] == request["key"]
                                && pass["signature"] == request["signature"]
                        }) {
                            server_candidate_contested.store(true, Ordering::Release);
                            (204, Vec::new())
                        } else {
                            (404, Vec::new())
                        }
                    }
                    ("POST", "/v1/passes:find") => {
                        let status = server_find_status.load(Ordering::Acquire);
                        if status != 0 {
                            (status, Vec::new())
                        } else {
                            let request = parsed();
                            let key = request["key"].as_str().unwrap();
                            let probes = request["probes"].as_array().unwrap();
                            let found: Vec<Value> = passes.iter().filter(|pass| {
                                pass["key"].as_str() == Some(key) && probes.iter().any(|probe| {
                                    probe["pathset"] == pass["pathset"]["id"] && probe["content"] == pass["content"]
                                })
                            }).map(|pass| json!({
                                "signature":pass["signature"],"proof_hash":pass["proof_hash"],
                                "origin":{"run_id":*server_run_id.lock().unwrap(),"run_attempt":1},
                                "contested_by":if server_candidate_contested.load(Ordering::Acquire) {
                                    json!({"run_id":"43","run_attempt":1})
                                } else { Value::Null }
                            })).collect();
                            (200, serde_json::to_vec(&json!({"passes":found})).unwrap())
                        }
                    }
                    ("POST", "/v1/passes:use") => {
                        server_use_requests.lock().unwrap().push(parsed());
                        (server_use_status.load(Ordering::Acquire), Vec::new())
                    }
                    ("PUT", "/v1/passes") => {
                        server_pass_publish_requests.fetch_add(1, Ordering::AcqRel);
                        let envelope = parsed();
                        let (proof, pathset) = if sealed {
                            assert!(envelope.get("repair_logless").is_none());
                            (
                                envelope["sealed_proof"].as_str().unwrap(),
                                envelope["sealed_pathset"].as_str().unwrap(),
                            )
                        } else {
                            (
                                envelope["proof_hash"].as_str().unwrap(),
                                envelope["pathset"]["blob_hash"].as_str().unwrap(),
                            )
                        };
                        if let Some(list) = envelope.get("blobs") {
                            let mut seen = HashSet::new();
                            for hash in list.as_array().unwrap() {
                                let address = hash.as_str().unwrap();
                                assert!(blobs.contains_key(address) && seen.insert(address));
                            }
                            assert!(seen.contains(proof) && seen.contains(pathset));
                            if sealed {
                                assert!(!seen.contains(envelope["proof_hash"].as_str().unwrap()));
                                let clear = envelope["pathset"]["blob_hash"].as_str().unwrap();
                                assert!(!seen.contains(clear));
                            }
                            let status = server_reject_blobs.load(Ordering::Acquire);
                            if status != 0 {
                                reply(&mut stream, status, b"");
                                continue;
                            }
                        }
                        if !blobs.contains_key(proof) || !blobs.contains_key(pathset) {
                            (422, Vec::new())
                        } else {
                            if let Ok(document) = serde_json::from_slice::<Value>(&blobs[proof]) {
                                if let Some(hash) = document
                                    .pointer("/proof/log/object")
                                    .and_then(Value::as_str)
                                {
                                    *server_log_hash.lock().unwrap() = Some(hash.to_owned());
                                }
                            }
                            server_published_passes
                                .lock()
                                .unwrap()
                                .push(envelope.clone());
                            passes.push(envelope);
                            (204, Vec::new())
                        }
                    }
                    ("PUT", path) if path.starts_with("/upload/") => {
                        let hash = path.trim_start_matches("/upload/");
                        if !headers
                            .lines()
                            .any(|line| line.eq_ignore_ascii_case("x-goog-if-generation-match: 0"))
                        {
                            (400, Vec::new())
                        } else {
                            if sealed {
                                assert!(body.starts_with(b"stoopsealed\x01") && body.len() >= 40);
                                assert_ne!(hash, blake3::hash(b"proof").to_hex().as_str());
                                assert_ne!(
                                    hash,
                                    blake3::hash(b"private-output-42").to_hex().as_str()
                                );
                                server_uploads.fetch_add(1, Ordering::Release);
                            }
                            if server_collide.swap(false, Ordering::AcqRel) {
                                // Another upload completed between reservation and PUT.
                                blobs.insert(hash.into(), body);
                                (412, Vec::new())
                            } else {
                                staged.insert(hash.into(), body);
                                (200, Vec::new())
                            }
                        }
                    }
                    ("GET", path) if path.starts_with("/object/") => {
                        let hash = path.trim_start_matches("/object/");
                        match blobs.get(hash) {
                            Some(bytes) => {
                                let mut bytes = bytes.clone();
                                if server_corrupt
                                    .lock()
                                    .unwrap()
                                    .as_deref()
                                    .is_some_and(|v| v == hash || v == "*")
                                    && !bytes.is_empty()
                                {
                                    *bytes.last_mut().unwrap() ^= 1;
                                }
                                (200, bytes)
                            }
                            None => (404, Vec::new()),
                        }
                    }
                    _ => (404, Vec::new()),
                };
                reply(&mut stream, status, &output);
            }
        });
        Self {
            origin,
            stop,
            corrupt,
            reservation_status,
            find_status,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            candidate_status,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            blob_get_status,
            candidate_requests,
            forge_batch_echo,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            candidate_events,
            published_passes,
            reject_blobs,
            use_requests,
            use_status,
            #[cfg(all(
                target_os = "linux",
                any(target_arch = "x86_64", target_arch = "aarch64")
            ))]
            blob_get_requests,
            pass_publish_requests,
            candidate_contested,
            contradiction_requests,
            log_hash,
            sealed_uploads,
            collide,
            run_id,
            receipts,
            requests,
            sessions,
            session_status,
            job_reports,
            job_report_status,
            identity,
            revoked,
            thread: Some(thread),
        }
    }
}

impl Drop for FakeService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn read_request(stream: &mut TcpStream) -> Option<(String, String, String, Vec<u8>)> {
    let mut bytes = Vec::new();
    let mut buffer = [0u8; 8192];
    let end = loop {
        let count = stream.read(&mut buffer).ok()?;
        if count == 0 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..count]);
        if let Some(index) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let headers = String::from_utf8(bytes[..end].to_vec()).ok()?;
    let mut words = headers.lines().next()?.split_whitespace();
    let method = words.next()?.to_owned();
    let path = words.next()?.to_owned();
    let length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    while bytes.len() - end < length {
        let count = stream.read(&mut buffer).ok()?;
        if count == 0 {
            return None;
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    Some((method, path, headers, bytes[end..end + length].to_vec()))
}

fn reply(stream: &mut TcpStream, status: u16, body: &[u8]) {
    write!(
        stream,
        "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
}

struct Fixture {
    root: PathBuf,
    socket: PathBuf,
}

impl Fixture {
    fn start(origin: &str) -> Self {
        Self::start_with(origin, false)
    }

    fn start_with(origin: &str, fixed: bool) -> Self {
        Self::configured(origin, fixed, None)
    }

    fn configured(origin: &str, fixed: bool, key: Option<&str>) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-relay-shared-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let bin = root.join("bin");
        fs::create_dir(&bin).unwrap();
        let curl = bin.join("curl");
        fs::write(&curl, "#!/bin/sh\nconfig=$(/bin/cat)\ncase \"$config\" in\n  *actions.githubusercontent.com*) printf '%s\\n200' '{\"value\":\"header.payload.signature\"}' ;;\n  *) printf '%s\\n' \"$config\" | /usr/bin/curl \"$@\" ;;\nesac\n").unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        let fixture = Self {
            socket: root.join("stoop/relay.sock"),
            root,
        };
        if fixed {
            let mut cli = fixture.cli();
            cli.args(["relay", "start", "--url", origin]);
            if let Some(key) = key {
                cli.arg("--sealed")
                    .env("STOOP_SECRET_KEY", key)
                    .env("GITHUB_RUN_ID", "10")
                    .env("GITHUB_RUN_ATTEMPT", "1")
                    .env("GITHUB_JOB", "test")
                    .env("GITHUB_SHA", "a".repeat(40));
            }
            let output = cli
                .env_remove("RUNNER_TEMP")
                .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
                .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
                .env("STOOP_JOB_TEMP", &fixture.root)
                .env("STOOP_PASS_TOKEN", "header.payload.signature")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        } else {
            fixture.launch(origin);
        }
        fixture
    }

    fn launch(&self, origin: &str) {
        let output = self
            .cli()
            .args(["relay", "start", "--url", origin])
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            )
            .env(
                "ACTIONS_ID_TOKEN_REQUEST_URL",
                "https://example.actions.githubusercontent.com/token",
            )
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-token")
            .env("STOOP_PASS_TOKEN", "wrong.fixed.token")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn restart(&self, origin: &str) {
        let output = self.cli().args(["relay", "stop"]).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        self.launch(origin);
    }

    fn cli(&self) -> Command {
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", "/tmp")
            .env("STOOP_REPORT", "off")
            .env("STOOP_LEARN_VOLATILE", "0")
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
        let body = serde_json::to_vec(&request).unwrap();
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&body).unwrap();
        let mut size = [0u8; 4];
        stream.read_exact(&mut size).unwrap();
        let mut response = vec![0; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut response).unwrap();
        serde_json::from_slice(&response).unwrap()
    }

    fn queue_pass(&self) -> (String, String, String) {
        let pathset_hash = blake3::hash(b"[]").to_hex().to_string();
        let proof_hash = blake3::hash(b"proof").to_hex().to_string();
        for (hash, bytes, encoded) in [
            (&pathset_hash, b"[]".as_slice(), "W10"),
            (&proof_hash, b"proof".as_slice(), "cHJvb2Y"),
        ] {
            let result = self.request(json!({
                "op":"blob_put","hash":hash,"offset":0,"total":bytes.len(),"data":encoded
            }));
            assert_eq!(result["type"], "ok");
        }
        let mut required = vec![pathset_hash.clone(), proof_hash.clone()];
        required.sort();
        let content = format!("c-{}", "3".repeat(64));
        let result = self.request(json!({
            "op":"publish", "publication_id":"1".repeat(32), "offset":0,
            "total":required.len(), "required_blobs":required,
            "envelope":{
                "key":"key", "signature":format!("s-{}", "2".repeat(64)),
                "pathset":{"id":format!("ps-{pathset_hash}"),"blob_hash":pathset_hash},
                "content":content, "proof_hash":proof_hash, "created":1, "duration_ms":null
            }
        }));
        assert_eq!(result["type"], "queued");
        (pathset_hash, proof_hash, content)
    }

    fn reporting_cli(&self) -> Command {
        let mut cmd = self.cli();
        cmd.env("GITHUB_ACTIONS", "true")
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env("GITHUB_REPOSITORY", "owner/repo")
            .env("STOOP_REPORT", "end")
            .env("STOOP_REPORT_URL", "http://127.0.0.1:1/v1/reports");
        cmd
    }

    fn run(&self, root: &Path) -> Output {
        self.reporting_cli()
            .current_dir(root)
            // This case checks the pass and counters independently of output replay.
            .env("STOOP_NO_OUTPUTS", "1")
            .args([
                "run",
                "--root",
                ".",
                "--",
                "sh",
                "-c",
                "cat input >/dev/null; printf ran",
            ])
            .output()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self
            .cli()
            .args(["relay", "flush", "--deadline-ms", "3000"])
            .output();
        let _ = self.cli().args(["relay", "stop"]).output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn real_relay_roundtrips_verified_blobs_and_pass_index() {
    let service = FakeService::start();
    let fixture = Fixture::start(&service.origin);
    let (pathset_hash, proof_hash, content) = fixture.queue_pass();
    let flushed = fixture
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(
        flushed.status.success(),
        "{}",
        String::from_utf8_lossy(&flushed.stderr)
    );
    let mut required = [pathset_hash.as_str(), proof_hash.as_str()];
    required.sort_unstable();
    assert_eq!(
        service.published_passes.lock().unwrap()[0]["blobs"],
        json!(required)
    );
    fixture.restart(&service.origin);
    let indexed = fixture.request(json!({"op":"pathsets","key":"key","cursor":null}));
    assert_eq!(indexed["pathsets"][0]["blob_hash"], pathset_hash);
    let candidate_request = json!({"op":"candidates","key":"key","cursor":null});
    let candidates = fixture.request(candidate_request.clone());
    assert_eq!(candidates["type"], "candidates");
    assert_eq!(candidates["candidates"][0]["proof_hash"], proof_hash);
    assert_eq!(
        candidates["candidates"][0]["pathset"]["blob_hash"],
        pathset_hash
    );
    assert_eq!(candidates["candidates"][0]["content"], content);
    assert_eq!(candidates["candidates"][0]["contested_by"], Value::Null);
    service.candidate_contested.store(true, Ordering::Release);
    let contested = fixture.request(candidate_request);
    assert_eq!(contested["candidates"][0]["contested_by"]["run_id"], "43");
    assert_eq!(
        *service.candidate_requests.lock().unwrap(),
        vec![
            json!({"key":"key","cursor":null}),
            json!({"key":"key","cursor":null})
        ]
    );
    let found = fixture.request(json!({
        "op":"find","key":"key",
        "probes":[{"pathset":format!("ps-{pathset_hash}"),"content":content}]
    }));
    assert_eq!(found["type"], "found");
    assert_eq!(found["passes"][0]["proof_hash"], proof_hash);
    *service.corrupt.lock().unwrap() = Some(proof_hash.clone());
    let damaged =
        fixture.request(json!({"op":"blob_get","hash":proof_hash,"offset":0,"length":32}));
    assert_eq!(damaged["type"], "error");
    assert_eq!(damaged["message"], "blob hash mismatch");
    *service.corrupt.lock().unwrap() = None;
    let blob = fixture.request(json!({"op":"blob_get","hash":proof_hash,"offset":0,"length":32}));
    assert_eq!(blob["type"], "blob");
    assert_eq!(blob["data"], "cHJvb2Y");
    assert!(service.use_requests.lock().unwrap().is_empty());
}

#[test]
fn final_flush_publishes_sealed_job_receipt_and_other_keys_cannot_read_it() {
    let service = FakeService::with_sealing(true);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let fixture = Fixture::configured(&service.origin, true, Some(&key));
    let command = || {
        let mut cmd = fixture.cli();
        cmd.current_dir(&fixture.root)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "owner/repo")
            .env("GITHUB_RUN_ID", "10")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_JOB", "test")
            .env("GITHUB_SHA", "a".repeat(40))
            .env_remove("STOOP_MATRIX_CONTEXT")
            .env("STOOP_PASS_SEALED", "1");
        cmd
    };
    // Exercise the actual journal and post-job flush without requiring an
    // overlay. Forced shell steps have no pass and must not be reusable.
    let script = fixture.root.join("step.sh");
    for status in [0, 17] {
        fs::write(&script, format!("exit {status}\n")).unwrap();
        let step = command()
            .args(["sh", "--always"])
            .arg(&script)
            .output()
            .unwrap();
        assert_eq!(step.status.code(), Some(status), "{step:?}");
        if status == 0 {
            let drain = command()
                .args(["relay", "flush", "--deadline-ms", "10000"])
                .output()
                .unwrap();
            assert!(drain.status.success(), "{drain:?}");
            assert!(service.receipts.lock().unwrap().is_empty());
        }
    }
    assert!(service.receipts.lock().unwrap().is_empty());

    let output = command()
        .env("STOOP_FINALIZE_JOB", "1")
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("job receipt shared"),
        "{output:?}"
    );
    let documents = service.receipts.lock().unwrap();
    assert_eq!(documents.len(), 1);
    assert_eq!(documents[0]["sealed"], true);
    assert!(!documents[0].to_string().contains("owner/repo"));
    assert!(!documents[0].to_string().contains("sources"));
    drop(documents);

    let request = json!({"op":"receipts", "deadline_ms": 3000,
        "jobs":[{"run_id":"10","run_attempt":1,"job_id":"20"},
                {"run_id":"10","run_attempt":1,"job_id":"21"}]});
    let response = fixture.request(request.clone());
    assert_eq!(response["type"], "receipts");
    assert_eq!(response["results"][0]["state"]["status"], "found");
    let receipt = &response["results"][0]["state"]["receipt"];
    assert_eq!(receipt["job"], "test");
    assert_eq!(receipt["sha"], "a".repeat(40));
    let outcomes = receipt["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 2);
    assert!(outcomes.iter().all(|o| o["how"] == "unknown"));
    assert_ne!(outcomes[0]["key"], outcomes[1]["key"]);
    assert_eq!(response["results"][1]["state"]["status"], "absent");

    let other_key = format!("stoopsk1_{}A", "B".repeat(42));
    let other = Fixture::configured(&service.origin, true, Some(&other_key));
    let response = other.request(request);
    assert_eq!(response["results"][0]["state"]["status"], "unreadable");
}

#[test]
fn legacy_publish_retry_recovers_after_an_upgrade_on_the_same_relay() {
    let service = FakeService::with_sealing(true);
    service.reject_blobs.store(400, Ordering::Release);
    service.use_status.store(404, Ordering::Release);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let fixture = Fixture::configured(&service.origin, true, Some(&key));
    let flush = |published| {
        let output = fixture.cli().args(["relay", "flush"]).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains(&format!(
            "queued {published}, published {published}, failed 0, pending 0"
        )));
    };
    let (_, hash, _) = fixture.queue_pass();
    flush(1);
    assert_eq!(service.pass_publish_requests.load(Ordering::Acquire), 2);
    let legacy = service.published_passes.lock().unwrap()[0].clone();
    assert!(legacy.get("blobs").is_none());
    let signature = &legacy["signature"];
    let notice = json!({"op":"use", "key":"key", "signature":signature, "proof_hash":hash});
    assert_eq!(fixture.request(notice.clone())["type"], "queued");
    flush(1);
    assert_eq!(service.use_requests.lock().unwrap().len(), 1);

    service.reject_blobs.store(0, Ordering::Release);
    service.use_status.store(204, Ordering::Release);
    fixture.queue_pass();
    flush(2);
    assert_eq!(service.pass_publish_requests.load(Ordering::Acquire), 3);
    let upgraded = service.published_passes.lock().unwrap()[1].clone();
    assert_eq!(upgraded["key"], legacy["key"]);
    assert_eq!(upgraded["blobs"].as_array().unwrap().len(), 2);
    assert_eq!(fixture.request(notice)["type"], "queued");
    flush(2);
    let expected = json!({"key":legacy["key"], "signature":signature, "proof_hash":hash});
    assert_eq!(
        *service.use_requests.lock().unwrap(),
        [expected.clone(), expected]
    );
}

#[test]
fn transient_service_errors_do_not_downgrade_the_publish_payload() {
    let service = FakeService::start();
    service.reject_blobs.store(503, Ordering::Release);
    let fixture = Fixture::start_with(&service.origin, true);
    fixture.queue_pass();
    let first = fixture.request(json!({"op":"flush","deadline_ms":10000}));
    assert_eq!(first["publish_failed"], 1);
    assert_eq!(first["stages"]["publish"], json!({"retried":0,"failed":1}));
    assert_eq!(service.pass_publish_requests.load(Ordering::Acquire), 1);
    service.reject_blobs.store(0, Ordering::Release);
    fixture.queue_pass();
    let second = fixture.request(json!({"op":"flush","deadline_ms":10000}));
    assert_eq!(second["published"], 1);
    assert_eq!(second["publish_failed"], 1);
    assert_eq!(service.pass_publish_requests.load(Ordering::Acquire), 2);
    assert!(service.published_passes.lock().unwrap()[0]["blobs"].is_array());
}

#[test]
fn real_relay_redelivers_contradictions_after_expiry() {
    let service = FakeService::start();
    let fixture = Fixture::start(&service.origin);
    let (pathset_hash, _, content) = fixture.queue_pass();
    let flush = || {
        let result = fixture
            .cli()
            .args(["relay", "flush", "--deadline-ms", "10000"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    flush();
    let signature = format!("s-{}", "2".repeat(64));
    let contradiction = json!({"op":"contradict","key":"key","signature":signature});
    let find = json!({
        "op":"find","key":"key",
        "probes":[{"pathset":format!("ps-{pathset_hash}"),"content":content}]
    });
    assert_eq!(
        fixture.request(find.clone())["passes"][0]["contested_by"],
        Value::Null
    );
    for attempt in 0..2 {
        if attempt == 1 {
            // The fake service advances past the previous contest's expiry.
            service.candidate_contested.store(false, Ordering::Release);
            assert_eq!(
                fixture.request(find.clone())["passes"][0]["contested_by"],
                Value::Null
            );
        }
        assert_eq!(fixture.request(contradiction.clone())["type"], "queued");
        flush();
        assert_eq!(
            fixture.request(find.clone())["passes"][0]["contested_by"]["run_id"],
            "43"
        );
    }
    assert_eq!(
        *service.contradiction_requests.lock().unwrap(),
        vec![
            json!({"key":"key","signature":signature}),
            json!({"key":"key","signature":signature})
        ]
    );
}

#[test]
fn real_relay_find_distinguishes_an_admitted_miss_from_denial() {
    let service = FakeService::start();
    let fixture = Fixture::start(&service.origin);
    let request = json!({"op":"find","key":"key","probes":[]});
    let missing = fixture.request(request.clone());
    assert_eq!(missing["type"], "found");
    assert_eq!(missing["passes"], json!([]));

    for status in [403, 404, 500] {
        service.find_status.store(status, Ordering::Release);
        let denied = fixture.request(request.clone());
        assert_eq!(denied["type"], "error", "HTTP {status}: {denied}");
        assert_eq!(denied["code"], "unavailable", "HTTP {status}: {denied}");
    }
}

#[test]
fn flush_prints_service_cap_reason_without_losing_the_pass_count() {
    for (status, wording) in [
        (413, "pass blob exceeds 64 MiB"),
        (429, "pass service rate limit or pass store quota reached"),
    ] {
        let service = FakeService::start();
        service.reservation_status.store(status, Ordering::Release);
        let fixture = Fixture::start(&service.origin);
        fixture.queue_pass();
        let flushed = fixture
            .cli()
            .env("GITHUB_ACTIONS", "true")
            .args(["relay", "flush", "--deadline-ms", "10000"])
            .output()
            .unwrap();
        assert!(!flushed.status.success());
        let stderr = String::from_utf8_lossy(&flushed.stderr);
        assert!(
            stderr.contains(&format!(
                "1 passes not shared; a delivery reported: {wording}"
            )),
            "{stderr}"
        );
        let path = fixture.root.join("summary");
        fs::write(&path, "").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let summary = fixture
            .cli()
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_STEP_SUMMARY", &path)
            .arg("summary")
            .output()
            .unwrap();
        assert!(summary.status.success());
        let stdout = std::str::from_utf8(&summary.stdout).unwrap();
        let totals: Value =
            serde_json::from_str(stdout.trim().strip_prefix("stoop: totals ").unwrap()).unwrap();
        assert_eq!(totals["stages"]["missing"], json!({"retried":0,"failed":2}));
        assert_eq!(totals["stages"]["publish"]["failed"], 0);
        assert_eq!(totals["publish_failed"], 1);
        assert!(fs::read_to_string(path)
            .unwrap()
            .contains("Pass delivery (retries/failures): missing 0/2."));
    }
}

#[test]
fn sealed_batch_checks_index_echoes_and_returns_fresh_pages_under_the_original_keys() {
    let service = FakeService::with_sealing(true);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let relay = Fixture::configured(&service.origin, true, Some(&key));
    let (_, hash, _) = relay.queue_pass();
    let flush = relay.request(json!({"op":"flush","deadline_ms":10000}));
    assert_eq!(flush["published"], 1);
    assert!(flush.get("stages").is_none());

    let cursor = format!("s-{:064x}", 1);
    let queries = json!([
        {"key":"key","cursor":null},
        {"key":"private-batch-other","cursor":cursor}
    ]);
    let zero = relay.request(json!({"op":"batch_candidates","queries":queries,"deadline_ms":0}));
    assert_eq!(zero["code"], "invalid");
    assert!(service.candidate_requests.lock().unwrap().is_empty());
    let lookup =
        || relay.request(json!({"op":"batch_candidates","queries":queries,"deadline_ms":5000}));
    let reply = lookup();
    assert_eq!(reply["type"], "batch_candidates");
    let rows = &reply["results"];
    assert_eq!(rows[0]["key"], "key");
    assert_eq!(rows[0]["page"]["candidates"][0]["proof_hash"], hash);
    assert_eq!(rows[1]["key"], "private-batch-other");
    assert_eq!(rows[1]["cursor"], cursor);
    assert_eq!(rows[1]["page"], json!({"candidates":[],"next_cursor":null}));
    let sent = service.candidate_requests.lock().unwrap()[0].clone();
    let wire = &sent["entries"];
    assert_eq!(
        wire[0]["key"],
        service.published_passes.lock().unwrap()[0]["key"]
    );
    assert!(wire[0].get("cursor").unwrap().is_null());
    assert_ne!(wire[0]["key"], wire[1]["key"]);
    assert_eq!(wire[1]["cursor"], cursor);

    service.candidate_contested.store(true, Ordering::Release);
    assert_eq!(
        lookup()["results"][0]["page"]["candidates"][0]["contested_by"]["run_id"],
        "43"
    );
    service.forge_batch_echo.store(true, Ordering::Release);
    assert_eq!(
        lookup(),
        json!({"type":"error","code":"unavailable","message":"invalid service response"})
    );
    assert_eq!(service.candidate_requests.lock().unwrap().len(), 3);
}

#[test]
fn encrypted_objects_cross_only_between_relays_with_the_same_key() {
    let service = FakeService::with_sealing(true);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let writer = Fixture::configured(&service.origin, true, Some(&key));
    service.collide.store(true, Ordering::Release);
    let (_, hash, _) = writer.queue_pass();
    let flush = writer
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(flush.status.success(), "{flush:?}");
    assert_eq!(service.sealed_uploads.load(Ordering::Acquire), 2);
    let lookup = json!({"op":"candidates","key":"key","cursor":null});
    let fetch = json!({"op":"blob_get","hash":hash,"offset":0,"length":32});
    let other = format!("stoopsk1_{}A", "B".repeat(42));
    let wrong = Fixture::configured(&service.origin, true, Some(&other));
    assert_eq!(wrong.request(lookup.clone())["candidates"], json!([]));
    assert_ne!(wrong.request(fetch.clone())["type"], "blob");
    let reader = Fixture::configured(&service.origin, true, Some(&key));
    assert_eq!(reader.request(lookup)["candidates"][0]["proof_hash"], hash);
    *service.corrupt.lock().unwrap() = Some("*".to_string());
    assert_eq!(reader.request(fetch.clone())["type"], "error");
    *service.corrupt.lock().unwrap() = None;
    assert_eq!(reader.request(fetch)["data"], "cHJvb2Y");
}

#[cfg(target_os = "linux")]
#[test]
fn encrypted_cold_store_restores_file_and_log_only_with_valid_evidence() {
    let server = FakeService::with_sealing(true);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let run = |secret: &str, input: &str, expect_skip: bool| {
        let runner = Fixture::configured(&server.origin, true, Some(secret));
        let root = runner.root.join("checkout");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("input"), input).unwrap();
        let result = runner.cli().current_dir(&root)
            .env("STOOP_PASS_SEALED", "1")
            .args(["run", "--root", ".", "--restore", "output", "--", "sh", "-c",
                "test -z \"${STOOP_SECRET_KEY+x}\" || exit 92; mkdir output; printf 'private-output-%s' \"$(cat input)\" > output/file; printf 'private-log-42\\n' >&2"])
            .output().unwrap();
        let log = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{log}");
        assert_eq!(log.contains("stoop: skip "), expect_skip, "{log}");
        assert_eq!(log.matches("private-log-42").count(), 1, "{log}");
        assert_eq!(
            fs::read_to_string(root.join("output/file")).unwrap(),
            format!("private-output-{input}")
        );
        if expect_skip {
            assert!(!log.contains("stoop: recorded"), "{log}");
            assert!(log.contains("pass from run 42 attempt 1"), "{log}");
            let flush = runner.cli().args(["relay", "flush"]).output().unwrap();
            assert!(flush.status.success(), "{flush:?}");
            assert!(String::from_utf8_lossy(&flush.stdout)
                .contains("queued 0, published 0, failed 0, pending 0"));
        }
    };
    run(&key, "42", false);
    let uploaded = server.sealed_uploads.load(Ordering::Acquire);
    assert!(uploaded >= 4);
    assert!(server.use_requests.lock().unwrap().is_empty());
    let pass = server.published_passes.lock().unwrap()[0].clone();
    assert_eq!(pass["blobs"].as_array().unwrap().len() as u64, uploaded);
    let expected = json!({
        "key":pass["key"], "signature":pass["signature"], "proof_hash":pass["proof_hash"]
    });
    run(&key, "42", true);
    assert_eq!(
        server.use_requests.lock().unwrap().as_slice(),
        std::slice::from_ref(&expected)
    );
    server.use_status.store(503, Ordering::Release);
    run(&key, "42", true);
    run(&key, "43", false);
    run(&format!("stoopsk1_{}A", "B".repeat(42)), "42", false);
    *server.corrupt.lock().unwrap() = Some("*".to_owned());
    run(&key, "42", false);
    assert_eq!(
        *server.use_requests.lock().unwrap(),
        [expected.clone(), expected]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn encrypted_many_file_output_crosses_a_cold_relay_in_one_pack() {
    use std::os::unix::fs::PermissionsExt;

    let server = FakeService::with_sealing(true);
    let key = format!("stoopsk1_{}", "A".repeat(43));
    let script = r#"set -e
        mkdir output
        i=0
        while [ "$i" -lt 650 ]; do
            printf '%08d' "$i" > "output/$i"
            i=$((i+1))
        done
        printf '%08d' 17 > output/copy
        chmod +x output/copy
        : > output/empty
        printf 'build complete\n'"#;
    for cold in [false, true] {
        let runner = Fixture::configured(&server.origin, true, Some(&key));
        let root = runner.root.join("checkout");
        fs::create_dir(&root).unwrap();
        let result = runner
            .cli()
            .current_dir(&root)
            .env("STOOP_PASS_SEALED", "1")
            .args([
                "run",
                "--root",
                ".",
                "--restore",
                "output",
                "--",
                "sh",
                "-c",
                script,
            ])
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&result.stderr);
        assert!(result.status.success(), "{log}");
        assert_eq!(log.contains("stoop: skip "), cold, "{log}");
        assert_eq!(result.stdout, b"build complete\n");
        if !cold {
            let flush = runner
                .cli()
                .args(["relay", "flush", "--deadline-ms", "10000"])
                .output()
                .unwrap();
            assert!(flush.status.success(), "{log}\n{flush:?}");
            assert!(
                String::from_utf8_lossy(&flush.stdout).contains("published 1, failed 0, pending 0"),
                "{log}\n{flush:?}"
            );
            // Manifest, file pack, log, pathset, proof. An upload per file
            // would exhaust the relay's open-file budget before publication.
            assert_eq!(server.sealed_uploads.load(Ordering::Acquire), 5);
            let published = server.published_passes.lock().unwrap();
            assert_eq!(published[0]["blobs"].as_array().unwrap().len(), 5);
        }
        for i in 0..650 {
            assert_eq!(
                fs::read_to_string(root.join(format!("output/{i}"))).unwrap(),
                format!("{i:08}")
            );
        }
        assert_eq!(fs::read(root.join("output/copy")).unwrap(), b"00000017");
        assert_ne!(
            fs::metadata(root.join("output/copy"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
        assert!(fs::read(root.join("output/empty")).unwrap().is_empty());
    }
}

#[test]
fn fixed_token_replays_logs_and_outputs_in_cold_stores() {
    let service = FakeService::start();
    *service.run_id.lock().unwrap() = "a11ce000-1234-4567-89ab-0123456789ab".into();
    let fixture = Fixture::start_with(&service.origin, true);
    let roots: Vec<_> = ["writer", "reader-one", "reader-two", "unavailable"]
        .iter()
        .map(|name| {
            let root = fixture.root.join(name);
            fs::create_dir(&root).unwrap();
            fs::write(root.join("input"), b"same bytes").unwrap();
            root
        })
        .collect();
    let run = |root: &Path| {
        fixture.cli()
            .current_dir(root)
            .env("STOOP_PASS_TOKEN", "header.payload.signature")
            .args([
                "run", "--root", ".", "--restore", "output", "--",
                "sh", "-c",
                "test -z \"${STOOP_PASS_TOKEN+x}\" || exit 91; cat input >/dev/null; mkdir -p output; printf payload > output/file; printf 'captured stdout\\n'; printf 'captured stderr\\n' >&2",
            ])
            .output()
            .unwrap()
    };
    let first = run(&roots[0]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, b"captured stdout\n");
    let flushed = fixture
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(
        flushed.status.success(),
        "{}",
        String::from_utf8_lossy(&flushed.stderr)
    );
    assert!(String::from_utf8_lossy(&flushed.stdout).contains("published 1"));
    let log_hash = service
        .log_hash
        .lock()
        .unwrap()
        .clone()
        .expect("published log");
    // The first skip's notice fails. A later skip of the same proof must retry.
    for (root, status) in roots[1..3].iter().zip([503, 204]) {
        service.use_status.store(status, Ordering::Release);
        let result = run(root);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stderr).contains("stoop: skip"));
        assert!(String::from_utf8_lossy(&result.stderr).contains("captured stderr"));
        assert_eq!(result.stdout, b"captured stdout\n");
        assert_eq!(fs::read(root.join("output/file")).unwrap(), b"payload");
        let flush = fixture.cli().args(["relay", "flush"]).output().unwrap();
        assert!(flush.status.success(), "{flush:?}");
        assert!(String::from_utf8_lossy(&flush.stdout)
            .contains("queued 1, published 1, failed 0, pending 0"));
    }
    {
        let uses = service.use_requests.lock().unwrap();
        assert_eq!(uses.len(), 2);
        assert_eq!(uses[0], uses[1]);
    }
    *service.corrupt.lock().unwrap() = Some(log_hash);
    fixture.restart(&service.origin);
    let unavailable = run(&roots[3]);
    assert!(
        unavailable.status.success(),
        "{}",
        String::from_utf8_lossy(&unavailable.stderr)
    );
    assert!(!String::from_utf8_lossy(&unavailable.stderr).contains("stoop: skip"));
    assert_eq!(unavailable.stdout, b"captured stdout\n");
    assert_eq!(fs::read(roots[3].join("output/file")).unwrap(), b"payload");
}

#[test]
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn hosted_winner_wakes_cold_peers_without_trusting_notification() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::process::{Child, Stdio};
    use std::time::Instant;

    const SCRIPT: &str = "cat input >/dev/null; read -r -t 60 gate < ../gate || exit 73; if test \"$gate\" = fail; then exit 7; fi; mkdir -p out; cat input > out/value; printf 'winner stdout\\n'; printf 'winner stderr\\n' >&2";

    struct Job<'a> {
        fixture: &'a Fixture,
        root: PathBuf,
        script: PathBuf,
    }
    impl<'a> Job<'a> {
        fn new(fixture: &'a Fixture, input: &str) -> Self {
            let root = fixture.root.join("checkout");
            fs::create_dir(&root).unwrap();
            fs::write(root.join("input"), input).unwrap();
            let script = fixture.root.join("step.sh");
            fs::write(&script, SCRIPT).unwrap();
            let gate =
                std::ffi::CString::new(fixture.root.join("gate").as_os_str().as_encoded_bytes())
                    .unwrap();
            assert_eq!(unsafe { libc::mkfifo(gate.as_ptr(), 0o600) }, 0);
            Self {
                fixture,
                root,
                script,
            }
        }

        fn start(&self) -> (Child, fs::File) {
            let mut child = self
                .fixture
                .cli()
                .current_dir(&self.root)
                .args(["sh", "--root", ".", "--restore", "out"])
                .arg(&self.script)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                match fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(self.fixture.root.join("gate"))
                {
                    Ok(gate) => return (child, gate),
                    Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {}
                    Err(error) => panic!("open gate: {error}"),
                }
                if child.try_wait().unwrap().is_some() || Instant::now() >= end {
                    let _ = child.kill();
                    panic!("command did not reach gate: {:?}", child.wait_with_output());
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    fn wait_for(mut condition: impl FnMut() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(20);
        while !condition() {
            if Instant::now() >= end {
                return false;
            }
            thread::sleep(Duration::from_millis(20));
        }
        true
    }

    let service = FakeService::start();
    let a = Fixture::start_with(&service.origin, true);
    let b = Fixture::start_with(&service.origin, true);
    let c = Fixture::start_with(&service.origin, true);
    let d = Fixture::start_with(&service.origin, true);
    let failed = Job::new(&a, "failure");
    let loser = Job::new(&b, "same");
    let different = Job::new(&c, "different");
    let winner = Job::new(&d, "same");

    // Both watchers begin with an empty index. A failed producer with different
    // inputs cannot stop either peer, even though it ran the same command.
    let (mut losing, hold_loser) = loser.start();
    let (mut mismatching, mut release_different) = different.start();
    let (failing, mut release_failure) = failed.start();
    release_failure.write_all(b"fail\n").unwrap();
    let failure = failing.wait_with_output().unwrap();
    assert!(!failure.status.success(), "{failure:?}");
    let after_failure = service.candidate_requests.lock().unwrap().len();
    assert!(wait_for(|| service.candidate_requests.lock().unwrap().len() >= after_failure + 2),
        "watchers did not revisit the empty index after the failed producer: events={:?}, loser={:?}, mismatch={:?}",
        *service.candidate_events.lock().unwrap(), losing.try_wait().unwrap(), mismatching.try_wait().unwrap());
    assert!(losing.try_wait().unwrap().is_none());
    assert!(mismatching.try_wait().unwrap().is_none());

    // A metadata outage must not be mistaken for an empty or unchanged index.
    let (winning, mut release_winner) = winner.start();
    service.candidate_status.store(503, Ordering::Release);
    release_winner.write_all(b"go\n").unwrap();
    let recorded = winning.wait_with_output().unwrap();
    assert!(recorded.status.success(), "{recorded:?}");
    assert!(
        String::from_utf8_lossy(&recorded.stderr).contains("stoop: recorded"),
        "{recorded:?}"
    );
    let flushed = d
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(flushed.status.success(), "{flushed:?}");
    assert!(
        String::from_utf8_lossy(&flushed.stdout).contains("published 1"),
        "{flushed:?}"
    );
    assert!(losing.try_wait().unwrap().is_none());
    assert!(mismatching.try_wait().unwrap().is_none());

    // Once metadata returns, fail the proof download transiently. A failed
    // lookup must retry even when the candidate digest does not change.
    let before_get = service.blob_get_requests.load(Ordering::Acquire);
    service.blob_get_status.store(503, Ordering::Release);
    service.candidate_status.store(0, Ordering::Release);
    assert!(
        wait_for(|| service.blob_get_requests.load(Ordering::Acquire) >= before_get + 2),
        "proof fetch did not retry: before={before_get}, after={}, candidate_events={:?}, published={:?}, loser={:?}, mismatch={:?}",
        service.blob_get_requests.load(Ordering::Acquire),
        *service.candidate_events.lock().unwrap(),
        *service.published_passes.lock().unwrap(),
        losing.try_wait().unwrap(),
        mismatching.try_wait().unwrap()
    );
    assert!(losing.try_wait().unwrap().is_none());
    service.blob_get_status.store(0, Ordering::Release);
    let result = losing.wait_with_output().unwrap();
    drop(hold_loser);
    assert!(result.status.success(), "{result:?}");
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(stderr.contains("stoop: exited early"), "{stderr}");
    assert!(!stderr.contains("stoop: recorded"), "{stderr}");
    assert_eq!(result.stdout, b"winner stdout\n");
    assert_eq!(stderr.matches("winner stderr").count(), 1, "{stderr}");
    assert_eq!(fs::read(loser.root.join("out/value")).unwrap(), b"same");
    let flushed = b
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(flushed.status.success(), "{flushed:?}");
    assert_eq!(service.pass_publish_requests.load(Ordering::Acquire), 1);
    assert!(service.use_requests.lock().unwrap().is_empty());

    // The mismatching workspace remains running and an unchanged candidate
    // index does not repeatedly fetch old proof blobs.
    assert!(mismatching.try_wait().unwrap().is_none());
    let requests = service.candidate_requests.lock().unwrap().len();
    assert!(
        wait_for(|| service.candidate_requests.lock().unwrap().len() >= requests + 2),
        "mismatching watcher did not revisit the candidate index"
    );
    let gets = service.blob_get_requests.load(Ordering::Acquire);
    let requests = service.candidate_requests.lock().unwrap().len();
    assert!(
        wait_for(|| service.candidate_requests.lock().unwrap().len() >= requests + 2),
        "mismatching watcher stopped checking the candidate index"
    );
    assert_eq!(service.blob_get_requests.load(Ordering::Acquire), gets);
    assert!(mismatching.try_wait().unwrap().is_none());
    release_different.write_all(b"go\n").unwrap();
    let result = mismatching.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert!(
        !String::from_utf8_lossy(&result.stderr).contains("stoop: exited early"),
        "{result:?}"
    );
    assert_eq!(
        fs::read(different.root.join("out/value")).unwrap(),
        b"different"
    );
}

fn service_held_key() -> String {
    format!("stoopsk1_{}A", "B".repeat(42))
}

/// A GitLab job as stoop sees one: provider variables, the project's key and the job token.
/// Nothing names a relay or a service; `STOOP_TEST_HOSTED_ORIGIN` stands in for the origin
/// a release build compiles in.
struct GitLabJobs {
    root: PathBuf,
    origin: String,
    key: String,
}

impl GitLabJobs {
    fn new(service: &FakeService) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-hosted-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for checkout in ["a", "b"] {
            fs::create_dir(root.join(checkout)).unwrap();
            fs::write(root.join(checkout).join("input"), b"same bytes").unwrap();
        }
        Self {
            root,
            origin: service.origin.clone(),
            key: format!("stoopsk1_{}", "A".repeat(43)),
        }
    }

    fn command(&self, job: &str, checkout: &str) -> Command {
        let mut command = support::stoop();
        command.clear_stoop_env();
        for (name, _) in std::env::vars_os() {
            let text = name.to_string_lossy();
            if ["GITHUB_", "ACTIONS_", "RUNNER_", "CI_"]
                .iter()
                .any(|prefix| text.starts_with(prefix))
            {
                command.env_remove(&name);
            }
        }
        command
            .current_dir(self.root.join(checkout))
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("TMPDIR", &self.root)
            .env("STOOP_REPORT", "off")
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("CI", "true")
            .env("GITLAB_CI", "true")
            .env("CI_SERVER_HOST", "gitlab.example")
            .env("CI_PROJECT_ID", "1")
            .env("CI_JOB_ID", job)
            .env("STOOP_SECRET_KEY", &self.key)
            .env("STOOP_PASS_TOKEN", "header.payload.signature")
            .env("STOOP_TEST_HOSTED_ORIGIN", &self.origin)
            .env("STOOP_TEST_HISTORY_URL", format!("{}/v1/jobs", self.origin))
            .env("STOOP_TEST_RELAY_IDLE_MS", "500");
        command
    }

    fn run(&self, job: &str, checkout: &str, script: &str) -> Output {
        self.command(job, checkout)
            .args(["run", "--root", ".", "--", "sh", "-c", script])
            .output()
            .unwrap()
    }

    fn sockets(&self) -> Vec<PathBuf> {
        fs::read_dir(&self.root)
            .unwrap()
            .filter_map(|entry| {
                let state = entry.ok()?.path().join("stoop");
                [short_socket_directory(&state)?, state]
                    .into_iter()
                    .filter_map(|directory| fs::read_dir(directory).ok())
                    .flatten()
                    .filter_map(|file| Some(file.ok()?.path()))
                    .find(|path| path.extension().is_some_and(|found| found == "sock"))
            })
            .collect()
    }

    fn wait_for_relays_to_exit(&self) {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !self.sockets().is_empty() {
            assert!(
                std::time::Instant::now() < end,
                "an idle relay stayed up: {:?}",
                self.sockets()
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for GitLabJobs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Where stoop serves the sockets of a state directory whose path is too long for one. `None`
/// when there is no state directory.
fn short_socket_directory(state: &Path) -> Option<PathBuf> {
    let state = fs::canonicalize(state).ok()?;
    let uid = fs::metadata(&state).ok()?.uid();
    let hash = blake3::hash(state.as_os_str().as_bytes()).to_hex();
    Some(PathBuf::from(format!("/tmp/stoop-{uid}-s{}", &hash[..16])))
}

fn goes_away(path: &Path) -> bool {
    let end = std::time::Instant::now() + Duration::from_secs(30);
    while path.exists() {
        if std::time::Instant::now() >= end {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
    true
}

/// A directory deep enough that no socket under it fits in a Unix socket address.
fn long_directory(root: &Path) -> PathBuf {
    let directory = root.join("t".repeat(60)).join("u".repeat(60));
    fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
fn a_job_path_too_long_for_a_socket_still_serves_a_relay() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let temp = long_directory(&jobs.root);
    let relay = |action: &str| {
        let output = jobs
            .command("950", "a")
            .env("STOOP_JOB_TEMP", &temp)
            .args(["relay", action])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{action}: {}",
            text(&output.stderr)
        );
        text(&output.stderr)
    };
    relay("start");
    let short = short_socket_directory(&temp.join("stoop")).unwrap();
    assert!(short.join("relay.sock").exists());
    assert_eq!(
        fs::metadata(&short).unwrap().permissions().mode() & 0o777,
        0o700
    );
    relay("flush");
    relay("stop");
    assert!(goes_away(&short), "an empty socket directory was left");
}

#[test]
fn a_long_temporary_directory_still_shares() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let temp = long_directory(&jobs.root);
    let script = "cat input >/dev/null; printf ran";
    let run = |job: &str, checkout: &str| {
        let output = jobs
            .command(job, checkout)
            .env("TMPDIR", &temp)
            .args(["run", "--root", ".", "--", "sh", "-c", script])
            .output()
            .unwrap();
        let stderr = text(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(!stderr.contains("shared passes off"), "{stderr}");
        stderr
    };
    let first = run("960", "a");
    assert_eq!(service.published_passes.lock().unwrap().len(), 1, "{first}");
    let second = run("961", "b");
    assert!(second.contains("stoop: skip"), "{second}");
    // The relays idle out and take their short directories with them.
    for job in fs::read_dir(&temp).unwrap() {
        let state = job.unwrap().path().join("stoop");
        let short = short_socket_directory(&state).unwrap();
        assert!(goes_away(&short), "{}", short.display());
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

impl GitLabJobs {
    /// A run on a CI system stoop does not know, or a laptop: no provider
    /// variables and no job token. Each checkout keeps its own store, so a
    /// pass crosses between them only through the service.
    fn elsewhere(&self, checkout: &str) -> Command {
        let mut command = self.command("0", checkout);
        for name in [
            "CI",
            "GITLAB_CI",
            "CI_SERVER_HOST",
            "CI_PROJECT_ID",
            "CI_JOB_ID",
            "STOOP_PASS_TOKEN",
        ] {
            command.env_remove(name);
        }
        command
            .env_remove("XDG_CONFIG_HOME")
            .env("STOOP_TEST_REPORTS_ORIGIN", &self.origin);
        command
    }

    fn origin_remote(&self, checkout: &str, url: &str) {
        for args in [&["init", "-q"][..], &["remote", "add", "origin", url]] {
            assert!(Command::new("git")
                .current_dir(self.root.join(checkout))
                .args(args)
                .status()
                .unwrap()
                .success());
        }
    }
}

fn run_elsewhere(command: &mut Command) -> Output {
    command
        .args(["run", "--root", ".", "--", "sh", "-c", "cat input"])
        .output()
        .unwrap()
}

#[test]
fn a_job_with_only_a_project_token_and_key_shares_a_pass_until_it_is_revoked() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    // Jenkins names a build, and nothing stoop knows as a CI system.
    let run = |checkout: &str, extra: &[(&str, &str)]| {
        let mut command = jobs.elsewhere(checkout);
        command
            .env("BUILD_TAG", "jenkins-app-7")
            .env("STOOP_TOKEN", "stoop_pt1_project")
            .envs(extra.iter().copied());
        let output = run_elsewhere(&mut command);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
        let stderr = text(&output.stderr);
        assert!(!stderr.contains("stoop_pt1_"), "{stderr}");
        jobs.wait_for_relays_to_exit();
        stderr
    };

    let stderr = run("a", &[]);
    assert!(!stderr.contains("shared passes off"), "{stderr}");
    assert_eq!(
        service.published_passes.lock().unwrap().len(),
        1,
        "{stderr}"
    );
    let exchanges = std::mem::take(&mut *service.identity.lock().unwrap());
    assert!(!exchanges.is_empty());
    for (path, bearer, body) in &exchanges {
        assert_eq!(
            (path.as_str(), bearer.as_str()),
            ("/v1/exchange", "stoop_pt1_project")
        );
        assert_eq!(body["audience"], "https://passes.stoop.build");
        assert_eq!(body["run"].as_str().unwrap().len(), 36);
        // A project token names its own repository.
        assert!(body.get("repository").is_none(), "{body}");
    }
    assert_eq!(service.sessions.lock().unwrap()[0]["custody"], "customer");

    // Another job, sharing only the service, skips on the first one's pass.
    let stderr = run("b", &[]);
    assert!(stderr.contains("stoop: skip"), "{stderr}");

    // A fork's build is given nothing and asks for nothing.
    let asked = service.requests.load(Ordering::Acquire);
    for (name, value) in [
        ("SYSTEM_PULLREQUEST_ISFORK", "True"),
        ("CHANGE_FORK", "someone/app"),
    ] {
        let stderr = run("a", &[(name, value)]);
        assert!(stderr.contains("fork's code"), "{stderr}");
    }
    assert_eq!(service.requests.load(Ordering::Acquire), asked);

    // Revoked, the next exchange is refused and the command still runs.
    service.revoked.store(true, Ordering::Release);
    service.identity.lock().unwrap().clear();
    let sessions = service.sessions.lock().unwrap().len();
    let stderr = run("b", &[("STOOP_FULL", "1")]);
    assert!(
        stderr.contains("this project token was revoked"),
        "{stderr}"
    );
    assert!(!service.identity.lock().unwrap().is_empty());
    assert_eq!(service.sessions.lock().unwrap().len(), sessions, "{stderr}");
}

#[test]
fn a_second_token_in_one_job_never_shares_through_the_firsts_relay() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let temp = jobs.root.join("job");
    fs::create_dir(&temp).unwrap();
    for token in ["stoop_pt1_first", "stoop_pt1_second"] {
        let mut command = jobs.elsewhere("a");
        command
            .env("BUILD_TAG", "jenkins-app-7")
            .env("STOOP_JOB_TEMP", &temp)
            // The first relay is still up when the second command asks.
            .env("STOOP_TEST_RELAY_IDLE_MS", "5000")
            .env("STOOP_TOKEN", token)
            .env("STOOP_FULL", "1");
        let output = run_elsewhere(&mut command);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    }
    let exchanges = service.identity.lock().unwrap();
    for token in ["stoop_pt1_first", "stoop_pt1_second"] {
        assert!(
            exchanges.iter().any(|(_, bearer, _)| bearer == token),
            "{token} never signed in"
        );
    }
}

#[test]
fn a_logged_in_machine_shares_its_repositorys_passes_and_ci_tokens_are_managed_there() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    jobs.origin_remote("a", "git@gitlab.example.com:group/app.git");
    let command = |args: &[&str]| {
        let mut command = jobs.elsewhere("a");
        command.args(args);
        command.output().unwrap()
    };

    // Without a login nothing is sent and nothing is said.
    let output = run_elsewhere(&mut jobs.elsewhere("a"));
    assert!(!text(&output.stderr).contains("shared passes off"));
    assert_eq!(service.requests.load(Ordering::Acquire), 0);

    let output = command(&["login"]);
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    // The link and the code are printed apart, so the code must be typed.
    assert!(
        stderr.contains("Open https://reports.stoop.build/auth/device\n"),
        "{stderr}"
    );
    assert!(stderr.contains("enter the code BCDF-GHJK"), "{stderr}");
    let file = jobs.root.join(".config/stoop/login.json");
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap(),
        json!({"hosts":{"gitlab.example.com/group/app":"stoop_lt1_fresh"}})
    );
    assert_eq!(
        service.identity.lock().unwrap()[0].2["host"],
        "gitlab.example.com"
    );
    assert_eq!(
        service.identity.lock().unwrap()[0].2["repository"],
        "gitlab.example.com/group/app"
    );
    service.identity.lock().unwrap().clear();

    let output = run_elsewhere(jobs.elsewhere("a").env("STOOP_FULL", "1"));
    let stderr = text(&output.stderr);
    assert!(!stderr.contains("shared passes off"), "{stderr}");
    jobs.wait_for_relays_to_exit();
    assert_eq!(
        service.published_passes.lock().unwrap().len(),
        1,
        "{stderr}"
    );
    let (_, bearer, body) = service.identity.lock().unwrap()[0].clone();
    assert_eq!(bearer, "stoop_lt1_fresh");
    assert_eq!(body["repository"], "gitlab.example.com/group/app");

    // A project token for CI comes out alone, ready to pipe into a secret.
    let output = command(&["ci", "token", "--name", "jenkins"]);
    assert_eq!(
        text(&output.stdout),
        "stoop_pt1_new",
        "{}",
        text(&output.stderr)
    );
    assert!(text(&command(&["ci", "token", "list"]).stdout).contains("abc  2026"));
    assert_eq!(
        command(&["ci", "token", "revoke", "abc"]).status.code(),
        Some(0)
    );
    // A sign-out the service does not confirm keeps the token to try again,
    // though nothing signs in with it.
    service.revoked.store(true, Ordering::Release);
    assert_eq!(command(&["logout"]).status.code(), Some(1));
    let held = || serde_json::from_slice::<Value>(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(held(), json!({"hosts":{},"revoke":["stoop_lt1_fresh"]}));
    let asked = service.requests.load(Ordering::Acquire);
    run_elsewhere(&mut jobs.elsewhere("a"));
    assert_eq!(service.requests.load(Ordering::Acquire), asked);
    service.revoked.store(false, Ordering::Release);
    assert_eq!(command(&["logout"]).status.code(), Some(0));
    assert_eq!(held(), json!({"hosts":{}}));
    let calls = service.identity.lock().unwrap().clone();
    let of = |route: &str| calls.iter().find(|call| call.0 == route).unwrap().clone();
    assert_eq!(of("/v1/tokens").2["name"], "jenkins");
    assert_eq!(of("/v1/tokens/revoke").2["id"], "abc");
    assert_eq!(of("/v1/logout").1, "stoop_lt1_fresh");
}

/// A step token addressed to Bitbucket's workspace audience, the pass service and the
/// report service.
const BITBUCKET_TOKEN: &str = "e30.eyJhdWQiOlsiYXJpOmNsb3VkOmJpdGJ1Y2tldDo6d29ya3NwYWNlL3ciLCJodHRwczovL3Bhc3Nlcy5zdG9vcC5idWlsZCIsImh0dHBzOi8vcmVwb3J0cy5zdG9vcC5idWlsZC92MS9qb2JzIl19.signature";

#[test]
fn a_bitbucket_step_shares_with_its_token_and_sends_none_addressed_elsewhere() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let run = |step: &str, checkout: &str, token: &str, history: &str, script: &str| {
        let mut command = jobs.command(step, checkout);
        command
            .env_remove("GITLAB_CI")
            .env_remove("STOOP_PASS_TOKEN")
            .env("BITBUCKET_BUILD_NUMBER", "7")
            .env("BITBUCKET_STEP_UUID", format!("{{{step}}}"))
            .env("BITBUCKET_STEP_OIDC_TOKEN", token)
            .env(
                "BITBUCKET_REPO_UUID",
                "{66666666-6666-4666-8666-666666666666}",
            )
            .env("STOOP_HISTORY", history);
        if history == "private" {
            command.env("STOOP_HISTORY_COMMANDS", "1");
        }
        let output = command
            .args(["run", "--root", ".", "--", "sh", "-c", script])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stderr)
    };

    // `{"aud":"ari:cloud:bitbucket::workspace/w"}`: a step that named no Stoop audience.
    let elsewhere = "e30.eyJhdWQiOiJhcmk6Y2xvdWQ6Yml0YnVja2V0Ojp3b3Jrc3BhY2UvdyJ9.signature";
    let stderr = run("900", "a", elsewhere, "", "true");
    assert!(
        stderr.contains("add https://passes.stoop.build"),
        "{stderr}"
    );
    assert_eq!(service.requests.load(Ordering::Acquire), 0, "{stderr}");

    let stderr = run("901", "a", BITBUCKET_TOKEN, "", "cat input");
    assert!(!stderr.contains("shared passes off"), "{stderr}");
    assert!(!stderr.contains(BITBUCKET_TOKEN), "{stderr}");
    // A step that shares passes reports privately unless told otherwise.
    let modes = || {
        std::mem::take(&mut *service.job_reports.lock().unwrap())
            .into_iter()
            .map(|report| report["mode"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(modes(), ["private"], "{stderr}");
    assert!(stderr.contains("(STOOP_HISTORY=off stops it)"), "{stderr}");
    jobs.wait_for_relays_to_exit();
    assert_eq!(
        service.published_passes.lock().unwrap().len(),
        1,
        "{stderr}"
    );
    let stderr = run("903", "b", BITBUCKET_TOKEN, "private", "cat input");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
    let reports = std::mem::take(&mut *service.job_reports.lock().unwrap());
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert_eq!(report["v"], 2);
    assert_eq!(report["totals"]["skipped_shared"], 1);
    assert_eq!(report["comparison"]["matched"], 1);
    let command = &report["commands"][0];
    assert_eq!(command["decision"], "skip");
    assert_eq!(command["with_ms"], 0);
    assert_eq!(command["without_ms"], command["prior_ms"]);
    assert_eq!(command["without_ms"], report["comparison"]["without_ms"]);
    assert!(!report.to_string().contains(BITBUCKET_TOKEN));
    jobs.wait_for_relays_to_exit();
    let stderr = run("902", "b", BITBUCKET_TOKEN, "off", "cat input");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
    assert!(modes().is_empty(), "{stderr}");
}

#[test]
fn a_job_sharing_through_the_hosted_service_reports_privately_unless_told_otherwise() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let run = |job: &str, extra: &[(&str, &str)]| {
        let mut command = jobs.command(job, "a");
        command.env("STOOP_REPORT_TOKEN", "report.job.token");
        command.envs(extra.iter().copied());
        let output = command
            .args([
                "run",
                "--root",
                ".",
                "--",
                "sh",
                "-c",
                "cat input >/dev/null",
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        jobs.wait_for_relays_to_exit();
        text(&output.stderr)
    };
    let modes = || {
        std::mem::take(&mut *service.job_reports.lock().unwrap())
            .into_iter()
            .map(|report| report["mode"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };

    let stderr = run("600", &[]);
    assert_eq!(modes(), ["private"], "{stderr}");
    assert!(stderr.contains("(STOOP_HISTORY=off stops it)"), "{stderr}");
    assert!(!stderr.contains("report.job.token"), "{stderr}");
    run("601", &[("STOOP_HISTORY", "public")]);
    assert_eq!(modes(), ["public"]);
    run("602", &[("STOOP_HISTORY", "off")]);
    run("603", &[("STOOP_PASS_MODE", "off")]);
    let fork = [
        ("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "2"),
        ("STOOP_HISTORY", "private"),
    ];
    run("606", &fork);
    assert!(modes().is_empty());

    service.job_report_status.store(410, Ordering::Release);
    let stderr = run("604", &[]);
    assert_eq!(modes(), ["private"]);
    assert!(!stderr.contains("job history"), "{stderr}");

    service.session_status.store(403, Ordering::Release);
    run("605", &[]);
    assert!(modes().is_empty(), "a refused job reported");
}

#[test]
fn a_customer_relay_never_carries_a_hosted_step_or_its_token() {
    let service = FakeService::with_sealing(true);
    let customer = FakeService::with_sealing(false);
    let jobs = GitLabJobs::new(&service);
    let ok = |command: &mut Command| {
        let output = command.output().unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stderr)
    };
    let run = [
        "run",
        "--root",
        ".",
        "--",
        "sh",
        "-c",
        "cat input >/dev/null",
    ];

    // `{"aud":"https://passes.stoop.build"}`: the token the GitLab template mints.
    let hosted = "e30.eyJhdWQiOiJodHRwczovL3Bhc3Nlcy5zdG9vcC5idWlsZCJ9.signature";
    let stderr = ok(jobs
        .command("700", "a")
        .env("STOOP_PASS_URL", &customer.origin)
        .env("STOOP_PASS_TOKEN", hosted)
        .args(run));
    assert!(stderr.contains("is for the hosted service"), "{stderr}");
    assert_eq!(customer.requests.load(Ordering::Acquire), 0);
    jobs.wait_for_relays_to_exit();

    // Another step of one job pointed its own relay at a customer service.
    ok(jobs
        .command("701", "a")
        .args(["relay", "start", "--url", &customer.origin]));
    let used = customer.requests.load(Ordering::Acquire);
    // The other checkout, which holds no local recording to skip from.
    ok(jobs.command("701", "b").args(run));
    assert_eq!(service.published_passes.lock().unwrap().len(), 1);
    assert_eq!(customer.requests.load(Ordering::Acquire), used);
    ok(jobs.command("701", "a").args(["relay", "stop"]));
    jobs.wait_for_relays_to_exit();
}

#[test]
fn a_lost_action_relay_still_records_on_this_machine() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let run = || {
        let output = jobs
            .command("800", "a")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", jobs.root.join("gone.sock"))
            .env("STOOP_PASS_FINALIZER", "1")
            .args(["run", "--root", ".", "--", "sh", "-c"])
            .arg("cat input >/dev/null; printf ran")
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", text(&output.stderr));
        text(&output.stderr)
    };
    let first = run();
    assert!(first.contains("passes stay local"), "{first}");
    let second = run();
    assert!(second.contains("stoop: skip"), "{second}");
}

#[test]
fn a_run_shares_by_itself_and_a_later_job_skips_and_replays() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let script = "cat input >/dev/null; printf ran";
    let first = jobs.run("100", "a", script);
    assert!(first.status.success(), "{}", text(&first.stderr));
    assert_eq!(first.stdout, b"ran");
    // `stoop run` waited for its own publication.
    assert_eq!(
        service.published_passes.lock().unwrap().len(),
        1,
        "{}",
        text(&first.stderr)
    );
    jobs.wait_for_relays_to_exit();

    let second = jobs.run("101", "b", script);
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
    assert_eq!(second.stdout, b"ran", "{stderr}");
    assert_eq!(
        *service.sessions.lock().unwrap(),
        vec![json!({"custody":"customer"}); 2]
    );
    jobs.wait_for_relays_to_exit();
}

#[test]
fn a_public_project_shares_with_no_key_and_never_writes_the_one_it_gets() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let run = |job: &str, checkout: &str| {
        jobs.command(job, checkout)
            .env_remove("STOOP_SECRET_KEY")
            .args(["run", "--root", ".", "--", "sh", "-c"])
            .arg("cat input >/dev/null; printf ran")
            .output()
            .unwrap()
    };
    let first = run("400", "a");
    let stderr = text(&first.stderr);
    assert!(first.status.success(), "{stderr}");
    assert_eq!(
        service.published_passes.lock().unwrap().len(),
        1,
        "{stderr}"
    );
    jobs.wait_for_relays_to_exit();

    let second = run("401", "b");
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
    assert_eq!(second.stdout, b"ran", "{stderr}");
    assert_eq!(
        *service.sessions.lock().unwrap(),
        vec![json!({"custody":"none"}); 2]
    );
    jobs.wait_for_relays_to_exit();

    let key = service_held_key();
    let mut directories = vec![jobs.root.clone()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                directories.push(path);
            } else if let Ok(bytes) = fs::read(&path) {
                assert!(
                    !bytes.windows(key.len()).any(|w| w == key.as_bytes()),
                    "{}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn a_session_key_answers_for_signed_passes_as_a_project_key_does() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let recipient = |job: &str, key: Option<String>| {
        // A short path, so the test can connect to the socket itself on macOS too.
        let temp = PathBuf::from(format!("/tmp/stoop-rcpt-{}-{job}", std::process::id()));
        fs::create_dir(&temp).unwrap();
        let relay = |action: &str| {
            let mut command = jobs.command(job, "a");
            command
                .env("STOOP_JOB_TEMP", &temp)
                .env_remove("STOOP_SECRET_KEY")
                .args(["relay", action]);
            if let Some(key) = &key {
                command.env("STOOP_SECRET_KEY", key);
            }
            let output = command.output().unwrap();
            assert!(output.status.success(), "{}", text(&output.stderr));
        };
        relay("start");
        let mut stream = UnixStream::connect(temp.join("stoop/relay.sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let body = br#"{"op":"signed_recipient"}"#;
        stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(body).unwrap();
        let mut size = [0u8; 4];
        stream.read_exact(&mut size).unwrap();
        let mut response = vec![0; u32::from_be_bytes(size) as usize];
        stream.read_exact(&mut response).unwrap();
        drop(stream);
        relay("stop");
        fs::remove_dir_all(&temp).unwrap();
        serde_json::from_slice::<Value>(&response).unwrap()
    };
    // No secret: the session hands the relay the project's key.
    let held = recipient("900", None);
    assert_eq!(held["type"], "signed_recipient", "{held}");
    assert_eq!(held, recipient("901", Some(service_held_key())));
}

#[test]
fn a_private_project_with_no_key_records_locally_and_nothing_fails() {
    let service = FakeService::with_sealing(true);
    service.session_status.store(403, Ordering::Release);
    let jobs = GitLabJobs::new(&service);
    let keyless = |args: &[&str]| {
        jobs.command("500", "a")
            .env_remove("STOOP_SECRET_KEY")
            .args(args)
            .output()
            .unwrap()
    };
    let start = keyless(&["relay", "start"]);
    let stderr = text(&start.stderr);
    assert_eq!(start.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("needs a STOOP_SECRET_KEY secret"),
        "{stderr}"
    );
    for args in [&["relay", "flush"][..], &["relay", "stop"]] {
        let output = keyless(args);
        assert_eq!(output.status.code(), Some(0), "{}", text(&output.stderr));
    }

    let first = keyless(&[
        "run",
        "--root",
        ".",
        "--",
        "sh",
        "-c",
        "cat input >/dev/null",
    ]);
    let stderr = text(&first.stderr);
    assert_eq!(first.status.code(), Some(0), "{stderr}");
    assert!(
        stderr.contains("needs a STOOP_SECRET_KEY secret"),
        "{stderr}"
    );
    assert!(stderr.contains("stoop: recorded "), "{stderr}");
    let failed = keyless(&["run", "--root", ".", "--", "sh", "-c", "exit 3"]);
    assert_eq!(failed.status.code(), Some(3), "{}", text(&failed.stderr));
    assert!(service.published_passes.lock().unwrap().is_empty());
}

#[test]
fn a_refused_job_records_locally_and_keeps_the_exit_status() {
    let service = FakeService::with_sealing(true);
    service.session_status.store(404, Ordering::Release);
    let jobs = GitLabJobs::new(&service);
    let first = jobs.run("200", "a", "cat input >/dev/null");
    let stderr = text(&first.stderr);
    assert!(first.status.success(), "{stderr}");
    assert!(
        stderr.contains("shared passes off: this project is not admitted"),
        "{stderr}"
    );
    assert!(stderr.contains("stoop: recorded "), "{stderr}");

    let second = jobs.run("200", "a", "cat input >/dev/null");
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
    assert!(!stderr.contains("shared passes off"), "{stderr}");

    let failed = jobs.run("200", "a", "exit 3");
    assert_eq!(failed.status.code(), Some(3), "{}", text(&failed.stderr));
    // The refusal is remembered for the job.
    assert_eq!(service.sessions.lock().unwrap().len(), 1);
    assert_eq!(service.requests.load(Ordering::Acquire), 1);
}

#[test]
fn a_fork_job_makes_no_request() {
    let service = FakeService::with_sealing(true);
    let jobs = GitLabJobs::new(&service);
    let output = jobs
        .command("300", "a")
        .env("CI_MERGE_REQUEST_SOURCE_PROJECT_ID", "2")
        .args([
            "run",
            "--root",
            ".",
            "--",
            "sh",
            "-c",
            "cat input >/dev/null",
        ])
        .output()
        .unwrap();
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert!(stderr.contains("fork's code"), "{stderr}");
    assert!(stderr.contains("stoop: recorded "), "{stderr}");
    assert_eq!(service.requests.load(Ordering::Acquire), 0);
}

#[test]
fn recorded_pass_crosses_real_relay_and_rechecks_changed_input() {
    let service = FakeService::start();
    let fixture = Fixture::start(&service.origin);
    let a = fixture.root.join("a");
    let b = fixture.root.join("b");
    fs::create_dir(&a).unwrap();
    fs::create_dir(&b).unwrap();
    fs::write(a.join("input"), b"same bytes").unwrap();
    fs::write(b.join("input"), b"same bytes").unwrap();
    let first = fixture.run(&a);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(first.stdout, b"ran");
    assert!(String::from_utf8_lossy(&first.stderr).contains("stoop: recorded "));
    let flushed = fixture
        .cli()
        .args(["relay", "flush", "--deadline-ms", "10000"])
        .output()
        .unwrap();
    assert!(
        flushed.status.success(),
        "{}",
        String::from_utf8_lossy(&flushed.stderr)
    );
    assert!(String::from_utf8_lossy(&flushed.stdout).contains("published 1"));
    fixture.restart(&service.origin);
    let second = fixture.run(&b);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(String::from_utf8_lossy(&second.stderr).contains("stoop: skip"));
    assert!(second.stdout.is_empty());
    fs::write(b.join("input"), b"changed bytes").unwrap();
    let changed = fixture.run(&b);
    assert!(
        changed.status.success(),
        "{}",
        String::from_utf8_lossy(&changed.stderr)
    );
    assert_eq!(changed.stdout, b"ran");

    // No metrics OIDC token: one counter line and its matching work totals.
    let report = fixture
        .reporting_cli()
        .args(["report", "--quiet"])
        .output()
        .unwrap();
    assert!(report.status.success());
    let output = std::str::from_utf8(&report.stdout).unwrap();
    let mut lines = output.lines();
    let body: Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: metrics-v1 ")
            .unwrap(),
    )
    .unwrap();
    let mut timed: Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: metrics-v1-timed ")
            .unwrap(),
    )
    .unwrap();
    assert!(lines.next().is_none());
    assert_eq!(body["checks"], 3);
    assert_eq!(body["skipped"], 1);
    let full = timed["baseline_ms"].as_u64().unwrap();
    let work = timed["work_ms"].as_u64().unwrap();
    assert!(full >= work);
    timed.as_object_mut().unwrap().remove("baseline_ms");
    timed.as_object_mut().unwrap().remove("work_ms");
    assert_eq!(timed, body);
    assert!(!output.contains(&service.origin));
    assert!(!output.contains("input/"));
}

//! The Linux runner records real overlay proofs. The Actions API and relay
//! are fixtures. Refusal cases that need no recording run on any Unix host.
#![cfg(unix)]
#[cfg(target_os = "linux")]
#[path = "ci_plan_e2e/key_planner.rs"]
mod key_planner;
#[path = "ci_plan_e2e/managed_receipts.rs"]
mod managed_receipts;
mod support;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::Command,
    sync::{Arc, Mutex},
};
use support::ClearStoopEnv;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct ManagedFixture {
    envelopes: BTreeMap<String, Value>,
    second_envelope: Option<Value>,
    pr_envelope: Option<Value>,
    extra_producers: BTreeMap<String, Vec<Value>>,
    extra_candidates: BTreeMap<String, Vec<Value>>,
    reuses: BTreeMap<String, Vec<Value>>,
    recorded_checkouts: BTreeMap<String, Value>,
    blobs: BTreeMap<String, (String, u64)>,
    withheld_blob: Option<String>,
    scenario: String,
    pr_checkout: Option<Value>,
    batches: Vec<Vec<String>>,
    candidate_reads: usize,
    blob_reads: usize,
    proof_read: bool,
    uses: Vec<Value>,
    receipt_root: PathBuf,
    receipt_reads: Vec<Vec<Value>>,
    receipt_overrides: BTreeMap<String, Value>,
    key_environments: BTreeMap<String, Vec<String>>,
    key_queries: Vec<Value>,
    key_witness: Option<Value>,
    key_contests: Vec<Value>,
}

impl ManagedFixture {
    fn begin_plan(&mut self, scenario: &str) {
        self.scenario = scenario.to_owned();
        self.proof_read = false;
        self.candidate_reads = 0;
        self.blob_reads = 0;
        self.batches.clear();
        self.uses.clear();
        self.receipt_reads.clear();
    }

    fn page(&self, key: &str, index: usize) -> Value {
        let changed = self.proof_read;
        let scenario = match self.scenario.as_str() {
            "batch-expired" | "batch-older-at-refresh" => "missing-after-fetch",
            "batch-veto" => "contest-after-fetch",
            "batch-changed-content" => "changed-content-after-fetch",
            "batch-later-producer-removed" => "later-producer-removed",
            "batch-mixed" | "batch-stop-and-contest" if index == 0 => "contest-after-fetch",
            other => other,
        };
        let synthetic;
        let envelope = if scenario == "batch-no-logs"
            || (scenario.starts_with("receipts-") && self.envelopes.is_empty())
        {
            // Valid metadata alone must not authorize an omission.
            synthetic = json!({
                "signature":format!("s-{}", "1".repeat(64)),
                "proof_hash":"2".repeat(64),
                "pathset":{"id":format!("ps-{}", "3".repeat(64)), "blob_hash":"3".repeat(64)},
                "content":format!("c-{}", "4".repeat(64)),
            });
            Some(&synthetic)
        } else if self.pr_checkout.is_some() {
            self.pr_envelope.as_ref()
        } else {
            self.envelopes.get(key)
        };
        let candidate = envelope.and_then(|envelope| {
            if matches!(scenario, "force-miss" | "pr-record")
                || (changed && scenario == "missing-after-fetch")
            {
                return None;
            }
            let repeated = matches!(scenario, "repeated-producer" | "producer-removed")
                || (scenario == "later-producer-removed" && !changed);
            let primary = if repeated {
                self.second_envelope.as_ref().unwrap()
            } else {
                envelope
            };
            let mut origin = json!({"run_id":"10","run_attempt":1});
            if scenario == "wrong-origin" || repeated {
                origin["run_id"] = json!("11");
            } else if scenario == "reuse-current-original" {
                origin["run_id"] = json!("99");
            } else if scenario == "reuse-original-attempt-two" {
                origin["run_attempt"] = json!(2);
            }
            let contested = if scenario == "contested"
                || (changed && matches!(scenario, "contest-after-fetch" | "throttle-then-contest"))
            {
                json!({"run_id":"12","run_attempt":1})
            } else {
                Value::Null
            };
            let content = if scenario == "altered-content"
                || (changed && scenario == "changed-content-after-fetch")
            {
                json!(format!("c-{}", "a".repeat(64)))
            } else {
                envelope["content"].clone()
            };
            let proof_hash = if changed && scenario == "changed-proof-after-fetch" {
                json!("b".repeat(64))
            } else {
                primary["proof_hash"].clone()
            };
            let producers = if repeated && !(changed && scenario == "producer-removed") {
                json!([{"origin":{"run_id":"10","run_attempt":1},"proof_hash":envelope["proof_hash"]}])
            } else if let Some(producers) = self.extra_producers.get(key) {
                json!(producers)
            } else {
                json!([])
            };
            let mut candidate = json!({
                "signature": envelope["signature"],
                "proof_hash": proof_hash,
                "origin": origin,
                "contested_by": contested,
                "pathset": envelope["pathset"],
                "content": content,
                "producers": producers,
            });
            if let Some(reuses) = self.reuses.get(key) {
                let mut reuses = reuses.clone();
                match scenario {
                    "reuse-no-witness" => reuses.clear(),
                    "reuse-vanished-after-fetch" if changed => reuses.clear(),
                    "reuse-origin-after-fetch" if changed => reuses[0]["origin"]["run_id"] = json!("12"),
                    "reuse-checkout-after-fetch" if changed => reuses[0]["checkout"]["job_id"] = json!("22"),
                    "reuse-wrong-origin" => reuses[0]["origin"]["run_id"] = json!("12"),
                    "reuse-wrong-attempt" => reuses[0]["origin"]["run_attempt"] = json!(2),
                    "reuse-wrong-job" => reuses[0]["checkout"]["job_id"] = json!("22"),
                    "reuse-wrong-sha" => reuses[0]["checkout"]["sha"] = json!("b".repeat(40)),
                    "reuse-wrong-hash" => reuses[0]["proof_hash"] = json!("a".repeat(64)),
                    _ => {}
                }
                candidate["reuses"] = json!(reuses);
            }
            if let Some(checkout) = self.recorded_checkouts.get(key) {
                let mut checkout = checkout.clone();
                match scenario {
                    "reuse-no-recorded-checkout" => {}
                    "reuse-wrong-recorded-sha" => {
                        checkout["sha"] = json!("c".repeat(40));
                        candidate["recorded_checkout"] = checkout;
                    }
                    "reuse-malformed-recorded-job" => {
                        checkout["job_id"] = json!("0");
                        candidate["recorded_checkout"] = checkout;
                    }
                    "reuse-malformed-recorded-sha" => {
                        checkout["sha"] = json!("not-a-checkout");
                        candidate["recorded_checkout"] = checkout;
                    }
                    "reuse-recorded-after-fetch" if changed => {
                        checkout["sha"] = json!("c".repeat(40));
                        candidate["recorded_checkout"] = checkout;
                    }
                    _ => candidate["recorded_checkout"] = checkout,
                }
            }
            if let Some(checkout) = &self.pr_checkout {
                let mut checkout = checkout.clone();
                match scenario {
                    "pr-missing" => {}
                    "pr-wrong-job" => {
                        checkout["job_id"] = json!("21");
                        candidate["pr_checkout"] = checkout;
                    }
                    "pr-malformed" => {
                        checkout["sha"] = json!("NOT-A-SHA");
                        candidate["pr_checkout"] = checkout;
                    }
                    "pr-head-instead-of-checkout" => {
                        checkout["sha"] = json!("b".repeat(40));
                        candidate["pr_checkout"] = checkout;
                    }
                    "pr-removed-after-fetch" if changed => {}
                    "pr-changed-after-fetch" if changed => {
                        checkout["job_id"] = json!("21");
                        candidate["pr_checkout"] = checkout;
                    }
                    _ => candidate["pr_checkout"] = checkout,
                }
            }
            Some(candidate)
        });
        let mut candidates: Vec<_> = candidate.into_iter().collect();
        if let Some(extra) = self.extra_candidates.get(key) {
            candidates.extend(extra.iter().cloned());
            candidates.sort_by(|a, b| a["signature"].as_str().cmp(&b["signature"].as_str()));
        }
        json!({"candidates":candidates, "next_cursor":null})
    }

    fn batch(&mut self, queries: &[Value]) -> Option<Value> {
        if self.scenario.starts_with("key-plan") {
            self.key_queries.extend_from_slice(queries);
            if self.scenario == "key-plan-reject" {
                return Some(
                    json!({"type":"error","code":"invalid","message":"environment unsupported"}),
                );
            }
            let results: Vec<_> = queries
                .iter()
                .map(|q| {
                    let environment = q["environment"].as_str().expect("environment query");
                    assert!(
                        environment.starts_with("je-") && environment.len() == 67,
                        "{q}"
                    );
                    let key = q["key"].as_str().unwrap();
                    let matches = self
                        .key_environments
                        .get(key)
                        .is_some_and(|ids| ids.iter().any(|id| id == environment));
                    let mut page = if matches {
                        self.page(key, 0)
                    } else {
                        json!({"candidates":[],"next_cursor":null})
                    };
                    if let Some(candidate) = page["candidates"]
                        .as_array_mut()
                        .and_then(|rows| rows.first_mut())
                    {
                        candidate["witness"] = self.key_witness.clone().unwrap_or(Value::Null);
                        candidate.as_object_mut().unwrap().remove("producers");
                        candidate.as_object_mut().unwrap().remove("reuses");
                        if self.scenario == "key-plan-contested"
                            || (self.scenario == "key-plan-sibling-live"
                                && self.key_contests.iter().any(|c| {
                                    c["key"] == q["key"] && c["signature"] == candidate["signature"]
                                }))
                            || (self.scenario == "key-plan-contest-refresh" && self.proof_read)
                        {
                            candidate["contested_by"] = json!({"run_id":"12","run_attempt":1});
                        }
                    }
                    if self.scenario == "key-plan-sibling" {
                        if let Some(rows) = page["candidates"].as_array_mut() {
                            if let Some(valid) = rows.first() {
                                let mut sibling = valid.clone();
                                sibling["signature"] = json!(format!("s-{}", "0".repeat(64)));
                                sibling["contested_by"] = json!({"run_id":"12","run_attempt":1});
                                rows.insert(0, sibling);
                            }
                        }
                    }
                    if self.scenario == "key-plan-sibling-live" {
                        if let Some(rows) = page["candidates"].as_array_mut() {
                            if let Some(valid) = rows.first() {
                                let mut sibling = valid.clone();
                                sibling["signature"] = json!(format!("s-{}", "1".repeat(64)));
                                sibling["contested_by"] = if self.key_contests.iter().any(|c| {
                                    c["key"] == q["key"] && c["signature"] == sibling["signature"]
                                }) {
                                    json!({"run_id":"12","run_attempt":1})
                                } else {
                                    Value::Null
                                };
                                let mut different = valid.clone();
                                different["signature"] = json!(format!("s-{}", "2".repeat(64)));
                                different["content"] = json!(format!("c-{}", "3".repeat(64)));
                                different["contested_by"] = Value::Null;
                                rows.push(sibling);
                                rows.push(different);
                            }
                        }
                    }
                    if let Some(rows) = page["candidates"].as_array_mut() {
                        if let Some(cursor) = q["cursor"].as_str() {
                            rows.retain(|row| {
                                row["signature"]
                                    .as_str()
                                    .is_some_and(|signature| signature > cursor)
                            });
                        }
                        rows.sort_by(|a, b| a["signature"].as_str().cmp(&b["signature"].as_str()));
                    }
                    json!({"key":q["key"],"cursor":q["cursor"],"page":page})
                })
                .collect();
            return Some(json!({"type":"batch_candidates","results":results}));
        }
        self.batches.push(
            queries
                .iter()
                .map(|q| q["key"].as_str().unwrap().to_owned())
                .collect(),
        );
        // The turns fixture has two discovery batches. Blob reads already
        // happen between them, so proof_read alone cannot identify refresh.
        if matches!(
            (self.scenario.as_str(), self.batches.len()),
            ("batch-throttle", _)
                | ("batch-stop-discovery" | "batch-stop-and-contest", 2)
                | ("batch-refresh-once" | "batch-refresh-twice", 3)
                | ("batch-refresh-twice", 4)
        ) {
            return Some(json!({
                "type":"error", "code":"rate_limited", "message":"rate limit exceeded"
            }));
        }
        match (self.scenario.as_str(), self.proof_read) {
            ("service-unsupported" | "service-denied", _) | ("batch-older-at-refresh", true) => {
                return Some(json!({
                    "type":"error", "code":"unsupported",
                    "message":"pass service does not support batch lookups"
                }));
            }
            ("batch-eof-after-fetch", true) => return None,
            ("batch-admission" | "batch-admission-eof", _) if self.batches.len() == 1 => {
                return Some(json!({
                    "type":"error", "code":"admission_limited", "message":"admission refused"
                }));
            }
            ("batch-admission-eof", _) => return None,
            ("batch-unavailable", _) => {
                return Some(json!({
                    "type":"error", "code":"unavailable", "message":"fixture unavailable"
                }));
            }
            // A relay from before batch support closes on an unknown op.
            (scenario, _)
                if !scenario.starts_with("batch") && !scenario.starts_with("receipts-") =>
            {
                return None;
            }
            _ => {}
        }
        let mut results: Vec<_> = queries
            .iter()
            .enumerate()
            .map(|(index, query)| {
                let mut result = json!({"key":query["key"], "cursor":query["cursor"]});
                if self.scenario == "batch-paged" {
                    // Expired entries can leave an empty page with a cursor.
                    let cursor = format!("s-{index:064x}");
                    result["page"] = if query["cursor"].is_null() {
                        json!({"candidates":[], "next_cursor":cursor})
                    } else {
                        assert_eq!(query["cursor"], cursor);
                        self.page(query["key"].as_str().unwrap(), index)
                    };
                    return result;
                }
                assert_eq!(query.get("cursor"), Some(&Value::Null));
                if self.scenario == "batch-mixed" && !self.proof_read && index == 0 {
                    result["refusal"] = json!("unavailable");
                } else {
                    result["page"] = self.page(query["key"].as_str().unwrap(), index);
                    if self.scenario == "batch-deferred" && index == 2 {
                        let cursor = result["page"]["candidates"][0]["signature"].clone();
                        result["page"]["next_cursor"] = cursor;
                    }
                }
                result
            })
            .collect();
        if self.scenario == "batch-partial" {
            results.pop();
        }
        if self.scenario == "batch-bad-echo"
            || (self.scenario == "batch-bad-refresh" && self.proof_read)
        {
            results[0]["key"] = json!("wrong-key");
        }
        Some(json!({"type":"batch_candidates", "results":results}))
    }
}

// The timing line has seven whole-number fields and nothing else. Overlap
// belongs to one category only, so the spans still fit inside the window.
fn plan_timing(stderr: &str, scenario: &str) -> Option<Value> {
    let mut lines = stderr
        .lines()
        .filter_map(|line| line.strip_prefix("stoop: ci-plan-timing-v1 "));
    let line = lines.next()?;
    assert!(lines.next().is_none(), "{scenario}: two timing lines");
    let timing: Value = serde_json::from_str(line).unwrap_or_else(|_| panic!("{scenario}: {line}"));
    let fields = [
        "window_ms",
        "discovery_ms",
        "revalidation_ms",
        "blob_gets",
        "blob_ms",
        "github_calls",
        "github_ms",
    ];
    let object = timing.as_object().unwrap();
    assert_eq!(object.len(), fields.len(), "{scenario}: {line}");
    let [window, discovery, revalidation, blob_gets, blob_ms, github_calls, github_ms] = fields
        .map(|field| {
            object
                .get(field)
                .and_then(Value::as_u64)
                .unwrap_or_else(|| panic!("{scenario}: {field} in {line}"))
        });
    assert!(
        discovery + revalidation + blob_ms + github_ms <= window,
        "{scenario}: {line}"
    );
    // The rate limit and the history listing come before any decision.
    assert!(github_calls >= 2, "{scenario}: {line}");
    // Without a download there is no download time.
    assert!(blob_gets > 0 || blob_ms == 0, "{scenario}: {line}");
    Some(timing)
}

fn plan_reach(stderr: &str, report: &Value) -> Option<Value> {
    let mut lines = stderr
        .lines()
        .filter_map(|s| s.strip_prefix("stoop: ci-plan-reach-v1 "));
    let line = lines.next()?;
    assert!(lines.next().is_none());
    let reach: Value = serde_json::from_str(line).unwrap();
    fn count(row: &Value, key: &str) -> u64 {
        row[key]
            .as_u64()
            .unwrap_or_else(|| panic!("{key} in {row}"))
    }
    fn total(row: &Value, fields: &[&str]) -> u64 {
        fields.iter().map(|key| count(row, key)).sum()
    }
    fn counts_only(row: &Value) -> bool {
        row.is_u64() || row.as_object().is_some_and(|o| o.values().all(counts_only))
    }
    assert!(counts_only(&reach), "{line}");
    for row in [&reach["legs"], &reach["commands"]] {
        let reached = total(
            row,
            &["refused_local", "refused_index", "refused_proof", "proven"],
        );
        let stopped = total(&row["unreached"], &["wall", "github_requests", "service"]);
        assert_eq!(count(row, "reached"), reached);
        assert_eq!(count(row, "eligible"), reached + stopped);
    }
    let first = &reach["first_pass"];
    let second = &reach["second_pass"];
    assert_eq!(
        count(first, "legs"),
        count(&reach["legs"], "reached") + count(second, "unreached")
    );
    let commands = &reach["commands"];
    assert!((count(commands, "reached")..=count(commands, "eligible"))
        .contains(&count(first, "commands")));
    assert!(count(second, "legs") <= count(&reach["legs"], "eligible"));
    assert!(count(second, "unreached") <= count(second, "legs"));
    assert!(
        count(second, "unreached")
            <= total(
                &reach["legs"]["unreached"],
                &["wall", "github_requests", "service"]
            )
    );
    let github = &reach["github"];
    assert_eq!(
        count(github, "used"),
        total(github, &["history", "sources", "logs", "log_retries"])
    );
    assert!(count(github, "used") <= count(github, "cap"));
    if let Some(receipts) = reach.get("receipts") {
        assert_eq!(
            count(receipts, "jobs"),
            total(receipts, &["found", "absent", "unreadable"])
        );
        assert_eq!(count(github, "logs"), 0);
        assert_eq!(count(github, "log_retries"), 0);
        assert_eq!(count(github, "logs_unused"), 0);
    }
    let keys = &reach["keys"];
    assert_eq!(
        count(keys, "listed"),
        total(keys, &["complete", "refused", "incomplete"])
    );
    let review = &reach["revalidation"];
    assert_eq!(
        count(&reach["legs"], "proven"),
        total(review, &["kept", "vetoed", "stopped"])
    );
    let omitted = report["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|job| job["legs"].as_array().unwrap())
        .filter(|leg| leg["decision"] == "skip")
        .count();
    assert_eq!(count(review, "kept"), omitted as u64);
    Some(reach)
}

fn use_request(envelope: &Value) -> Value {
    json!({
        "op": "use",
        "key": envelope["key"],
        "signature": envelope["signature"],
        "proof_hash": envelope["proof_hash"],
    })
}

fn managed_relay(
    socket: &std::path::Path,
) -> (Arc<Mutex<ManagedFixture>>, std::thread::JoinHandle<()>) {
    let listener = UnixListener::bind(socket).unwrap();
    let state = Arc::new(Mutex::new(ManagedFixture {
        receipt_root: socket.parent().unwrap().to_owned(),
        ..ManagedFixture::default()
    }));
    let worker_state = state.clone();
    let worker = std::thread::spawn(move || {
        let reply = |mut stream: UnixStream, response: &Value| {
            let body = serde_json::to_vec(response).unwrap();
            stream.write_all(&(body.len() as u32).to_be_bytes())?;
            stream.write_all(&body)
        };
        let mut held_blob = None::<(UnixStream, Value)>;
        for connection in listener.incoming() {
            let mut stream = connection.unwrap();
            let mut size = [0; 4];
            if stream.read_exact(&mut size).is_err() {
                break;
            }
            let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
            stream.read_exact(&mut bytes).unwrap();
            let request: Value = serde_json::from_slice(&bytes).unwrap();
            let mut state = worker_state.lock().unwrap();
            let op = request["op"].as_str().unwrap();
            if op == "candidates" {
                state.candidate_reads += 1;
            }
            if op == "blob_get" {
                state.blob_reads += 1;
            }
            let response = match op {
                "candidates" if state.scenario == "service-denied" => {
                    json!({"type":"error", "code":"unavailable", "message":"access denied"})
                }
                "candidates"
                    if matches!(
                        (state.scenario.as_str(), state.candidate_reads),
                        ("throttle-once", 1)
                            | ("throttle-twice", 1 | 2)
                            | ("throttle-once-after-fetch" | "throttle-then-contest", 2)
                            | ("throttle-twice-after-fetch", 2 | 3)
                    ) =>
                {
                    json!({"type":"error", "code":"rate_limited", "message":"rate limit exceeded"})
                }
                "candidates" => {
                    let mut page = state.page(request["key"].as_str().unwrap(), 0);
                    page["type"] = json!("candidates");
                    page
                }
                "batch_candidates" => match state.batch(request["queries"].as_array().unwrap()) {
                    Some(reply) => reply,
                    None => continue,
                },
                "receipts" => {
                    let jobs = request["jobs"].as_array().unwrap().clone();
                    state.receipt_reads.push(jobs.clone());
                    if state.scenario == "receipts-unsupported" {
                        json!({"type":"error","code":"unsupported","message":"receipt reads unsupported"})
                    } else if state.scenario == "receipts-rate-limited" {
                        json!({"type":"error","code":"rate_limited","message":"receipt reads rate limited"})
                    } else if state.scenario == "receipts-slow" {
                        if let Some(ms) = request["deadline_ms"].as_u64() {
                            drop(state);
                            std::thread::sleep(std::time::Duration::from_millis(ms));
                            continue;
                        }
                        json!({"type":"error","code":"unavailable","message":"missing deadline"})
                    } else {
                        let mut results: Vec<_> = jobs
                            .into_iter()
                            .map(|id| {
                                let job_id = id["job_id"].as_str().unwrap();
                                let receipt = if state.scenario == "receipts-unreadable" {
                                    json!({"status":"unreadable"})
                                } else {
                                    state.receipt_overrides.get(job_id).cloned().unwrap_or_else(
                                        || {
                                            managed_receipts::from_recorded_stderr(
                                                &state.receipt_root,
                                                &id,
                                            )
                                        },
                                    )
                                };
                                json!({"id":id,"state":receipt})
                            })
                            .collect();
                        if state.scenario == "receipts-partial" {
                            results.pop();
                        } else if state.scenario == "receipts-bad-echo" && !results.is_empty() {
                            results[0]["id"]["job_id"] = json!("999999");
                        }
                        json!({"type":"receipts","results":results})
                    }
                }
                "pathsets" => json!({"type":"pathsets", "pathsets":[], "next_cursor":null}),
                "find" if state.scenario == "runtime-replay" => {
                    let page = state.page(request["key"].as_str().unwrap(), 0);
                    json!({"type":"found", "passes":page["candidates"]})
                }
                "find" => json!({"type":"found", "passes":[]}),
                "blob_put" => {
                    assert_eq!(request["offset"], 0);
                    state.blobs.insert(
                        request["hash"].as_str().unwrap().to_owned(),
                        (
                            request["data"].as_str().unwrap().to_owned(),
                            request["total"].as_u64().unwrap(),
                        ),
                    );
                    json!({"type":"ok"})
                }
                "blob_get"
                    if state.scenario == "batch-no-logs"
                        || state
                            .withheld_blob
                            .as_ref()
                            .is_some_and(|hash| request["hash"] == *hash) =>
                {
                    json!({"type":"error","code":"unavailable","message":"missing"})
                }
                "blob_get" => {
                    assert_eq!(request["offset"], 0);
                    state.proof_read = true;
                    let (data, total) = &state.blobs[request["hash"].as_str().unwrap()];
                    let data = if state.scenario == "tampered-blob" {
                        format!(
                            "{}{}",
                            if data.starts_with('A') { "B" } else { "A" },
                            &data[1..]
                        )
                    } else {
                        data.clone()
                    };
                    json!({"type":"blob", "hash":request["hash"], "offset":0, "total":total, "data":data})
                }
                "publish" => {
                    if let (Some(key), Some(environment)) = (
                        request["envelope"]["key"].as_str(),
                        request["envelope"]["environment"].as_str(),
                    ) {
                        state
                            .key_environments
                            .entry(key.to_owned())
                            .or_default()
                            .push(environment.to_owned());
                    }
                    if state.scenario == "force-miss" {
                        state.second_envelope = Some(request["envelope"].clone());
                    } else if state.scenario == "pr-record" {
                        state.pr_envelope = Some(request["envelope"].clone());
                    } else {
                        let envelope = &request["envelope"];
                        let key = envelope["key"].as_str().unwrap().to_owned();
                        state.envelopes.insert(key, envelope.clone());
                    }
                    json!({"type":"queued", "instance_id":"0123456789abcdef0123456789abcdef"})
                }
                "contradict" if state.scenario == "key-plan-sibling-live" => {
                    state.key_contests.push(request);
                    json!({"type":"ok"})
                }
                "use" => {
                    let replay = request["replay"] == true;
                    if let (Some(key), Some(environment)) =
                        (request["key"].as_str(), request["environment"].as_str())
                    {
                        state
                            .key_environments
                            .entry(key.to_owned())
                            .or_default()
                            .push(environment.to_owned());
                    }
                    state.uses.push(request);
                    if state.scenario == "use-unavailable" {
                        json!({"type":"error", "code":"unavailable", "message":"usage refused by fixture"})
                    } else if replay {
                        json!({"type":"replay_queued", "instance_id":"0123456789abcdef0123456789abcdef"})
                    } else {
                        json!({"type":"ok"})
                    }
                }
                _ => json!({"type":"error", "code":"unavailable", "message":"fixture unsupported"}),
            };
            let overlap = state.scenario == "batch-overlap" && response["type"] == "blob";
            drop(state);
            if overlap {
                // Hold the first reply until both distinct requests arrive,
                // then answer in reverse. The client's per-call deadline
                // bounds a serial planner, independently of the plan budget.
                let Some((first, saved)) = held_blob.take() else {
                    held_blob = Some((stream, response));
                    continue;
                };
                assert_ne!(saved["hash"], response["hash"]);
                reply(stream, &response).unwrap();
                reply(first, &saved).expect("first blob read expired before its sibling arrived");
            } else {
                reply(stream, &response).unwrap();
            }
        }
    });
    (state, worker)
}

#[cfg(target_os = "linux")]
#[test]
fn recorded_evidence_and_inputs_are_both_required_before_skipping_a_runner() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("stoop-plan-actions-{}", std::process::id())));
    let root = dir.0.join("checkout");
    let store = dir.0.join("store");
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&root)
            .env_clear()
            .env("HOME", &dir.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example/project",
    ]);
    let path = ".github/workflows/check.yml";
    // Read tracked bytes through a supported check, not a shell redirection.
    let script = "make test -rR -f input\n";
    let first = "test:\n\t@printf 'checked\\n'\n";
    let runner = if cfg!(target_arch = "aarch64") {
        "ubuntu-24.04-arm"
    } else {
        "ubuntu-24.04"
    };
    fs::write(root.join(path), format!("name: Check\non: push\njobs:\n  test:\n    runs-on: {runner}\n    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n      - name: Check input\n        run: |\n          {script}")).unwrap();
    fs::write(root.join("input"), first).unwrap();
    fs::write(dir.0.join("script"), script).unwrap();
    fs::write(dir.0.join("event"), "{}").unwrap();
    let stoop = || {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&root)
            .env("HOME", &dir.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("PATH", format!("{}:/usr/bin:/bin", dir.0.display()))
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_EVENT_PATH", dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{path}@refs/heads/feature"),
            );
        c
    };
    let setup = stoop()
        .args([
            "ci",
            "setup",
            "--write",
            "--format",
            "json",
            "--action-ref",
            "v0",
        ])
        .output()
        .unwrap();
    assert!(
        setup.status.success(),
        "{}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let commit = || {
        git(&["add", "."]);
        git(&["commit", "-qm", "fixture"]);
        git(&["rev-parse", "HEAD"])
    };
    let old = commit();
    let managed_socket = dir.0.join("managed.sock");
    let (managed_state, managed_worker) = managed_relay(&managed_socket);
    let record = stoop()
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &managed_socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "10")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &old)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    let stderr = String::from_utf8(record.stderr).unwrap();
    let receipt = stderr
        .lines()
        .find(|s| s.starts_with("stoop: ci-pass-v1 "))
        .unwrap_or_else(|| panic!("{stderr}"));
    assert_eq!(record.stdout, b"checked\n");
    let key = receipt.split_ascii_whitespace().nth(4).unwrap();
    managed_state.lock().unwrap().scenario = "force-miss".into();
    let second = stoop()
        .env("STOOP_STORE", dir.0.join("second-producer-store"))
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &managed_socket)
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "11")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &old)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    {
        let state = managed_state.lock().unwrap();
        let first = &state.envelopes[key];
        let second = state
            .second_envelope
            .as_ref()
            .expect("second published pass");
        assert_eq!(first["signature"], second["signature"]);
        assert_ne!(first["proof_hash"], second["proof_hash"]);
        assert_eq!(first["pathset"], second["pathset"]);
        assert_eq!(first["content"], second["content"]);
    }
    managed_state.lock().unwrap().scenario = "pr-record".into();
    let pr_record = stoop()
        .env("STOOP_STORE", dir.0.join("pr-producer-store"))
        .env("STOOP_PASS_SEALED", "1")
        .env("STOOP_PASS_MODE", "on")
        .env("STOOP_PASS", &managed_socket)
        .env("GITHUB_EVENT_NAME", "pull_request")
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "10")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &old)
        .env("GITHUB_WORKFLOW_SHA", &old)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(
        pr_record.status.success(),
        "{}",
        String::from_utf8_lossy(&pr_record.stderr)
    );
    assert_eq!(pr_record.stdout, b"checked\n");
    let pr_stderr = String::from_utf8(pr_record.stderr).unwrap();
    let pr_receipt = pr_stderr
        .lines()
        .find(|line| line.starts_with("stoop: ci-pass-v1 "))
        .unwrap_or_else(|| panic!("{pr_stderr}"));
    assert!(managed_state.lock().unwrap().pr_envelope.is_some());

    let inventory: Value = serde_json::from_slice(&setup.stdout).unwrap();
    assert_eq!(inventory[0]["repository"], "example/project");
    assert_eq!(inventory[0]["jobs"][0]["legs"][0]["commands"][0], key);
    let log = dir.0.join("log");
    let recorded =
        format!("2026-01-01T00:00:00.000Z checked\n2026-01-01T00:00:00.001Z {receipt}\n");
    fs::write(&log, &recorded).unwrap();
    let now = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .unwrap();
    let run = json!({"id":10,"path":path,"workflow_id":5,"head_sha":old,"run_attempt":1,"status":"completed","conclusion":"failure","event":"push","created_at":String::from_utf8(now.stdout).unwrap().trim(),"repository":{"id":1},"head_repository":{"id":1}});
    for (name, data) in [
        ("repo", json!({"id":1,"full_name":"example/project"})),
        (
            "current",
            json!({"id":99,"workflow_id":5,"path":path,"repository":{"id":1}}),
        ),
        ("workflow", json!({"id":5,"path":path})),
        ("run", run.clone()),
        ("runs", json!({"total_count":1,"workflow_runs":[run]})),
        (
            "jobs",
            json!({"total_count":3,"jobs":[
                {"id":20,"run_id":10,"run_attempt":1,"name":"test","status":"completed","conclusion":"success","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]},
                {"id":22,"run_id":10,"run_attempt":1,"name":"matrix.leg.name","status":"completed","conclusion":"cancelled","steps":[]},
                {"id":23,"run_id":10,"run_attempt":1,"name":"matrix.leg.name","status":"completed","conclusion":"cancelled","steps":[]}
            ]}),
        ),
    ] {
        fs::write(dir.0.join(name), data.to_string()).unwrap();
    }
    let gh = dir.0.join("gh");
    fs::write(
        &gh,
        r#"#!/bin/sh
printf '%s\n' "$*" >> "$HOME/gh-calls"
if [ "$1" = --version ]; then
  [ -f "$HOME/old-gh" ] || exit 1
  printf 'gh version 2.96.0\n'
  exit 0
fi
case "$6" in
  /rate_limit) if [ -f "$HOME/zero-rate-limit" ]; then printf '{"resources":{"core":{"limit":5000,"remaining":0}}}\n'; else printf '{"resources":{"core":{"limit":5000,"remaining":5000}}}\n'; fi; exit 0;;
  */actions/jobs/20/logs) [ -z "$STOOP_TEST_MANAGED" ] || exit 97; if [ -f "$HOME/old-gh" ]; then [ -z "$7" ] || exit 2; else [ "$7" = --allow-escape-sequences ] || exit 2; fi; name=log;;
  */actions/jobs/21/logs) [ -z "$STOOP_TEST_MANAGED" ] || exit 97; if [ -f "$HOME/old-gh" ]; then [ -z "$7" ] || exit 2; else [ "$7" = --allow-escape-sequences ] || exit 2; fi; name=log11;;
  */actions/jobs/140/logs) [ -z "$STOOP_TEST_MANAGED" ] || exit 97; if [ -f "$HOME/hint-503" ]; then printf '{"message":"Service Unavailable","status":"503"}\n'; exit 1; fi; name=log140;;
  */actions/jobs/1[34][0-9]/logs) [ -z "$STOOP_TEST_MANAGED" ] || exit 97; if [ -f "$HOME/old-gh" ]; then [ -z "$7" ] || exit 2; else [ "$7" = --allow-escape-sequences ] || exit 2; fi; id=${6##*/jobs/}; name=log${id%/*};;
  */actions/runs/3[0-9]/attempts/1/jobs\?*) id=${6##*/runs/}; name=jobs${id%%/*};;
  */actions/runs/3[0-9]) name=run${6##*/};;
  */actions/runs/11/attempts/1/jobs\?*) if [ -f "$HOME/jobs11-attempt1" ]; then name=jobs11-attempt1; else name=jobs11; fi;;
  */actions/runs/11/attempts/[12]/jobs\?*) name=jobs11;;
  */actions/runs/10/attempts/1/jobs\?*) if [ -f "$HOME/jobs10-attempt1" ]; then name=jobs10-attempt1; else name=jobs; fi;;
  */actions/runs/10/attempts/[12]/jobs\?*) name=jobs;;
  */actions/workflows/5/runs\?*) name=runs;;
  */actions/workflows/5) name=workflow;;
  */actions/runs/99) name=current;;
  */actions/runs/11) name=run11;;
  */actions/runs/10) name=run;;
  /repos/example/project) name=repo;;
  *) exit 1;;
esac
if [ ! -f "$HOME/$name" ]; then printf '{"message":"Not Found","status":"404"}\n'; exit 1; fi
exec cat "$HOME/$name"
"#,
    )
    .unwrap();
    fs::set_permissions(gh, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.0.join("peer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let worker = std::thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = connection.unwrap();
            let mut size = [0; 4];
            if connection.read_exact(&mut size).is_err() {
                break;
            }
            let mut data = vec![0; u32::from_be_bytes(size) as usize];
            connection.read_exact(&mut data).unwrap();
            let request: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(request["op"], "pass-find");
            assert_eq!(request["source"]["run_id"], 10);
            assert_eq!(
                request["source"]["arch"],
                if cfg!(target_arch = "aarch64") {
                    "ARM64"
                } else {
                    "X64"
                }
            );
            let response = br#"{"status":"miss"}"#;
            connection
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            connection.write_all(response).unwrap();
        }
    });
    let plan = |sha: &str, stale_shadow: bool| {
        let output_file = dir.0.join("outputs");
        let summary_file = dir.0.join("summary");
        fs::write(&output_file, "").unwrap();
        fs::write(&summary_file, "").unwrap();
        let mut cmd = stoop();
        cmd.env(
            "GITHUB_EVENT_NAME",
            if dir.0.join("merge-group").exists() {
                "merge_group"
            } else {
                "push"
            },
        )
        .env("GITHUB_JOB", "stoop-plan")
        .env("GITHUB_RUN_ID", "99")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", sha)
        .env("GITHUB_WORKFLOW_SHA", sha)
        .env("GITHUB_OUTPUT", &output_file)
        .env("GITHUB_STEP_SUMMARY", &summary_file)
        .env("STOOP_PEER_RELAY", "1")
        .env("STOOP_OUTPUTS_RELAY", &socket)
        .args(["plan", "--ci", "--format", "github"]);
        if stale_shadow {
            cmd.env("STOOP_SHADOW", "1");
        }
        let output = cmd.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let contents = fs::read_to_string(output_file).unwrap();
        let report = contents
            .lines()
            .find_map(|line| line.strip_prefix("report="))
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("stoop: ci-plan-v1 "));
        assert!(!stderr.contains("stoop: ci-plan-candidates-v1 "));
        // A plan on the peer relay never reads candidates or downloads a blob.
        // A line of zeros would claim those cost nothing.
        assert!(!stderr.contains("stoop: ci-plan-timing-v1 "));
        assert!(!stderr.contains("stoop: ci-plan-reach-v1 "));
        serde_json::from_str::<Value>(report).unwrap()
    };
    fs::write(root.join("unrelated"), "unchanged work on another revision").unwrap();
    let mut next = commit();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let proved = plan(&next, false);
    assert_eq!(proved["skip"], ",test,", "{proved}");
    assert!(fs::read_to_string(dir.0.join("gh-calls"))
        .unwrap()
        .contains("/actions/jobs/20/logs"));
    assert_eq!(
        proved["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );

    assert!(managed_state.lock().unwrap().uses.is_empty());
    let managed_command = |scenario: &str, sha: &str| {
        managed_state.lock().unwrap().begin_plan(scenario);
        fs::write(dir.0.join("gh-calls"), "").unwrap();
        let output_file = dir.0.join("managed-result");
        let summary_file = dir.0.join("managed-summary");
        fs::write(&output_file, "").unwrap();
        fs::write(&summary_file, "").unwrap();
        let fresh = dir.0.join(format!("managed-store-{scenario}"));
        let mut cmd = stoop();
        cmd.env("STOOP_STORE", &fresh)
            .env(
                "GITHUB_EVENT_NAME",
                if dir.0.join("merge-group").exists() {
                    "merge_group"
                } else {
                    "push"
                },
            )
            .env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("GITHUB_OUTPUT", &output_file)
            .env("GITHUB_STEP_SUMMARY", &summary_file)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &socket)
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &managed_socket)
            .env("STOOP_TEST_MANAGED", "1")
            .args(["plan", "--ci"]);
        cmd
    };
    let last_timing = std::cell::RefCell::new(None::<Value>);
    let managed_plan = |scenario: &str, sha: &str| {
        let result = managed_command(scenario, sha)
            .args(["--format", "github"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!String::from_utf8_lossy(&result.stderr).contains("usage refused by fixture"));
        let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
        assert!(!calls.contains("/logs"), "{scenario}: {calls}");
        let contents = fs::read_to_string(dir.0.join("managed-result")).unwrap();
        let report = contents
            .lines()
            .find_map(|line| line.strip_prefix("report="))
            .unwrap();
        let report: Value = serde_json::from_str(report).unwrap();
        let stderr = String::from_utf8_lossy(&result.stderr);
        let mut counts = stderr
            .lines()
            .filter_map(|line| line.strip_prefix("stoop: ci-plan-candidates-v1 "))
            .map(|line| serde_json::from_str::<Value>(line).unwrap());
        assert_eq!(
            counts.next().as_ref(),
            report.get("pass_lookup"),
            "{scenario}"
        );
        assert!(counts.next().is_none(), "{scenario}");
        // The timing line is printed with the candidate counts or not at all.
        let timed = plan_timing(&stderr, scenario);
        assert_eq!(
            timed.is_some(),
            report.get("pass_lookup").is_some(),
            "{scenario}"
        );
        *last_timing.borrow_mut() = timed.clone();
        let reach = plan_reach(&stderr, &report);
        assert!(reach.is_some(), "{scenario}: {stderr}");
        if scenario == "pr-limited" {
            let reach = reach.unwrap();
            assert_eq!(reach["commands"]["unreached"]["github_requests"], 1);
            assert_eq!(reach["github"]["cap"], 0);
            assert!(managed_state.lock().unwrap().receipt_reads.is_empty());
        }
        let state = managed_state.lock().unwrap();
        if let Some(timed) = &timed {
            // A proof blob is downloaded exactly when the relay served one.
            assert_eq!(
                timed["blob_gets"].as_u64().unwrap() > 0,
                state.proof_read,
                "{scenario}"
            );
        }
        if report["skip"] == ",test," {
            // The log always selects run 10, even when run 11 is the winner
            // or its receipt was also fetched to rule out a later conflict.
            let selected = if state.pr_checkout.is_some() {
                state.pr_envelope.as_ref().unwrap()
            } else {
                &state.envelopes[key]
            };
            assert_eq!(state.uses, [use_request(selected)], "{scenario}");
        } else {
            assert!(state.uses.is_empty(), "{scenario}: {:?}", state.uses);
        }
        report
    };
    assert!(proved.get("pass_lookup").is_none());
    // These mutations apply only to the separately authenticated job receipt;
    // the real recorded pass, producer index, and GitHub metadata stay intact.
    let original_receipt = managed_receipts::from_recorded_stderr(
        &dir.0,
        &json!({"run_id":"10","run_attempt":1,"job_id":"20"}),
    );
    assert_eq!(original_receipt["status"], "found");
    for (name, state) in [
        ("receipt-absent", json!({"status":"absent"})),
        ("receipt-unreadable", json!({"status":"unreadable"})),
        ("receipt-wrong-sha", {
            let mut r = original_receipt.clone();
            r["receipt"]["sha"] = json!("f".repeat(40));
            r
        }),
        ("receipt-wrong-matrix", {
            let mut r = original_receipt.clone();
            r["receipt"]["leg"] = json!(format!("l-{}", "a".repeat(32)));
            r
        }),
        ("receipt-incomplete", {
            let mut r = original_receipt.clone();
            r["receipt"]["outcomes"] = json!([]);
            r
        }),
        ("receipt-extra-outcome", {
            let mut r = original_receipt.clone();
            let duplicate = r["receipt"]["outcomes"][0].clone();
            r["receipt"]["outcomes"]
                .as_array_mut()
                .unwrap()
                .push(duplicate);
            r
        }),
        ("receipt-failure-after-recording", {
            let mut r = original_receipt.clone();
            let signature = managed_state.lock().unwrap().envelopes[key]["signature"].clone();
            r["receipt"]["outcomes"]
                .as_array_mut()
                .unwrap()
                .push(json!({"how":"failed","key":key,"signature":signature}));
            r
        }),
    ] {
        managed_state
            .lock()
            .unwrap()
            .receipt_overrides
            .insert("20".into(), state);
        let report = managed_plan(name, &next);
        assert_eq!(report["skip"], ",", "{name}: {report}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"], "managed receipt unavailable",
            "{name}: {report}"
        );
        assert!(managed_state.lock().unwrap().uses.is_empty());
    }
    managed_state.lock().unwrap().receipt_overrides.remove("20");
    let expect_fallback = |report: &Value, source: &str| {
        assert_eq!(report["skip"], ",test,");
        assert_eq!(report["pass_lookup"]["mode"], "per_key");
        assert_eq!(report["pass_lookup"]["fallback"], source);
        assert_eq!(report["pass_lookup"]["per_key_lookups"], 2);
        assert_eq!(report["pass_lookup"]["discovery_requests"], 1);
        assert_eq!(report["pass_lookup"]["revalidation_requests"], 0);
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches.len(), 1);
        assert_eq!(state.candidate_reads, 2);
    };
    let managed_hit = managed_plan("good", &next);
    expect_fallback(&managed_hit, "relay");
    expect_fallback(&managed_plan("service-unsupported", &next), "service");
    assert_eq!(managed_plan("use-unavailable", &next), managed_hit);

    let hit = managed_plan("batch", &next);
    assert_eq!(hit["skip"], ",test,", "{hit}");
    assert_eq!(hit["jobs"], managed_hit["jobs"]);
    assert_eq!(
        hit["pass_lookup"],
        json!({
            "mode":"batch", "fallback":null,
            "discovery_requests":1, "discovery_keys":1, "discovery_pages":1,
            "revalidation_requests":1, "revalidation_keys":1, "per_key_lookups":0,
            "refused_keys":0, "throttled":false
        })
    );
    // The hit reads GitHub metadata and the recorded receipt, then downloads
    // the single proof it selected. It never fetches a GitHub job log.
    {
        let timed = last_timing.borrow().clone().unwrap();
        assert_eq!(timed["github_calls"], 2, "{timed}");
        assert_eq!(timed["blob_gets"], 1, "{timed}");
    }
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches, [vec![key], vec![key]]);
        assert_eq!(state.candidate_reads, 0);
    }
    for scenario in ["batch-expired", "batch-veto", "batch-changed-content"] {
        let report = managed_plan(scenario, &next);
        assert_eq!(report["skip"], ",", "{scenario}: {report}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "hosted pass unavailable or contested"
        );
        let state = managed_state.lock().unwrap();
        assert!(state.proof_read);
        assert_eq!(state.batches.len(), 2);
        assert_eq!(state.candidate_reads, 0);
    }
    // A service rollback between reads can change the transport, never
    // authorize use of the now-expired discovery result.
    let rollback = managed_plan("batch-older-at-refresh", &next);
    assert_eq!(rollback["skip"], ",", "{rollback}");
    assert_eq!(rollback["pass_lookup"]["fallback"], "service");
    assert_eq!(rollback["pass_lookup"]["per_key_lookups"], 1);
    assert_eq!(managed_state.lock().unwrap().candidate_reads, 1);
    for scenario in ["batch-bad-refresh", "batch-eof-after-fetch"] {
        let invalid = managed_plan(scenario, &next);
        assert_eq!(invalid["skip"], ",", "{invalid}");
        assert_eq!(invalid["pass_lookup"]["mode"], "batch");
        assert_eq!(invalid["pass_lookup"]["refused_keys"], 1);
        assert_eq!(invalid["pass_lookup"]["revalidation_requests"], 1);
        assert_eq!(managed_state.lock().unwrap().candidate_reads, 0);
    }
    for scenario in ["batch-bad-echo", "batch-unavailable"] {
        let report = managed_plan(scenario, &next);
        assert_eq!(report["skip"], ",", "{scenario}: {report}");
        assert_eq!(report["pass_lookup"]["mode"], "batch");
        assert_eq!(report["pass_lookup"]["refused_keys"], 1);
        let state = managed_state.lock().unwrap();
        assert!(!state.proof_read);
        assert_eq!(state.batches.len(), 1);
        assert_eq!(state.candidate_reads, 0);
    }

    // Run 31 replays the original hosted pass. Its receipt and the service's
    // separate witness, not a newly published recording, authorize the next
    // plan even when run 10 is outside the returned history.
    {
        let original_runs = fs::read(dir.0.join("runs")).unwrap();
        let original_jobs = fs::read(dir.0.join("jobs")).unwrap();
        let original_workflow = fs::read_to_string(root.join(path)).unwrap();
        fs::write(
            root.join(path),
            format!("{original_workflow}\n# revised workflow\n"),
        )
        .unwrap();
        let reuse_sha = commit();
        managed_state.lock().unwrap().begin_plan("runtime-replay");
        let replay = stoop()
            .env("STOOP_STORE", dir.0.join("replay-store"))
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &managed_socket)
            .env("GITHUB_JOB", "test")
            .env("GITHUB_RUN_ID", "31")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_CHECK_RUN_ID", "21")
            .env("GITHUB_SHA", &reuse_sha)
            .env("GITHUB_WORKFLOW_SHA", &reuse_sha)
            .arg("sh")
            .arg(dir.0.join("script"))
            .output()
            .unwrap();
        let replay_stderr = String::from_utf8(replay.stderr).unwrap();
        assert!(replay.status.success(), "{replay_stderr}");
        assert_eq!(replay.stdout, b"checked\n");
        let reuse_line = replay_stderr
            .lines()
            .find(|line| line.starts_with("stoop: ci-reuse-v1 "))
            .unwrap_or_else(|| panic!("{replay_stderr}"))
            .to_owned();
        assert!(!replay_stderr.contains("stoop: ci-pass-v1 "));
        let envelope = {
            let mut state = managed_state.lock().unwrap();
            assert!(state.uses.iter().any(|use_| use_["replay"] == true));
            let envelope = state.envelopes[key].clone();
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"31","run_attempt":1},
                    "proof_hash":envelope["proof_hash"],
                    "checkout":{"sha":reuse_sha,"job_id":"21"}
                })],
            );
            state
                .recorded_checkouts
                .insert(key.to_owned(), json!({"sha":old,"job_id":"20"}));
            envelope
        };
        assert_eq!(
            reuse_line,
            format!(
                "stoop: ci-reuse-v1 test {reuse_sha} {key} {} -",
                receipt.split_ascii_whitespace().nth(5).unwrap()
            )
        );
        let mut replay_run: Value =
            serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
        replay_run["id"] = json!(31);
        replay_run["head_sha"] = json!(reuse_sha);
        replay_run["conclusion"] = json!("success");
        fs::write(dir.0.join("run31"), replay_run.to_string()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":1,"workflow_runs":[replay_run]}).to_string(),
        )
        .unwrap();
        let mut replay_jobs: Value = serde_json::from_slice(&original_jobs).unwrap();
        replay_jobs["jobs"][0]["id"] = json!(21);
        replay_jobs["jobs"][0]["run_id"] = json!(31);
        replay_jobs["jobs"].as_array_mut().unwrap().truncate(1);
        replay_jobs["total_count"] = json!(1);
        fs::write(dir.0.join("jobs31"), replay_jobs.to_string()).unwrap();
        let replay_log = dir.0.join("log11");
        let line = format!("2026-01-01T00:00:00.001Z {reuse_line}\n");
        fs::write(&replay_log, &line).unwrap();
        let replay_plan = |scenario: &str| {
            fs::write(dir.0.join("gh-calls"), "").unwrap();
            let result = managed_command(scenario, &reuse_sha)
                .args(["--format", "github"])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
            assert!(!calls.contains("/logs"), "{scenario}: {calls}");
            let output = fs::read_to_string(dir.0.join("managed-result")).unwrap();
            let report: Value = serde_json::from_str(
                output
                    .lines()
                    .find_map(|line| line.strip_prefix("report="))
                    .unwrap(),
            )
            .unwrap();
            assert!(managed_state.lock().unwrap().uses.is_empty(), "{scenario}");
            report
        };
        let hit = replay_plan("batch");
        assert_eq!(hit["skip"], ",test,", "{hit}");
        let later_origin = replay_plan("reuse-original-attempt-two");
        assert_eq!(later_origin["skip"], ",", "{later_origin}");
        assert_eq!(hit["jobs"][0]["legs"][0]["reason"], "proved");
        assert_eq!(hit["jobs"][0]["legs"][0]["reused"], json!(["10/1"]));
        assert_eq!(
            hit["jobs"][0]["legs"][0]["log"],
            "https://github.com/example/project/actions/runs/31/job/21"
        );
        let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
        assert!(!calls.contains("/actions/runs/10"), "{calls}");
        assert!(!calls.contains("/logs"), "{calls}");
        assert!(managed_state
            .lock()
            .unwrap()
            .receipt_reads
            .iter()
            .flatten()
            .any(|id| id["job_id"] == "21"));

        // A replay reaches its original pass through all attempts of a rerun.
        let mut intervening = replay_run.clone();
        intervening["id"] = json!(11);
        intervening["run_attempt"] = json!(2);
        fs::write(dir.0.join("run11"), intervening.to_string()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":2,"workflow_runs":[replay_run, intervening]}).to_string(),
        )
        .unwrap();
        fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{
            "id":24,"run_id":11,"run_attempt":2,"name":"test",
            "status":"completed","conclusion":"success",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
        }]}).to_string()).unwrap();
        fs::write(
            dir.0.join("jobs11-attempt1"),
            json!({"total_count":1,"jobs":[{
                "id":23,"run_id":11,"run_attempt":1,"name":"matrix.leg.name",
                "status":"completed","conclusion":"skipped","steps":[]
            }]})
            .to_string(),
        )
        .unwrap();
        let clean_rerun = replay_plan("batch");
        assert_eq!(clean_rerun["skip"], ",test,", "{clean_rerun}");
        fs::write(dir.0.join("jobs11-attempt1"), json!({"total_count":1,"jobs":[{
            "id":23,"run_id":11,"run_attempt":1,"name":"test",
            "status":"completed","conclusion":"failure",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
        }]}).to_string()).unwrap();
        let signature = managed_state.lock().unwrap().envelopes[key]["signature"].clone();
        let failure = json!({"key":key,"signature":signature});
        fs::write(
            dir.0.join("log23"),
            format!("2026-01-01T00:00:00.000Z stoop: ci-fail-v1 {failure}\n"),
        )
        .unwrap();
        let failed_rerun = replay_plan("batch");
        assert_eq!(failed_rerun["skip"], ",", "{failed_rerun}");
        assert_eq!(
            failed_rerun["jobs"][0]["legs"][0]["reason"],
            "pass-contradicted"
        );
        fs::remove_file(dir.0.join("jobs11-attempt1")).unwrap();
        fs::remove_file(dir.0.join("jobs11")).unwrap();
        fs::remove_file(dir.0.join("run11")).unwrap();
        fs::remove_file(dir.0.join("log23")).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":1,"workflow_runs":[replay_run]}).to_string(),
        )
        .unwrap();

        // This pass was actually recorded by the planning run, not merely
        // relabeled as one. The replay witness must not launder it.
        let previous_producer = {
            let mut state = managed_state.lock().unwrap();
            state.begin_plan("force-miss");
            state.second_envelope.take().expect("run 11 recording")
        };
        let current_record = stoop()
            .env("STOOP_STORE", dir.0.join("current-origin-store"))
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &managed_socket)
            .env("GITHUB_JOB", "test")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_SHA", &reuse_sha)
            .env("GITHUB_WORKFLOW_SHA", &reuse_sha)
            .arg("sh")
            .arg(dir.0.join("script"))
            .output()
            .unwrap();
        let current_stderr = String::from_utf8(current_record.stderr).unwrap();
        assert!(current_record.status.success(), "{current_stderr}");
        let current_receipt = current_stderr
            .lines()
            .find(|line| line.starts_with("stoop: ci-pass-v1 "))
            .unwrap_or_else(|| panic!("{current_stderr}"));
        assert_eq!(current_receipt.split_ascii_whitespace().nth(4), Some(key));
        let current_digest = current_receipt.split_ascii_whitespace().nth(5).unwrap();
        {
            let mut state = managed_state.lock().unwrap();
            let current = state
                .second_envelope
                .replace(previous_producer)
                .expect("current-run recording");
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"31","run_attempt":1},
                    "proof_hash":current["proof_hash"],
                    "checkout":{"sha":reuse_sha,"job_id":"21"}
                })],
            );
            state
                .recorded_checkouts
                .insert(key.to_owned(), json!({"sha":reuse_sha,"job_id":"25"}));
            state.envelopes.insert(key.to_owned(), current);
        }
        fs::write(
            &replay_log,
            format!("2026-01-01T00:00:00.001Z stoop: ci-reuse-v1 test {reuse_sha} {key} {current_digest} -\n"),
        )
        .unwrap();
        let current_origin = replay_plan("reuse-current-original");
        assert_eq!(current_origin["skip"], ",", "{current_origin}");
        {
            let mut state = managed_state.lock().unwrap();
            state.envelopes.insert(key.to_owned(), envelope.clone());
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"31","run_attempt":1},
                    "proof_hash":envelope["proof_hash"],
                    "checkout":{"sha":reuse_sha,"job_id":"21"}
                })],
            );
            state
                .recorded_checkouts
                .insert(key.to_owned(), json!({"sha":old,"job_id":"20"}));
        }
        // An original PR's two authenticated checkout bindings must agree.
        assert_eq!(pr_receipt.split_ascii_whitespace().nth(4), Some(key));
        let pr_digest = pr_receipt.split_ascii_whitespace().nth(5).unwrap();
        {
            let mut state = managed_state.lock().unwrap();
            let hash = state.pr_envelope.as_ref().unwrap()["proof_hash"].clone();
            state.pr_checkout = Some(json!({"sha":old,"job_id":"20"}));
            state
                .recorded_checkouts
                .insert(key.to_owned(), json!({"sha":old,"job_id":"20"}));
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"31","run_attempt":1},
                    "proof_hash":hash,
                    "checkout":{"sha":reuse_sha,"job_id":"21"}
                })],
            );
        }
        fs::write(
            &replay_log,
            format!("2026-01-01T00:00:00.001Z stoop: ci-reuse-v1 test {reuse_sha} {key} {pr_digest} -\n"),
        )
        .unwrap();
        let pr_control = replay_plan("batch");
        assert_eq!(pr_control["skip"], ",test,", "{pr_control}");
        managed_state
            .lock()
            .unwrap()
            .recorded_checkouts
            .insert(key.to_owned(), json!({"sha":old,"job_id":"23"}));
        let pr_mismatch = replay_plan("batch");
        assert_eq!(pr_mismatch["skip"], ",", "{pr_mismatch}");
        {
            let mut state = managed_state.lock().unwrap();
            state.pr_checkout = None;
            state
                .recorded_checkouts
                .insert(key.to_owned(), json!({"sha":old,"job_id":"20"}));
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"31","run_attempt":1},
                    "proof_hash":envelope["proof_hash"],
                    "checkout":{"sha":reuse_sha,"job_id":"21"}
                })],
            );
        }
        fs::write(&replay_log, &line).unwrap();

        for scenario in [
            "reuse-no-witness",
            "wrong-origin",
            "reuse-wrong-origin",
            "reuse-wrong-attempt",
            "reuse-wrong-job",
            "reuse-wrong-sha",
            "reuse-wrong-hash",
            "reuse-no-recorded-checkout",
            "reuse-wrong-recorded-sha",
            "reuse-malformed-recorded-job",
            "reuse-malformed-recorded-sha",
            "reuse-vanished-after-fetch",
            "reuse-origin-after-fetch",
            "reuse-checkout-after-fetch",
            "reuse-recorded-after-fetch",
            "changed-proof-after-fetch",
            "batch-expired",
            "batch-veto",
            "batch-changed-content",
        ] {
            let result = replay_plan(scenario);
            assert_eq!(result["skip"], ",", "{scenario}: {result}");
            assert!(
                result["jobs"][0]["legs"][0].get("reused").is_none(),
                "{scenario}"
            );
        }
        for (name, bad_line) in [
            ("wrong job", reuse_line.replacen(" test ", " other ", 1)),
            (
                "wrong sha",
                reuse_line.replacen(&reuse_sha, &"d".repeat(40), 1),
            ),
            (
                "wrong command",
                reuse_line.replacen(key, &format!("sh-{}", "e".repeat(20)), 1),
            ),
            (
                "wrong proof",
                reuse_line.replacen(
                    receipt.split_ascii_whitespace().nth(5).unwrap(),
                    &format!("p-{}", "f".repeat(32)),
                    1,
                ),
            ),
            ("old receipt", receipt.to_owned()),
            ("missing receipt", String::new()),
        ] {
            fs::write(
                &replay_log,
                format!("2026-01-01T00:00:00.001Z {bad_line}\n"),
            )
            .unwrap();
            let result = replay_plan("batch");
            assert_eq!(result["skip"], ",", "{name}: {result}");
        }
        // Run 30 lies between the original recording and the replay. Both a
        // confirmed contradiction and an unreadable outcome must veto reuse.
        fs::write(&replay_log, &line).unwrap();
        let original_run: Value =
            serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
        let mut failed_run: Value =
            serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
        failed_run["id"] = json!(30);
        failed_run["head_sha"] = json!(reuse_sha);
        failed_run["conclusion"] = json!("failure");
        fs::write(dir.0.join("run30"), failed_run.to_string()).unwrap();
        fs::write(
            dir.0.join("jobs30"),
            json!({"total_count":1,"jobs":[{
                "id":130,"run_id":30,"run_attempt":1,"name":"test",
                "status":"completed","conclusion":"failure",
                "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
            }]}).to_string(),
        )
        .unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":3,"workflow_runs":[replay_run,failed_run,original_run]})
                .to_string(),
        )
        .unwrap();
        let intervening_log = dir.0.join("log130");
        fs::write(
            &intervening_log,
            format!(
                "2026-01-01T00:00:00.001Z stoop: run {key}: no pass\n\
                 2026-01-01T00:00:00.002Z stoop: ci-fail-v1 {}\n",
                json!({"key":key,"signature":envelope["signature"]})
            ),
        )
        .unwrap();
        let contradicted = replay_plan("batch");
        assert_eq!(contradicted["skip"], ",", "{contradicted}");
        assert!(managed_state
            .lock()
            .unwrap()
            .receipt_reads
            .iter()
            .flatten()
            .any(|id| id["job_id"] == "130"));
        fs::remove_file(&intervening_log).unwrap();
        let unresolved = replay_plan("batch");
        assert_eq!(unresolved["skip"], ",", "{unresolved}");
        assert!(managed_state
            .lock()
            .unwrap()
            .receipt_reads
            .iter()
            .flatten()
            .any(|id| id["job_id"] == "130"));
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":1,"workflow_runs":[replay_run]}).to_string(),
        )
        .unwrap();
        assert_eq!(replay_plan("batch")["skip"], ",test,");

        fs::write(
            &replay_log,
            format!(
                "{line}2026-01-01T00:00:00.002Z stoop: ci-fail-v1 {}\n",
                json!({"key":key,"signature":envelope["signature"]})
            ),
        )
        .unwrap();
        assert_eq!(replay_plan("batch")["skip"], ",");
        fs::write(&replay_log, &line).unwrap();
        replay_jobs["jobs"][0]["id"] = json!(22);
        fs::write(dir.0.join("jobs31"), replay_jobs.to_string()).unwrap();
        assert_eq!(replay_plan("batch")["skip"], ",");
        replay_jobs["jobs"][0]["id"] = json!(21);
        replay_jobs["jobs"][0]["steps"] = json!([]);
        fs::write(dir.0.join("jobs31"), replay_jobs.to_string()).unwrap();
        assert_eq!(replay_plan("batch")["skip"], ",");
        replay_jobs["jobs"][0]["steps"] = json!([{
            "number":3,"name":"Check input","status":"completed","conclusion":"failure"
        }]);
        fs::write(dir.0.join("jobs31"), replay_jobs.to_string()).unwrap();
        assert_eq!(replay_plan("batch")["skip"], ",");
        assert_eq!(plan(&reuse_sha, false)["skip"], ","); // no hosted witness
        assert_eq!(managed_state.lock().unwrap().envelopes[key], envelope);
        {
            let mut state = managed_state.lock().unwrap();
            state.reuses.clear();
            state.recorded_checkouts.clear();
        }
        fs::write(dir.0.join("runs"), original_runs).unwrap();
        fs::write(dir.0.join("jobs"), original_jobs).unwrap();
        fs::write(root.join(path), original_workflow).unwrap();
        next = commit();
        for name in ["run31", "jobs31", "log11", "run30", "jobs30"] {
            fs::remove_file(dir.0.join(name)).unwrap();
        }
    }
    // The summary already contains a positive decision, but GitHub cannot
    // consume it because writing the scheduler outputs failed.
    let failed = managed_command("write-failed", &next)
        .args(["--format", "github"])
        .env("GITHUB_OUTPUT", &dir.0)
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cannot write GITHUB_OUTPUT"));
    assert!(fs::read_to_string(dir.0.join("managed-summary"))
        .unwrap()
        .contains(": skip,"));
    assert!(managed_state.lock().unwrap().uses.is_empty());

    for format in ["json", "text"] {
        let diagnostic = managed_command(format, &next)
            .args(["--format", format])
            .output()
            .unwrap();
        assert!(diagnostic.status.success());
        assert!(!diagnostic.stdout.is_empty());
        assert!(managed_state.lock().unwrap().uses.is_empty());
    }
    for mode in ["STOOP_FULL", "STOOP_OFF", "STOOP_SHADOW"] {
        let forced = managed_command(mode, &next)
            .args(["--format", "github"])
            .env(mode, "1")
            .output()
            .unwrap();
        assert!(forced.status.success());
        assert!(fs::read_to_string(dir.0.join("managed-result"))
            .unwrap()
            .lines()
            .any(|line| line == "skip=,"));
        let state = managed_state.lock().unwrap();
        assert!(state.uses.is_empty(), "{mode}");
        assert!(state.receipt_reads.is_empty(), "{mode}");
    }

    // A pull request's API head is H, while its verified job checkout and
    // recorded receipt identify M. The consumer is a merge-group run.
    let original_run = fs::read(dir.0.join("run")).unwrap();
    let original_runs = fs::read(dir.0.join("runs")).unwrap();
    let original_current = fs::read(dir.0.join("current")).unwrap();
    // A push's exact merge group is tenth in creation order. The ninth
    // run cannot supply a pass, but a missing log there must still veto it.
    let branch = git(&["symbolic-ref", "--short", "HEAD"]);
    git(&["checkout", "-q", "--detach", &old]);
    let mut current_run: Value = serde_json::from_slice(&original_current).unwrap();
    current_run["event"] = json!("push");
    current_run["head_repository"] = json!({"id":1});
    current_run["head_sha"] = json!(old);
    fs::write(dir.0.join("current"), current_run.to_string()).unwrap();
    let mut queue: Value = serde_json::from_slice(&original_run).unwrap();
    queue["event"] = json!("merge_group");
    queue["conclusion"] = json!("success");
    fs::write(dir.0.join("run"), queue.to_string()).unwrap();
    let mut busy = Vec::new();
    for id in 30..=38 {
        let mut other = queue.clone();
        other["id"] = json!(id);
        other["head_sha"] = json!(next);
        other["conclusion"] = json!("failure");
        fs::write(dir.0.join(format!("run{id}")), other.to_string()).unwrap();
        fs::write(dir.0.join(format!("jobs{id}")), json!({"total_count":1,"jobs":[{
            "id":id+100,"run_id":id,"run_attempt":1,"name":"setup","status":"completed",
            "conclusion":"failure","steps":[{"number":1,"name":"prepare","status":"completed","conclusion":"failure"}]
        }]}).to_string()).unwrap();
        busy.push(other);
    }
    busy.push(queue);
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":10,"workflow_runs":busy}).to_string(),
    )
    .unwrap();
    let reached = managed_plan("batch", &old);
    assert_eq!(reached["skip"], ",test,", "{reached}");
    assert_eq!(
        reached["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );
    fs::write(dir.0.join("jobs38"), json!({"total_count":1,"jobs":[{
        "id":21,"run_id":38,"run_attempt":1,"name":"test","status":"completed","conclusion":"failure",
        "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
    }]}).to_string()).unwrap();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let vetoed = managed_plan("batch", &old);
    assert_eq!(vetoed["skip"], ",", "{vetoed}");
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "21"));
    git(&["checkout", "-q", &branch]);
    fs::write(dir.0.join("current"), &original_current).unwrap();

    let mut pr_run: Value = serde_json::from_slice(&original_run).unwrap();
    let head = "b".repeat(40);
    assert_ne!(old, head);
    pr_run["event"] = json!("pull_request");
    pr_run["head_sha"] = json!(head);
    pr_run["actor"] = json!({"login":"fixture-user"});
    pr_run["triggering_actor"] = json!({"login":"fixture-user"});
    pr_run["pull_requests"] = json!([{"number": 1}]);
    fs::write(dir.0.join("run"), pr_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[pr_run]}).to_string(),
    )
    .unwrap();
    fs::write(dir.0.join("merge-group"), "").unwrap();
    fs::write(&log, format!("2026-01-01T00:00:00.001Z {pr_receipt}\n")).unwrap();
    managed_state.lock().unwrap().pr_checkout = Some(json!({"sha":old,"job_id":"20"}));
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let pr_hit = managed_plan("pr-good", &next);
    assert_eq!(pr_hit["skip"], ",test,", "{pr_hit}");
    let url = "https://github.com/example/project/actions/runs/10/job/20";
    assert_eq!(pr_hit["jobs"][0]["legs"][0]["log"], url);
    assert!(fs::read_to_string(dir.0.join("managed-summary"))
        .unwrap()
        .contains(url));
    let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
    assert!(calls.contains("/rate_limit"));
    assert!(calls.matches("/actions/runs/10").count() >= 2, "{calls}");
    assert!(!calls.contains("/logs"), "{calls}");
    assert!(managed_state.lock().unwrap().candidate_reads >= 2);

    // The queue did not launch test. Eight intervening test jobs exhaust
    // the ordinary source window. Setup-only jobs do not count toward it.
    {
        fs::remove_file(dir.0.join("merge-group")).unwrap();
        current_run["head_sha"] = json!(next);
        fs::write(dir.0.join("current"), current_run.to_string()).unwrap();
        let plan_log = dir.0.join("log140");
        let entry = json!({"what_if":false,"entry":{"name":"test","decision":"skip","would_skip":true,"log":url}});
        let line = format!("2026-01-01T00:00:00.000Z stoop: ci-plan-v1 {entry}\n");
        fs::write(&plan_log, &line).unwrap();
        let mut runs = Vec::new();
        for id in 30..=39 {
            let mut run = pr_run.clone();
            let queue = id == 31;
            run["id"] = json!(id);
            run["event"] = json!("merge_group");
            run["head_sha"] = if queue { json!(next) } else { json!(old) };
            run["conclusion"] = if queue {
                json!("success")
            } else {
                json!("failure")
            };
            let job = json!({"id":id+100,"run_id":id,"run_attempt":1,
                "name":if id >= 31 { "test" } else { "setup" },
                "status":"completed","conclusion":if queue { "skipped" } else { "failure" },
                "steps":if id >= 32 {
                    json!([{"number":3,"name":"Check input","status":"completed","conclusion":"success"}])
                } else { json!([]) }});
            let mut jobs = vec![job];
            if queue {
                jobs.push(json!({"id":140,"run_id":id,"run_attempt":1,"name":"stoop-plan",
                    "status":"completed","conclusion":"success",
                    "steps":[{"number":1,"name":"Plan","status":"completed","conclusion":"success"}]}));
            }
            fs::write(dir.0.join(format!("run{id}")), run.to_string()).unwrap();
            fs::write(
                dir.0.join(format!("jobs{id}")),
                json!({"total_count":jobs.len(),"jobs":jobs}).to_string(),
            )
            .unwrap();
            runs.push(run);
            if id < 32 {
                continue;
            }
            managed_state.lock().unwrap().begin_plan("runtime-replay");
            let intervening = stoop()
                .env("STOOP_STORE", dir.0.join(format!("queue-intervening-{id}")))
                .env("STOOP_PASS_SEALED", "1")
                .env("STOOP_PASS_MODE", "on")
                .env("STOOP_PASS", &managed_socket)
                .env("GITHUB_JOB", "test")
                .env("GITHUB_RUN_ID", id.to_string())
                .env("GITHUB_RUN_ATTEMPT", "1")
                .env("GITHUB_CHECK_RUN_ID", (id + 100).to_string())
                .env("GITHUB_EVENT_NAME", "merge_group")
                .env("GITHUB_SHA", &old)
                .env("GITHUB_WORKFLOW_SHA", &old)
                .arg("sh")
                .arg(dir.0.join("script"))
                .output()
                .unwrap();
            let stderr = String::from_utf8(intervening.stderr).unwrap();
            assert!(intervening.status.success(), "{stderr}");
            let replay = stderr
                .lines()
                .find(|line| line.starts_with("stoop: ci-reuse-v1 "))
                .unwrap_or_else(|| panic!("{stderr}"));
            fs::write(
                dir.0.join(format!("log{}", id + 100)),
                format!("2026-01-01T00:00:00.001Z {replay}\n"),
            )
            .unwrap();
        }
        runs.push(pr_run.clone());
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":runs.len(),"workflow_runs":runs}).to_string(),
        )
        .unwrap();
        fs::write(dir.0.join("gh-calls"), "").unwrap();
        let recovered = managed_plan("pr-merged", &next);
        assert_eq!(recovered["skip"], ",test,", "{recovered}");
        assert_eq!(recovered["jobs"][0]["legs"][0]["log"], url);
        let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
        assert!(!calls.contains("/logs"), "{calls}");
        {
            let state = managed_state.lock().unwrap();
            let mut fetched: Vec<_> = state
                .receipt_reads
                .iter()
                .flatten()
                .map(|id| id["job_id"].as_str().unwrap().parse::<u64>().unwrap())
                .collect();
            fetched.sort_unstable();
            assert_eq!(fetched, [20, 132, 133, 134, 135, 136, 137, 138, 139, 140]);
        }
        let intervening = fs::read(dir.0.join("log139")).unwrap();
        fs::remove_file(dir.0.join("log139")).unwrap();
        fs::write(dir.0.join("gh-calls"), "").unwrap();
        let missing = managed_plan("pr-merged", &next);
        assert_eq!(missing["skip"], ",", "{missing}");
        assert!(managed_state
            .lock()
            .unwrap()
            .receipt_reads
            .iter()
            .flatten()
            .any(|id| id["job_id"] == "139"));
        fs::write(dir.0.join("log139"), intervening).unwrap();
        fs::write(&plan_log, line.replace("example/project", "other/project")).unwrap();
        for missing in [false, true] {
            if missing {
                fs::remove_file(&plan_log).unwrap();
            }
            fs::write(dir.0.join("gh-calls"), "").unwrap();
            let unrelated = managed_plan("pr-merged", &next);
            assert_eq!(unrelated["skip"], ",", "{unrelated}");
            assert!(!fs::read_to_string(dir.0.join("gh-calls"))
                .unwrap()
                .contains("/actions/runs/10/"));
        }
        fs::write(&plan_log, &line).unwrap();
        fs::write(dir.0.join("hint-503"), "").unwrap();
        fs::write(dir.0.join("gh-calls"), "").unwrap();
        let unavailable = managed_plan("pr-merged", &next);
        assert_eq!(unavailable["skip"], ",");
        let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
        assert!(!calls.contains("/logs"), "{calls}");
        assert!(!calls.contains("/actions/runs/10/"), "{calls}");
        assert!(managed_state
            .lock()
            .unwrap()
            .receipt_reads
            .iter()
            .flatten()
            .any(|id| id["job_id"] == "140"));
        fs::remove_file(dir.0.join("hint-503")).unwrap();
        fs::write(dir.0.join("current"), &original_current).unwrap();
        fs::write(dir.0.join("merge-group"), "").unwrap();
    }

    // GitHub reports zero IDs and empty names for a canceled job that never
    // acquired a runner. Its nonexistent log cannot veto a verified PR pass.
    let mut canceled = pr_run.clone();
    canceled["id"] = json!(11);
    canceled["conclusion"] = json!("cancelled");
    fs::write(dir.0.join("run11"), canceled.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[canceled, pr_run]}).to_string(),
    )
    .unwrap();
    let mut queued = json!({
        "id":21,"run_id":11,"run_attempt":1,"name":"test",
        "status":"completed","conclusion":"cancelled","steps":[],
        "runner_id":0,"runner_group_id":0,"runner_name":"","runner_group_name":""
    });
    let write_canceled = |job: &Value| {
        fs::write(
            dir.0.join("jobs11"),
            json!({"total_count":1,"jobs":[job]}).to_string(),
        )
        .unwrap();
        fs::write(dir.0.join("gh-calls"), "").unwrap();
    };
    write_canceled(&queued);
    let after_cancel = managed_plan("pr-queued-cancellation", &next);
    assert_eq!(after_cancel["skip"], ",test,", "{after_cancel}");
    assert_eq!(after_cancel["jobs"][0]["legs"][0]["log"], url);
    let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
    assert!(!calls.contains("/logs"), "{calls}");
    assert!(!managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "21"));

    // Any sign of assignment restores the missing-log veto.
    queued["runner_name"] = json!("assigned");
    write_canceled(&queued);
    let assigned = managed_plan("pr-assigned-cancellation", &next);
    assert_eq!(assigned["skip"], ",", "{assigned}");
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "21"));

    // A second attempt says nothing about the first attempt's outcome.
    // An unassigned retry must not make that missing history look safe.
    canceled["run_attempt"] = json!(2);
    queued["runner_name"] = json!("");
    queued["run_attempt"] = json!(2);
    write_canceled(&queued);
    fs::write(dir.0.join("run11"), canceled.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[canceled, pr_run]}).to_string(),
    )
    .unwrap();
    let retry = managed_plan("pr-unassigned-retry", &next);
    assert_eq!(retry["skip"], ",", "{retry}");

    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[pr_run]}).to_string(),
    )
    .unwrap();

    for scenario in [
        "pr-missing",
        "pr-wrong-job",
        "pr-malformed",
        "pr-head-instead-of-checkout",
        "pr-removed-after-fetch",
        "pr-changed-after-fetch",
    ] {
        let report = managed_plan(scenario, &next);
        assert_eq!(report["skip"], ",", "{scenario}: {report}");
        if scenario.ends_with("-after-fetch") {
            let state = managed_state.lock().unwrap();
            assert!(state.proof_read && state.candidate_reads >= 2, "{scenario}");
        }
    }

    let wrong = pr_receipt.replacen(&old, &head, 1);
    assert_ne!(wrong, pr_receipt);
    fs::write(&log, format!("2026-01-01T00:00:00.001Z {wrong}\n")).unwrap();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let mismatch = managed_plan("pr-receipt-mismatch", &next);
    assert_eq!(mismatch["skip"], ",", "{mismatch}");
    assert_eq!(
        mismatch["jobs"][0]["legs"][0]["reason"],
        "managed receipt unavailable"
    );
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "20"));

    fs::remove_file(&log).unwrap();
    let missing_log = managed_plan("pr-missing-log", &next);
    assert_eq!(missing_log["skip"], ",", "{missing_log}");
    let missing_log = managed_plan("batch-pr-missing-log", &next);
    assert_eq!(missing_log["skip"], ",", "{missing_log}");
    assert_eq!(missing_log["pass_lookup"]["revalidation_requests"], 0);
    fs::write(&log, format!("2026-01-01T00:00:00.001Z {pr_receipt}\n")).unwrap();
    let saved_jobs = fs::read(dir.0.join("jobs")).unwrap();
    let mut no_step: Value = serde_json::from_slice(&saved_jobs).unwrap();
    no_step["jobs"][0]["steps"] = json!([]);
    fs::write(dir.0.join("jobs"), no_step.to_string()).unwrap();
    let missing_step = managed_plan("pr-missing-step", &next);
    assert_eq!(missing_step["skip"], ",", "{missing_step}");
    fs::write(dir.0.join("jobs"), saved_jobs).unwrap();

    // Plain history must continue to exclude PR sources.
    assert_eq!(plan(&next, false)["skip"], ",");
    let mut fork = pr_run.clone();
    fork["head_repository"]["id"] = json!(2);
    fs::write(dir.0.join("run"), fork.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[fork]}).to_string(),
    )
    .unwrap();
    let fork_report = managed_plan("pr-fork", &next);
    assert_eq!(fork_report["skip"], ",", "{fork_report}");
    fs::write(dir.0.join("run"), pr_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[pr_run]}).to_string(),
    )
    .unwrap();

    fs::write(dir.0.join("zero-rate-limit"), "").unwrap();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let limited = managed_plan("pr-limited", &next);
    assert_eq!(limited["skip"], ",", "{limited}");
    assert!(
        limited
            .to_string()
            .contains("GitHub request budget exhausted"),
        "{limited}"
    );
    let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
    assert!(calls.contains("/rate_limit"));
    assert!(!calls.contains("/repos/example/project"), "{calls}");
    fs::remove_file(dir.0.join("zero-rate-limit")).unwrap();

    let mut expired = pr_run.clone();
    expired["created_at"] = json!("1970-01-01T00:00:00Z");
    fs::write(dir.0.join("run"), expired.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[expired]}).to_string(),
    )
    .unwrap();
    let expired_report = managed_plan("pr-expired", &next);
    assert_eq!(expired_report["skip"], ",", "{expired_report}");
    assert_eq!(
        expired_report["jobs"][0]["legs"][0]["reason"],
        "no matching recording"
    );
    assert_eq!(managed_state.lock().unwrap().candidate_reads, 0);
    assert!(managed_state.lock().unwrap().receipt_reads.is_empty());
    fs::write(dir.0.join("run"), pr_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[pr_run]}).to_string(),
    )
    .unwrap();

    fs::write(root.join("input"), format!("# changed\n{first}")).unwrap();
    let changed_sha = commit();
    let changed_report = managed_plan("pr-changed-input", &changed_sha);
    assert_eq!(changed_report["skip"], ",", "{changed_report}");
    assert_eq!(
        changed_report["jobs"][0]["legs"][0]["reason"],
        "input-changed: input-content, step 1"
    );
    let changed_batch = managed_plan("batch-pr-changed-input", &changed_sha);
    assert_eq!(changed_batch["jobs"], changed_report["jobs"]);
    assert_eq!(changed_batch["pass_lookup"]["revalidation_requests"], 0);
    fs::write(root.join("input"), first).unwrap();
    next = commit();
    assert_eq!(managed_plan("pr-restored", &next)["skip"], ",test,");

    managed_state.lock().unwrap().pr_checkout = None;
    fs::write(&log, &recorded).unwrap();
    fs::write(dir.0.join("run"), original_run).unwrap();
    fs::write(dir.0.join("runs"), original_runs).unwrap();
    fs::remove_file(dir.0.join("merge-group")).unwrap();

    fs::write(dir.0.join("old-gh"), "").unwrap();
    assert_eq!(plan(&next, false)["skip"], ",test,");
    fs::remove_file(dir.0.join("old-gh")).unwrap();

    for (scenario, reason) in [
        ("force-miss", "no candidate: no usable hosted pass"),
        (
            "wrong-origin",
            "no candidate: no hosted pass from a prior run of this job",
        ),
    ] {
        fs::write(dir.0.join("gh-calls"), "").unwrap();
        let report = managed_plan(scenario, &next);
        assert_eq!(report["skip"], ",", "{report}");
        assert_eq!(report["jobs"][0]["legs"][0]["reason"], reason);
        assert!(!fs::read_to_string(dir.0.join("gh-calls"))
            .unwrap()
            .contains("/logs"));
    }

    let limited = "hosted pass service unavailable: rate limited";
    for (scenario, reads, reason) in [
        ("throttle-once", 3, None),
        ("throttle-twice", 2, Some(limited)),
        ("throttle-once-after-fetch", 3, None),
        ("throttle-twice-after-fetch", 3, Some(limited)),
        (
            "throttle-then-contest",
            3,
            Some("hosted pass unavailable or contested"),
        ),
    ] {
        let report = managed_plan(scenario, &next);
        let state = managed_state.lock().unwrap();
        assert_eq!(state.candidate_reads, reads, "{scenario}: {report}");
        assert_eq!(state.proof_read, scenario != "throttle-twice", "{scenario}");
        if let Some(reason) = reason {
            assert_eq!(report["skip"], ",", "{scenario}: {report}");
            assert_eq!(report["jobs"][0]["legs"][0]["reason"], reason, "{scenario}");
        } else {
            assert_eq!(report["skip"], ",test,", "{scenario}: {report}");
        }
    }

    // The unrelated cancelled jobs above don't veto the pass. A second
    // "test" in that attempt must veto it, even with a good first receipt.
    let jobs_path = dir.0.join("jobs");
    let original_jobs = fs::read(&jobs_path).unwrap();
    let mut ambiguous: Value = serde_json::from_slice(&original_jobs).unwrap();
    ambiguous["jobs"][2]["name"] = json!("test");
    fs::write(&jobs_path, ambiguous.to_string()).unwrap();
    let blocked = managed_plan("ambiguous-job", &next);
    assert_eq!(blocked["skip"], ",", "{blocked}");
    assert_eq!(
        blocked["jobs"][0]["legs"][0]["reason"],
        "Ambiguous GitHub job names"
    );
    fs::write(&jobs_path, original_jobs).unwrap();

    let repeated = managed_plan("repeated-producer", &next);
    assert_eq!(repeated["skip"], ",test,", "{repeated}");
    assert!(managed_state.lock().unwrap().candidate_reads >= 2);
    for scenario in [
        "contested",
        "wrong-origin",
        "altered-content",
        "tampered-blob",
        "contest-after-fetch",
        "missing-after-fetch",
        "changed-content-after-fetch",
        "changed-proof-after-fetch",
        "producer-removed",
    ] {
        let report = managed_plan(scenario, &next);
        assert_eq!(report["skip"], ",", "{scenario}: {report}");
        if scenario.ends_with("-after-fetch") || scenario == "producer-removed" {
            let state = managed_state.lock().unwrap();
            assert!(
                state.proof_read && state.candidate_reads >= 2,
                "{scenario} did not reach the final lookup"
            );
        }
    }

    // Managed mode must never use the inherited peer, even when a matching
    // local proof and the peer socket exist but the managed socket is absent.
    for mode in ["on", "off"] {
        let output_file = dir.0.join("managed-outputs");
        let summary_file = dir.0.join("managed-summary");
        fs::write(&output_file, "").unwrap();
        fs::write(&summary_file, "").unwrap();
        let output = stoop()
            .env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_SHA", &next)
            .env("GITHUB_WORKFLOW_SHA", &next)
            .env("GITHUB_OUTPUT", &output_file)
            .env("GITHUB_STEP_SUMMARY", &summary_file)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &socket)
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", mode)
            .env("STOOP_PASS", "")
            .args(["plan", "--ci", "--format", "github"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let contents = fs::read_to_string(output_file).unwrap();
        let report = contents
            .lines()
            .find_map(|line| line.strip_prefix("report="))
            .unwrap();
        let report: Value = serde_json::from_str(report).unwrap();
        assert_eq!(report["skip"], ",", "{report}");
    }

    // A newer successful recording with different inputs must not mask the
    // older matching recording. The selected source remains the older job.
    fs::write(root.join("input"), format!("# second version\n{first}")).unwrap();
    let newer_sha = commit();
    let newer = stoop()
        .env("GITHUB_JOB", "test")
        .env("GITHUB_RUN_ID", "11")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("GITHUB_SHA", &newer_sha)
        .arg("sh")
        .arg(dir.0.join("script"))
        .output()
        .unwrap();
    assert!(newer.status.success());
    let newer_stderr = String::from_utf8(newer.stderr).unwrap();
    let newer_receipt = newer_stderr
        .lines()
        .find(|s| s.starts_with("stoop: ci-pass-v1 "))
        .unwrap();
    let newer_log = format!("2026-01-01T00:00:00.000Z {newer_receipt}\n");
    fs::write(dir.0.join("log11"), &newer_log).unwrap();
    let mut newer_run: Value =
        serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
    newer_run["id"] = json!(11);
    newer_run["head_sha"] = json!(newer_sha);
    newer_run["conclusion"] = json!("success");
    fs::write(dir.0.join("run11"), newer_run.to_string()).unwrap();
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"success","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]}]}).to_string()).unwrap();
    let old_run: Value = serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[newer_run, old_run]}).to_string(),
    )
    .unwrap();
    fs::write(root.join("input"), first).unwrap();
    let restored = commit();

    // A failed-jobs rerun must retain the first attempt's outcomes.
    let mut rerun = newer_run.clone();
    rerun["head_sha"] = json!(old);
    rerun["run_attempt"] = json!(2);
    fs::write(dir.0.join("run11"), rerun.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[rerun, old_run]}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.0.join("jobs11"),
        json!({"total_count":1,"jobs":[{
            "id":22,"run_id":11,"run_attempt":2,"name":"test",
            "status":"completed","conclusion":"success",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
        }]})
        .to_string(),
    )
    .unwrap();
    let first_attempt = dir.0.join("jobs11-attempt1");
    fs::write(
        &first_attempt,
        json!({"total_count":1,"jobs":[{
            "id":21,"run_id":11,"run_attempt":1,"name":"matrix.leg.name",
            "status":"completed","conclusion":"skipped","steps":[]
        }]})
        .to_string(),
    )
    .unwrap();
    let unexpanded = managed_plan("good", &restored);
    assert_eq!(unexpanded["skip"], ",test,", "{unexpanded}");
    assert!(unexpanded["jobs"][0]["legs"][0]["log"]
        .as_str()
        .unwrap()
        .contains("/runs/10/"));

    fs::write(
        &first_attempt,
        json!({"total_count":1,"jobs":[{
            "id":21,"run_id":11,"run_attempt":1,"name":"test",
            "status":"completed","conclusion":"failure",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
        }]})
        .to_string(),
    )
    .unwrap();
    let signature = managed_state.lock().unwrap().envelopes[key]["signature"].clone();
    let failure = json!({"key":key,"signature":signature});
    fs::write(
        dir.0.join("log11"),
        format!("2026-01-01T00:00:00.000Z stoop: ci-fail-v1 {failure}\n"),
    )
    .unwrap();
    let contradicted = managed_plan("good", &restored);
    assert_eq!(contradicted["skip"], ",", "{contradicted}");
    assert_eq!(
        contradicted["jobs"][0]["legs"][0]["reason"],
        "pass-contradicted"
    );
    fs::remove_file(dir.0.join("log11")).unwrap();
    let missing_failure = managed_plan("good", &restored);
    assert_eq!(missing_failure["skip"], ",", "{missing_failure}");
    assert_eq!(
        missing_failure["jobs"][0]["legs"][0]["reason"],
        "later-outcome-unknown"
    );
    fs::remove_file(first_attempt).unwrap();

    // A rerun may omit a successful first-attempt job or carry a copy.
    let mut producer_rerun = old_run.clone();
    producer_rerun["run_attempt"] = json!(2);
    fs::write(dir.0.join("run"), producer_rerun.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[producer_rerun]}).to_string(),
    )
    .unwrap();
    let original_jobs = fs::read(dir.0.join("jobs")).unwrap();
    fs::write(dir.0.join("jobs10-attempt1"), &original_jobs).unwrap();
    fs::write(
        dir.0.join("jobs"),
        json!({"total_count":1,"jobs":[{
            "id":24,"run_id":10,"run_attempt":2,"name":"other",
            "status":"completed","conclusion":"success","steps":[]
        }]})
        .to_string(),
    )
    .unwrap();
    let absent_copy = managed_plan("good", &restored);
    assert_eq!(absent_copy["skip"], ",test,", "{absent_copy}");
    fs::write(
        dir.0.join("jobs"),
        json!({"total_count":1,"jobs":[{
            "id":24,"run_id":10,"run_attempt":2,"name":"test",
            "status":"completed","conclusion":"success",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
        }]})
        .to_string(),
    )
    .unwrap();
    let copied = managed_plan("good", &restored);
    assert_eq!(copied["skip"], ",test,", "{copied}");
    fs::write(
        dir.0.join("jobs10-attempt1"),
        json!({"total_count":1,"jobs":[{
            "id":20,"run_id":10,"run_attempt":1,"name":"matrix.leg.name",
            "status":"completed","conclusion":"skipped","steps":[]
        }]})
        .to_string(),
    )
    .unwrap();
    let only_second_attempt = managed_plan("good", &restored);
    assert_eq!(only_second_attempt["skip"], ",", "{only_second_attempt}");
    fs::remove_file(dir.0.join("jobs10-attempt1")).unwrap();
    fs::write(dir.0.join("jobs"), original_jobs).unwrap();
    fs::write(dir.0.join("run"), old_run.to_string()).unwrap();

    // A later job can fail for another command. Its passing receipt must
    // still exist at the final read, even if the older producer survives.
    let second_stderr = String::from_utf8(second.stderr).unwrap();
    let later_receipt = second_stderr
        .lines()
        .find(|l| l.starts_with("stoop: ci-pass-v1 "))
        .unwrap();
    let mut later_run = newer_run.clone();
    later_run["head_sha"] = json!(old);
    later_run["conclusion"] = json!("failure");
    fs::write(dir.0.join("run11"), later_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[later_run, old_run]}).to_string(),
    )
    .unwrap();
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"failure","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]}]}).to_string()).unwrap();
    fs::write(
        dir.0.join("log11"),
        format!("2026-01-01T00:00:00.000Z {later_receipt}\n"),
    )
    .unwrap();
    let calls = dir.0.join("gh-calls");
    fs::write(&calls, "").unwrap();
    let retained = managed_plan("repeated-producer", &restored);
    assert_eq!(retained["skip"], ",test,", "{retained}");
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "20"));
    let removed = managed_plan("later-producer-removed", &restored);
    assert_eq!(removed["skip"], ",", "{removed}");
    assert_eq!(
        removed["jobs"][0]["legs"][0]["reason"],
        "hosted pass unavailable or contested"
    );
    assert!(managed_state.lock().unwrap().candidate_reads >= 2);
    let removed_batch = managed_plan("batch-later-producer-removed", &restored);
    assert_eq!(removed_batch["jobs"], removed["jobs"]);
    assert_eq!(removed_batch["pass_lookup"]["revalidation_keys"], 1);
    assert_eq!(managed_state.lock().unwrap().batches.len(), 2);
    fs::write(dir.0.join("run11"), newer_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[newer_run, old_run]}).to_string(),
    )
    .unwrap();

    // Only a cancelled job with an explicit empty steps list and a confirmed
    // unassigned runner can be ignored.
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"cancelled","runner_id":null,"steps":[]}]}).to_string()).unwrap();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    assert_eq!(plan(&restored, false)["skip"], ",test,");
    assert!(!fs::read_to_string(dir.0.join("gh-calls"))
        .unwrap()
        .contains("/actions/jobs/21/logs"));
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"cancelled","runner_id":42,"steps":[]}]}).to_string()).unwrap();
    fs::remove_file(dir.0.join("log11")).unwrap();
    let missing = plan(&restored, false);
    assert_eq!(missing["skip"], ",", "{missing}");
    assert_eq!(
        missing["jobs"][0]["legs"][0]["reason"],
        "GitHub job log: not found"
    );
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"success","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]}]}).to_string()).unwrap();
    fs::write(dir.0.join("log11"), &newer_log).unwrap();

    // The newer local recording has no hosted producer. Managed planning
    // must run the check, while the local store below can verify both runs.
    fs::write(&calls, "").unwrap();
    let unpublished = managed_plan("good", &restored);
    assert_eq!(unpublished["skip"], ",", "{unpublished}");
    assert_eq!(
        unpublished["jobs"][0]["legs"][0]["reason"],
        "later-outcome-unknown"
    );
    let requests = fs::read_to_string(&calls).unwrap();
    assert!(!requests.contains("/logs"), "{requests}");
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "21"));
    assert!(!managed_state.lock().unwrap().proof_read);

    let selected = plan(&restored, false);
    assert_eq!(selected["skip"], ",test,", "{selected}");
    assert_eq!(
        selected["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );

    fs::write(
        dir.0.join("log11"),
        format!("2026-01-01T00:00:00.000Z stoop: run {key}: no pass\n"),
    )
    .unwrap();
    fs::write(&calls, "").unwrap();
    let unknown = plan(&restored, false);
    assert_eq!(unknown["skip"], ",", "{unknown}");
    assert_eq!(
        unknown["jobs"][0]["legs"][0]["reason"],
        "later-outcome-unknown"
    );
    assert!(!fs::read_to_string(&calls)
        .unwrap()
        .contains("/actions/jobs/20/logs"));

    // Compare the earlier failure before considering a later unknown retry.
    let signature = managed_state.lock().unwrap().envelopes[key]["signature"].clone();
    let failure = json!({"key":key,"signature":signature});
    fs::write(
        dir.0.join("log11"),
        format!("2026-01-01T00:00:00.000Z stoop: ci-fail-v1 {failure}\n2026-01-01T00:00:00.001Z stoop: run {key}: no pass\n"),
    )
    .unwrap();
    fs::write(&calls, "").unwrap();
    let contradicted = managed_plan("good", &restored);
    assert_eq!(contradicted["skip"], ",", "{contradicted}");
    assert_eq!(
        contradicted["jobs"][0]["legs"][0]["reason"],
        "pass-contradicted"
    );
    assert!(managed_state
        .lock()
        .unwrap()
        .receipt_reads
        .iter()
        .flatten()
        .any(|id| id["job_id"] == "20"));

    // The older pass read a tracked file whose content differs in this newer
    // checkout, so a different failure signature cannot veto that pass.
    fs::write(dir.0.join("log11"), format!("2026-01-01T00:00:00.000Z stoop: run {key}: no pass\n2026-01-01T00:00:00.001Z stoop: ci-fail-v1 {{\"key\":\"{key}\",\"signature\":\"s-{}\"}}\n", "a".repeat(64))).unwrap();
    let different_failure = plan(&restored, false);
    assert_eq!(different_failure["skip"], ",test,", "{different_failure}");
    assert_eq!(
        different_failure["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );

    // Hash inequality without a changed content-read input cannot authorize reuse.
    newer_run["head_sha"] = json!(restored);
    fs::write(dir.0.join("run11"), newer_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[newer_run, old_run]}).to_string(),
    )
    .unwrap();
    let same_input_failure = plan(&restored, false);
    assert_eq!(same_input_failure["skip"], ",", "{same_input_failure}");
    let managed_same_input_failure = managed_plan("same-input-failure", &restored);
    assert_eq!(
        managed_same_input_failure["skip"], ",",
        "{managed_same_input_failure}"
    );
    assert_eq!(
        same_input_failure["jobs"][0]["legs"][0]["reason"],
        "later-outcome-unknown"
    );

    // An unrelated command failure in the same newer job is not a veto.
    let other = format!("sh-{}", "f".repeat(20));
    fs::write(dir.0.join("log11"), format!("2026-01-01T00:00:00.000Z stoop: run {other}: no pass\n2026-01-01T00:00:00.001Z stoop: ci-fail-v1 {{\"key\":\"{other}\",\"signature\":\"s-{}\"}}\n", "a".repeat(64))).unwrap();
    let unrelated_failure = plan(&restored, false);
    assert_eq!(unrelated_failure["skip"], ",test,", "{unrelated_failure}");

    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[old_run]}).to_string(),
    )
    .unwrap();
    // The planner consults the courier for a missing local proof. A
    // successful job alone cannot leave a skip in its absence.
    let saved = dir.0.join("saved-store");
    fs::rename(&store, &saved).unwrap();
    assert_eq!(plan(&restored, false)["skip"], ",");
    if store.exists() {
        fs::remove_dir_all(&store).unwrap();
    }
    fs::rename(&saved, &store).unwrap();
    assert_eq!(plan(&restored, true)["skip"], ",");
    // The same checkout, log and digest on a different attempt do not
    // constitute a recording by that attempt.
    for file in ["run", "runs", "jobs"] {
        let file = dir.0.join(file);
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("\"run_attempt\":1"));
        fs::write(file, text.replace("\"run_attempt\":1", "\"run_attempt\":2")).unwrap();
    }
    assert_eq!(plan(&restored, false)["skip"], ",");
    for file in ["run", "runs", "jobs"] {
        let file = dir.0.join(file);
        let text = fs::read_to_string(&file).unwrap();
        fs::write(file, text.replace("\"run_attempt\":2", "\"run_attempt\":1")).unwrap();
    }
    fs::remove_file(&log).unwrap();
    assert_eq!(plan(&restored, false)["skip"], ",");
    fs::write(&log, recorded).unwrap();
    let complete_jobs = fs::read(dir.0.join("jobs")).unwrap();
    let mut incomplete: Value = serde_json::from_slice(&complete_jobs).unwrap();
    incomplete["jobs"][0]["steps"] = json!([]);
    fs::write(dir.0.join("jobs"), incomplete.to_string()).unwrap();
    let missing_step = plan(&restored, false);
    assert_eq!(missing_step["skip"], ",", "{missing_step}");
    fs::write(dir.0.join("jobs"), complete_jobs).unwrap();
    fs::write(root.join("input"), "").unwrap();
    let changed = plan(&commit(), false);
    assert_eq!(changed["skip"], ",", "{changed}");

    // A workflow change rules out all recordings before hosted lookups or logs.
    fs::write(
        root.join(path),
        fs::read_to_string(root.join(path))
            .unwrap()
            .replace("name: Check\n", "name: Changed\n"),
    )
    .unwrap();
    let changed_workflow = commit();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let changed = managed_plan("good", &changed_workflow);
    assert_eq!(changed["skip"], ",", "{changed}");
    assert!(managed_state.lock().unwrap().batches.is_empty());
    assert_eq!(
        changed["jobs"][0]["legs"][0]["reason"],
        "workflow changed or source unavailable"
    );
    assert_eq!(managed_state.lock().unwrap().candidate_reads, 0);
    assert!(!fs::read_to_string(dir.0.join("gh-calls"))
        .unwrap()
        .contains("/logs"));

    // A changed newer workflow cannot supply a pass, but its failed job
    // remains a veto when an older workflow can supply one.
    fs::write(
        root.join(path),
        fs::read_to_string(root.join(path))
            .unwrap()
            .replace("name: Changed\n", "name: Check\n"),
    )
    .unwrap();
    fs::write(root.join("input"), first).unwrap();
    let restored_workflow = commit();
    let eligible = plan(&restored_workflow, false);
    assert_eq!(eligible["skip"], ",test,", "{eligible}");
    newer_run["head_sha"] = json!(changed_workflow);
    fs::write(dir.0.join("run11"), newer_run.to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[newer_run, old_run]}).to_string(),
    )
    .unwrap();
    fs::write(dir.0.join("jobs11"), json!({"total_count":1,"jobs":[{"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"failure","steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]}]}).to_string()).unwrap();
    fs::write(
        dir.0.join("log11"),
        format!("2026-01-01T00:00:00.000Z stoop: run {key}: no pass\n"),
    )
    .unwrap();
    fs::write(&calls, "").unwrap();
    let veto = plan(&restored_workflow, false);
    assert_eq!(veto["skip"], ",", "{veto}");
    assert_eq!(
        veto["jobs"][0]["legs"][0]["reason"],
        "later-outcome-unknown"
    );
    assert!(!fs::read_to_string(&calls)
        .unwrap()
        .contains("/actions/jobs/20/logs"));

    // Once a newer recording proves the leg, an older ambiguity is irrelevant.
    fs::write(dir.0.join("jobs11"), json!({"total_count":2,"jobs":[
        {"id":21,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"cancelled","steps":[]},
        {"id":24,"run_id":11,"run_attempt":1,"name":"test","status":"completed","conclusion":"cancelled","steps":[]}
    ]}).to_string()).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[old_run, newer_run]}).to_string(),
    )
    .unwrap();
    fs::write(dir.0.join("gh-calls"), "").unwrap();
    let newest = plan(&restored_workflow, false);
    assert_eq!(newest["skip"], ",test,", "{newest}");
    let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
    assert!(!calls.contains("/actions/jobs/21/logs"));
    assert!(!calls.contains("/actions/jobs/24/logs"));

    drop(UnixStream::connect(&socket).unwrap());
    worker.join().unwrap();
    drop(UnixStream::connect(&managed_socket).unwrap());
    managed_worker.join().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn dynamic_reuse_witnesses_omit_only_matching_legs() {
    dynamic_fixture("reuse");
}

#[cfg(target_os = "linux")]
#[test]
fn dynamic_recorded_proofs_select_partial_then_full_and_reject_changed_leg() {
    dynamic_fixture("recorded");
}

#[cfg(target_os = "linux")]
#[test]
fn overlapping_blob_reads_keep_each_leg_bound_to_its_recording() {
    dynamic_fixture("overlap");
}

#[cfg(target_os = "linux")]
#[test]
fn bulk_receipts_prove_twenty_four_recordings_and_refuse_transport_failures() {
    dynamic_fixture("slow");
}

#[cfg(target_os = "linux")]
#[test]
fn managed_planning_gives_each_leg_a_turn_and_rechecks_survivors_after_throttling() {
    dynamic_fixture("turns");
}

#[cfg(target_os = "linux")]
#[test]
fn repeated_checkout_only_paths_bind_each_receipt_to_its_proof() {
    dynamic_fixture("checkout");
}

#[test]
fn missing_receipts_incomplete_indexes_and_local_refusals_never_remove_a_leg() {
    dynamic_fixture("refused");
}

fn dynamic_fixture(mode: &str) {
    let dir =
        Scratch(std::env::temp_dir().join(format!("stoop-dyn-{mode}-{}", std::process::id())));
    // Only the slow fixture tests elapsed time. Refusal cases coordinate
    // through the fake services, independently of process startup latency.
    let budget = if mode == "slow" { "8" } else { "180" };
    let root = dir.0.join("checkout");
    let store = dir.0.join("store");
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(&root)
            .env_clear()
            .env("HOME", &dir.0)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example/project",
    ]);
    let workflow = ".github/workflows/ci.yml";
    let runner = if cfg!(target_arch = "aarch64") {
        "ubuntu-24.04-arm"
    } else {
        "ubuntu-24.04"
    };
    let check = match mode {
        "checkout" => "if grep -q optional input; then cat .env.zzprivate >/dev/null 2>&1 || :; fi",
        "turns" => "cat input >/dev/null",
        _ => "test -s input",
    };
    let text = format!(
        r#"name: CI
on: push
jobs:
  stoop-plan:
    runs-on: ubuntu-latest
    outputs:
      skip: ${{{{ steps.plan.outputs.skip }}}}
      report: ${{{{ steps.plan.outputs.report }}}}
      matrix-test: ${{{{ steps.plan.outputs.matrix-test }}}}
    steps:
      - id: plan
        shell: bash
        run: stoop plan --ci --format github --matrix test=matrix.json --budget {budget} --neutral-setup test --setup-input setup.sh
  test:
    name: Part ${{{{ matrix.leg.id }}}}
    needs: [stoop-plan]
    if: ${{{{ !cancelled() && needs.stoop-plan.result == 'success' && !contains(needs.stoop-plan.outputs.skip, ',test,') }}}}
    runs-on: {runner}
    strategy:
      matrix: ${{{{ fromJSON(needs.stoop-plan.outputs.matrix-test) }}}}
    env:
      STOOP_MATRIX_CONTEXT: ${{{{ toJSON(matrix) }}}}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: jwaldrip/stoop@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          scope: test
          matrix: ${{{{ toJSON(matrix.leg.id) }}}}
      - name: Read the container ID
        shell: bash
        run: docker inspect -f '{{{{.State.Pid}}}}' emulator
      - name: Check input
        shell: stoop sh {{0}}
        run: |
          {check}
          printf 'checked\n'
"#
    );
    fs::write(root.join(workflow), text).unwrap();
    fs::write(root.join("input"), "first").unwrap();
    fs::write(root.join("setup.sh"), "echo prepare\n").unwrap();
    fs::write(
        dir.0.join("script"),
        format!("{check}\nprintf 'checked\\n'\n"),
    )
    .unwrap();
    fs::write(dir.0.join("event"), "{}").unwrap();
    git(&["add", "."]);
    git(&["commit", "-qm", "fixture"]);
    let old = git(&["rev-parse", "HEAD"]);
    let legs = if matches!(mode, "slow" | "turns") {
        (0..24)
            .map(|i| json!({"leg":{"id":format!("role-{i}"),"install":"one"}}))
            .collect()
    } else if mode == "checkout" {
        vec![
            json!({"leg":{"id":"a","install":"one"}}),
            json!({"leg":{"id":"b","install":"two"}}),
        ]
    } else {
        vec![
            json!({"leg":{"id":"a","install":"one"}}),
            json!({"leg":{"id":"b","install":"two"}}),
            json!({"leg":{"id":"c","install":"three"}}),
        ]
    };
    let stoop = || {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&root)
            .env("HOME", &dir.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("PATH", format!("{}:/usr/bin:/bin", dir.0.display()))
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_EVENT_PATH", dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{workflow}@refs/heads/feature"),
            );
        c
    };
    let managed_socket = dir.0.join("managed.sock");
    let (managed_state, managed_worker) = managed_relay(&managed_socket);
    let mut expected_uses = Vec::new();
    let mut checkout_sha = String::new();
    let mut checkout_hashes = Vec::new();
    let recording = |leg: &Value, sha: &str| {
        let mut cmd = stoop();
        cmd.env("GITHUB_JOB", "test")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_EVENT_NAME", "merge_group")
            .env("GITHUB_SHA", sha)
            .env("GITHUB_WORKFLOW_SHA", sha)
            .env("STOOP_MATRIX", leg["leg"]["id"].to_string())
            .env("STOOP_MATRIX_CONTEXT", leg.to_string())
            .arg("sh")
            .arg(dir.0.join("script"));
        cmd
    };
    let hosted = |leg: &Value, sha: &str, run_id: &str| {
        let mut cmd = recording(leg, sha);
        cmd.env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &managed_socket)
            .env("GITHUB_RUN_ID", run_id);
        cmd
    };
    for (index, leg) in legs.iter().enumerate() {
        if mode == "refused" {
            break;
        }
        if mode == "recorded" {
            let local = recording(leg, &old)
                .env("GITHUB_RUN_ID", "11")
                .env("STOOP_STORE", dir.0.join("unshared"))
                .output()
                .unwrap();
            let local_log = String::from_utf8(local.stderr).unwrap();
            assert!(local.status.success(), "{local_log}");
            let receipt = local_log
                .lines()
                .find(|line| line.starts_with("stoop: ci-pass-v2 "))
                .unwrap_or_else(|| panic!("{local_log}"));
            fs::write(
                dir.0.join(format!("log{}", 30 + index)),
                format!("2026-01-01T00:00:00.001Z {receipt}\n"),
            )
            .unwrap();
        }
        let recorded = hosted(leg, &old, "10").output().unwrap();
        assert!(
            recorded.status.success(),
            "{}",
            String::from_utf8_lossy(&recorded.stderr)
        );
        let stderr = String::from_utf8(recorded.stderr).unwrap();
        let receipt = stderr
            .lines()
            .find(|line| line.starts_with("stoop: ci-pass-v2 "))
            .unwrap_or_else(|| panic!("{stderr}"));
        let key = receipt.split_ascii_whitespace().nth(4).unwrap();
        expected_uses.push(use_request(&managed_state.lock().unwrap().envelopes[key]));
        fs::write(
            dir.0.join(format!("log{}", 20 + index)),
            format!("2026-01-01T00:00:00.001Z {receipt}\n"),
        )
        .unwrap();
    }
    if mode == "checkout" {
        // Only runs 11 and 12 on leg a look for the protected file. Run 10
        // reads just the tracked input for both legs, which the consumer restores.
        let leg = &legs[0];
        let id = leg["leg"]["id"].as_str().unwrap();
        let key = expected_uses[0]["key"].as_str().unwrap();
        fs::write(root.join("input"), "optional").unwrap();
        git(&["commit", "-qam", "look for optional settings"]);
        checkout_sha = git(&["rev-parse", "HEAD"]);
        // An untracked protected file still requires checkout comparison.
        fs::write(root.join(".env.zzprivate"), "private fixture").unwrap();
        let mut later = Vec::new();
        for (run_id, job_id) in [("11", 30), ("12", 40)] {
            managed_state.lock().unwrap().scenario = "force-miss".into();
            let result = stoop()
                .env("GITHUB_JOB", "test")
                .env("GITHUB_RUN_ATTEMPT", "1")
                .env("GITHUB_EVENT_NAME", "merge_group")
                .env("GITHUB_SHA", &checkout_sha)
                .env("GITHUB_WORKFLOW_SHA", &checkout_sha)
                .env("STOOP_MATRIX", json!(id).to_string())
                .env("STOOP_MATRIX_CONTEXT", leg.to_string())
                .env("STOOP_PASS_SEALED", "1")
                .env("STOOP_PASS_MODE", "on")
                .env("STOOP_PASS", &managed_socket)
                .env("GITHUB_RUN_ID", run_id)
                .env("STOOP_STORE", dir.0.join(format!("producer-{run_id}")))
                .arg("sh")
                .arg(dir.0.join("script"))
                .output()
                .unwrap();
            let stderr = String::from_utf8(result.stderr).unwrap();
            assert!(result.status.success(), "{stderr}");
            let receipt = stderr
                .lines()
                .find(|line| line.starts_with("stoop: ci-pass-v2 "))
                .unwrap_or_else(|| panic!("{stderr}"));
            fs::write(
                dir.0.join(format!("log{job_id}")),
                format!("2026-01-01T00:00:00.001Z {receipt}\n"),
            )
            .unwrap();
            later.push(
                managed_state
                    .lock()
                    .unwrap()
                    .second_envelope
                    .take()
                    .unwrap(),
            );
        }
        fs::remove_file(root.join(".env.zzprivate")).unwrap();
        let mut state = managed_state.lock().unwrap();
        let first = &later[0];
        assert_eq!(first["key"], key);
        assert_eq!(later[1]["key"], key);
        assert_eq!(first["signature"], later[1]["signature"]);
        assert_ne!(first["pathset"], state.envelopes[key]["pathset"]);
        checkout_hashes = later
            .iter()
            .map(|entry| entry["proof_hash"].as_str().unwrap().to_owned())
            .collect();
        state.extra_candidates.insert(
            key.to_owned(),
            vec![json!({
                "signature":first["signature"], "pathset":first["pathset"],
                "content":first["content"], "proof_hash":first["proof_hash"],
                "origin":{"run_id":"11","run_attempt":1}, "contested_by":null,
                "producers":[{"origin":{"run_id":"12","run_attempt":1},"proof_hash":later[1]["proof_hash"]}]
            })],
        );
        fs::write(root.join("input"), "first").unwrap();
        git(&["commit", "-qam", "restore tracked input"]);
    }
    let now = Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .unwrap();
    let run = json!({"id":10,"path":workflow,"workflow_id":5,"head_sha":old,"run_attempt":1,"status":"completed","conclusion":"success","event":"merge_group","created_at":String::from_utf8(now.stdout).unwrap().trim(),"repository":{"id":1},"head_repository":{"id":1}});
    for (name, data) in [
        ("repo", json!({"id":1,"full_name":"example/project"})),
        (
            "current",
            json!({"id":99,"workflow_id":5,"path":workflow,"repository":{"id":1}}),
        ),
        ("workflow", json!({"id":5,"path":workflow})),
        ("run", run.clone()),
        ("runs", json!({"total_count":1,"workflow_runs":[run]})),
    ] {
        fs::write(dir.0.join(name), data.to_string()).unwrap();
    }
    let write_history = |file: &str, run_id: usize, first_job: usize, count: usize| {
        let jobs: Vec<_> = (0..count).map(|i| json!({
            "id":first_job+i,"run_id":run_id,"run_attempt":1,
            "name":format!("Part {}", legs[i]["leg"]["id"].as_str().unwrap()),
            "status":"completed","conclusion":"success",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
        })).collect();
        fs::write(
            dir.0.join(file),
            json!({"total_count":count,"jobs":jobs}).to_string(),
        )
        .unwrap();
    };
    let write_jobs = |count| write_history("jobs", 10, 20, count);
    write_jobs(legs.len().min(2));
    let gh = dir.0.join("gh");
    fs::write(
        &gh,
        r#"#!/bin/sh
printf '%s\n' "$6" >> "$HOME/gh-calls"
case "$6" in
  /rate_limit) if [ -f "$HOME/rate" ]; then exec cat "$HOME/rate"; fi
    printf '{"resources":{"core":{"limit":5000,"remaining":5000}}}\n'; exit 0;;
  */actions/jobs/*/logs)
    [ -z "$STOOP_TEST_MANAGED" ] || exit 97
    [ "$7" = --allow-escape-sequences ] || exit 2
    id=${6%/logs}; name=log${id##*/}
    if [ ! -f "$HOME/$name" ]; then printf '{"status":"404"}\n'; exit 1; fi;;
  */actions/runs/1[2-9]/attempts/[12]/jobs\?*) id=${6##*/runs/}; name=jobs${id%%/*};;
  */actions/runs/11/attempts/1/jobs\?*) if [ -f "$HOME/jobs11" ]; then name=jobs11; else name=jobs; fi;;
  */actions/runs/10/attempts/1/jobs\?*) name=jobs;;
  */actions/runs/9/attempts/1/jobs\?*) name=jobs9;;
  */actions/workflows/5/runs\?*) name=runs;;
  */actions/workflows/5) name=workflow;;
  */actions/runs/99) name=current;;
  */actions/runs/1[2-9]) name=run${6##*/};;
  */actions/runs/11) if [ -f "$HOME/run11" ]; then name=run11; else name=run; fi;;
  */actions/runs/10) name=run;;
  */actions/runs/9) name=run9;;
  /repos/example/project) name=repo;;
  *) exit 1;;
esac
exec cat "$HOME/$name"
"#,
    )
    .unwrap();
    fs::set_permissions(gh, fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir.0.join("peer.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let worker = std::thread::spawn(move || {
        for connection in listener.incoming() {
            let mut connection = connection.unwrap();
            let mut size = [0; 4];
            if connection.read_exact(&mut size).is_err() {
                break;
            }
            let mut data = vec![0; u32::from_be_bytes(size) as usize];
            connection.read_exact(&mut data).unwrap();
            let request: Value = serde_json::from_slice(&data).unwrap();
            assert_eq!(request["op"], "pass-find");
            let response = br#"{"status":"miss"}"#;
            connection
                .write_all(&(response.len() as u32).to_be_bytes())
                .unwrap();
            connection.write_all(response).unwrap();
        }
    });
    let matrix = root.join("matrix.json");
    let output = dir.0.join("output");
    let summary = dir.0.join("summary");
    let last_reach = std::cell::RefCell::new(None::<Value>);
    let last_timing = std::cell::RefCell::new(None::<Value>);
    let plan = |universe: &[Value], stale_shadow: bool, relay: Option<&std::path::Path>| {
        let current = git(&["rev-parse", "HEAD"]);
        fs::write(&matrix, json!({"include":universe}).to_string()).unwrap();
        fs::write(&output, "").unwrap();
        fs::write(&summary, "").unwrap();
        let mut cmd = stoop();
        cmd.env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_SHA", &current)
            .env("GITHUB_WORKFLOW_SHA", &current)
            .env("GITHUB_OUTPUT", &output)
            .env("GITHUB_STEP_SUMMARY", &summary)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &socket)
            .args([
                "plan",
                "--ci",
                "--format",
                "github",
                "--matrix",
                "test=matrix.json",
                "--budget",
                budget,
                "--neutral-setup",
                "test",
                "--setup-input",
                "setup.sh",
            ]);
        if stale_shadow {
            cmd.env("STOOP_SHADOW", "1");
        }
        if let Some(socket) = relay {
            cmd.env("STOOP_PASS_SEALED", "1")
                .env("STOOP_PASS_MODE", "on")
                .env("STOOP_PASS", socket)
                .env("STOOP_STORE", dir.0.join("managed-store"))
                .env("STOOP_TEST_MANAGED", "1");
        }
        if relay.is_some() {
            fs::write(dir.0.join("gh-calls"), "").unwrap();
        }
        let process = cmd.output().unwrap();
        if relay.is_some() {
            let calls = fs::read_to_string(dir.0.join("gh-calls")).unwrap();
            assert!(!calls.contains("/logs"), "{mode}: {calls}");
        }
        assert!(
            process.status.success(),
            "{}",
            String::from_utf8_lossy(&process.stderr)
        );
        let out = fs::read_to_string(&output).unwrap();
        assert!(out.len() <= 450 * 1024);
        let report: Value =
            serde_json::from_str(out.lines().find_map(|l| l.strip_prefix("report=")).unwrap())
                .unwrap();
        let stderr = String::from_utf8(process.stderr).unwrap();
        // Only a plan that used the hosted service reports its timing, and it
        // does so exactly when it reports its candidate counts.
        let timing = plan_timing(&stderr, "dynamic");
        assert_eq!(
            timing.is_some(),
            relay.is_some() && report.get("pass_lookup").is_some()
        );
        *last_timing.borrow_mut() = timing;
        let reach = plan_reach(&stderr, &report);
        assert_eq!(
            reach.is_some(),
            report.get("pass_lookup").is_some(),
            "{stderr}"
        );
        *last_reach.borrow_mut() = reach;
        // The eligibility receipt, not the scheduler's limited job output,
        // carries the matched command clock for the later run report.
        let receipts: Vec<Value> = stderr
            .lines()
            .filter_map(|s| s.strip_prefix("stoop: ci-plan-v1 "))
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(receipts.len(), universe.len());
        for (position, (receipt, row)) in receipts
            .iter()
            .zip(report["jobs"][0]["legs"].as_array().unwrap())
            .enumerate()
        {
            assert!(row.get("commands").is_none());
            let leg = &receipt["entry"];
            assert_eq!(leg["key"], row["key"]);
            assert_eq!(leg["decision"], row["decision"]);
            assert_eq!(leg["log"], row["log"]);
            assert_eq!(leg.get("reused"), row.get("reused"));
            assert_eq!(receipt["what_if"], false);
            if row["would_skip"] == true {
                assert!(leg["commands"][0]["ms"].is_u64(), "{leg}");
                if mode == "reuse" && row.get("reused").is_some() {
                    let state = managed_state.lock().unwrap();
                    let key = expected_uses[position]["key"].as_str().unwrap();
                    assert_eq!(
                        leg["commands"][0]["ms"],
                        state.envelopes[key]["duration_ms"]
                    );
                }
                if mode == "overlap" {
                    assert_eq!(leg["commands"][0]["key"], expected_uses[position]["key"]);
                }
                if matches!(mode, "slow" | "turns") {
                    let index = row["name"]
                        .as_str()
                        .unwrap()
                        .strip_prefix("Part role-")
                        .unwrap()
                        .parse::<usize>()
                        .unwrap();
                    assert_eq!(leg["commands"][0]["key"], expected_uses[index]["key"]);
                }
                assert!(leg["commands"][0]["key"]
                    .as_str()
                    .unwrap()
                    .starts_with("sh-"));
            } else {
                assert!(leg["commands"].is_null());
            }
        }
        let emitted = out
            .lines()
            .find_map(|l| l.strip_prefix("matrix-test="))
            .map(|s| serde_json::from_str::<Value>(s).unwrap());
        (report, emitted)
    };
    if mode == "reuse" {
        let mut replay_run: Value =
            serde_json::from_slice(&fs::read(dir.0.join("run")).unwrap()).unwrap();
        replay_run["id"] = json!(11);
        fs::write(dir.0.join("run11"), replay_run.to_string()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":1,"workflow_runs":[replay_run]}).to_string(),
        )
        .unwrap();
        write_history("jobs11", 11, 30, legs.len());
        for (index, leg) in legs.iter().enumerate() {
            managed_state.lock().unwrap().begin_plan("runtime-replay");
            let id = leg["leg"]["id"].as_str().unwrap();
            let replay = stoop()
                .env("STOOP_STORE", dir.0.join(format!("reuse-store-{index}")))
                .env("STOOP_PASS_SEALED", "1")
                .env("STOOP_PASS_MODE", "on")
                .env("STOOP_PASS", &managed_socket)
                .env("GITHUB_JOB", "test")
                .env("GITHUB_RUN_ID", "11")
                .env("GITHUB_RUN_ATTEMPT", "1")
                .env("GITHUB_CHECK_RUN_ID", (30 + index).to_string())
                .env("GITHUB_EVENT_NAME", "merge_group")
                .env("GITHUB_SHA", &old)
                .env("GITHUB_WORKFLOW_SHA", &old)
                .env("STOOP_MATRIX", json!(id).to_string())
                .env("STOOP_MATRIX_CONTEXT", leg.to_string())
                .arg("sh")
                .arg(dir.0.join("script"))
                .output()
                .unwrap();
            let stderr = String::from_utf8(replay.stderr).unwrap();
            assert!(replay.status.success(), "{stderr}");
            assert_eq!(replay.stdout, b"checked\n");
            let receipt = stderr
                .lines()
                .find(|line| line.starts_with("stoop: ci-reuse-v1 "))
                .unwrap_or_else(|| panic!("{stderr}"));
            let key = expected_uses[index]["key"].as_str().unwrap();
            let mut state = managed_state.lock().unwrap();
            assert!(state.uses.iter().any(|use_| use_["replay"] == true));
            let hash = state.envelopes[key]["proof_hash"].clone();
            state.reuses.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"11","run_attempt":1},
                    "proof_hash":hash,
                    "checkout":{"sha":old,"job_id":(30 + index).to_string()}
                })],
            );
            state.recorded_checkouts.insert(
                key.to_owned(),
                json!({"sha":old,"job_id":(20 + index).to_string()}),
            );
            fs::write(
                dir.0.join(format!("log{}", 30 + index)),
                format!("2026-01-01T00:00:00.001Z {receipt}\n"),
            )
            .unwrap();
        }
        managed_state.lock().unwrap().begin_plan("batch");
        let (full, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(full["skip"], ",test,", "{full}");
        assert!(emitted.is_none());
        assert_eq!(
            last_reach.borrow().as_ref().unwrap()["commands"]["eligible"],
            3
        );
        assert_eq!(
            last_reach.borrow().as_ref().unwrap()["revalidation"]["omitted_commands"],
            3
        );
        for (index, row) in full["jobs"][0]["legs"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            assert_eq!(row["decision"], "skip");
            assert_eq!(row["reused"], json!(["10/1"]));
            assert_eq!(
                row["log"],
                format!(
                    "https://github.com/example/project/actions/runs/11/job/{}",
                    30 + index
                )
            );
        }
        assert!(managed_state.lock().unwrap().uses.is_empty());

        // The same plan can revalidate a new recording alongside reuses.
        let leg = &legs[1];
        let id = leg["leg"]["id"].as_str().unwrap();
        let key = expected_uses[1]["key"].as_str().unwrap();
        managed_state.lock().unwrap().begin_plan("force-miss");
        let recorded = stoop()
            .env("STOOP_STORE", dir.0.join("reuse-mixed-recording"))
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &managed_socket)
            .env("GITHUB_JOB", "test")
            .env("GITHUB_RUN_ID", "11")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_EVENT_NAME", "merge_group")
            .env("GITHUB_SHA", &old)
            .env("GITHUB_WORKFLOW_SHA", &old)
            .env("STOOP_MATRIX", json!(id).to_string())
            .env("STOOP_MATRIX_CONTEXT", leg.to_string())
            .arg("sh")
            .arg(dir.0.join("script"))
            .output()
            .unwrap();
        let stderr = String::from_utf8(recorded.stderr).unwrap();
        assert!(recorded.status.success(), "{stderr}");
        let recorded_line = stderr
            .lines()
            .find(|line| line.starts_with("stoop: ci-pass-v2 "))
            .unwrap_or_else(|| panic!("{stderr}"));
        let saved_log = fs::read(dir.0.join("log31")).unwrap();
        fs::write(
            dir.0.join("log31"),
            format!("2026-01-01T00:00:00.001Z {recorded_line}\n"),
        )
        .unwrap();
        let mixed_use = {
            let mut state = managed_state.lock().unwrap();
            let new = state.second_envelope.take().unwrap();
            state.extra_producers.insert(
                key.to_owned(),
                vec![json!({
                    "origin":{"run_id":"11","run_attempt":1},
                    "proof_hash":new["proof_hash"]
                })],
            );
            use_request(&new)
        };
        managed_state.lock().unwrap().begin_plan("batch");
        let (mixed, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(mixed["skip"], ",test,", "{mixed}");
        assert!(emitted.is_none());
        assert_eq!(
            last_reach.borrow().as_ref().unwrap()["revalidation"]["omitted_commands"],
            3
        );
        assert_eq!(mixed["jobs"][0]["legs"][0]["reused"], json!(["10/1"]));
        assert!(mixed["jobs"][0]["legs"][1].get("reused").is_none());
        assert_eq!(mixed["jobs"][0]["legs"][2]["reused"], json!(["10/1"]));
        assert_eq!(managed_state.lock().unwrap().uses, [mixed_use]);
        {
            let mut state = managed_state.lock().unwrap();
            state.extra_producers.remove(key);
        }
        fs::write(dir.0.join("log31"), saved_log).unwrap();

        // One leg's receipt cannot authenticate another leg, even when their
        // jobs and original recordings all succeeded.
        let bad = fs::read(dir.0.join("log30")).unwrap();
        let good = fs::read(dir.0.join("log31")).unwrap();
        fs::write(dir.0.join("log31"), bad).unwrap();
        managed_state.lock().unwrap().begin_plan("batch");
        let (partial, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(partial["skip"], ",", "{partial}");
        assert_eq!(emitted.unwrap()["include"], json!([legs[1]]));
        assert_eq!(
            last_reach.borrow().as_ref().unwrap()["revalidation"]["omitted_commands"],
            2
        );
        assert_eq!(partial["jobs"][0]["legs"][0]["reused"], json!(["10/1"]));
        assert!(partial["jobs"][0]["legs"][1].get("reused").is_none());
        assert_eq!(partial["jobs"][0]["legs"][2]["reused"], json!(["10/1"]));
        assert!(managed_state.lock().unwrap().uses.is_empty());
        fs::write(dir.0.join("log31"), good).unwrap();
        drop(UnixStream::connect(&managed_socket).unwrap());
        managed_worker.join().unwrap();
        drop(UnixStream::connect(&socket).unwrap());
        worker.join().unwrap();
        return;
    }
    if mode == "refused" {
        let calls = dir.0.join("gh-calls");
        for (scenario, count, refused_proof) in [
            ("batch", 0, 0),
            ("batch-partial", 3, 0),
            ("batch-no-logs", 3, 3),
        ] {
            write_jobs(count);
            fs::write(&calls, "").unwrap();
            managed_state.lock().unwrap().begin_plan(scenario);
            let (report, remaining) = plan(&legs, false, Some(&managed_socket));
            assert_eq!(remaining.unwrap()["include"], json!(legs));
            let observed = last_reach.borrow();
            let reached = observed.as_ref().unwrap();
            assert_eq!(reached["legs"]["eligible"], 3);
            assert_eq!(reached["commands"]["eligible"], 3);
            assert_eq!(reached["legs"]["refused_local"], 3 - count);
            assert_eq!(reached["keys"]["listed"], count);
            assert_eq!(reached["github"]["logs"], 0);
            assert_eq!(reached["legs"]["refused_proof"], refused_proof);
            assert_eq!(report["pass_lookup"]["revalidation_requests"], 0);
            let requests = fs::read_to_string(&calls).unwrap();
            assert!(!requests.contains("/logs"), "{requests}");
            if scenario == "batch-partial" {
                assert_eq!(reached["keys"]["refused"], 3);
                assert_eq!(reached["keys"]["complete"], 0);
            }
            if scenario == "batch-no-logs" {
                for row in report["jobs"][0]["legs"].as_array().unwrap() {
                    assert_eq!(row["reason"], "managed receipt unavailable");
                }
                // Missing authenticated receipts must stop before proof blob
                // reads. Exercise the unreadable state separately.
                assert_eq!(managed_state.lock().unwrap().blob_reads, 0);
                drop(observed);
                managed_state
                    .lock()
                    .unwrap()
                    .begin_plan("receipts-unreadable");
                let (unreadable, remaining) = plan(&legs, false, Some(&managed_socket));
                assert_eq!(remaining.unwrap()["include"], json!(legs));
                for row in unreadable["jobs"][0]["legs"].as_array().unwrap() {
                    assert_eq!(row["reason"], "managed receipt unavailable");
                }
                assert_eq!(managed_state.lock().unwrap().blob_reads, 0);
            }
            assert!(managed_state.lock().unwrap().uses.is_empty());
        }

        // A missing intervening receipt can be cleared by its matching
        // successful blocking step, but the source still needs its receipt.
        let key = managed_state.lock().unwrap().batches[0][0].clone();
        let mut newer = run.clone();
        newer["id"] = json!(11);
        fs::write(dir.0.join("run11"), newer.to_string()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":2,"workflow_runs":[newer,run]}).to_string(),
        )
        .unwrap();
        write_history("jobs11", 11, 30, 1);
        fs::write(
            dir.0.join("log30"),
            format!("2026-01-01T00:00:00.001Z stoop: run {key}: no pass\n"),
        )
        .unwrap();
        let refused = || {
            managed_state.lock().unwrap().begin_plan("batch-no-logs");
            fs::write(&calls, "").unwrap();
            let (report, remaining) = plan(&legs, false, Some(&managed_socket));
            assert_eq!(remaining.unwrap()["include"], json!(legs));
            assert!(managed_state.lock().unwrap().uses.is_empty());
            assert!(!fs::read_to_string(&calls).unwrap().contains("/logs"));
            let mut requests = managed_state
                .lock()
                .unwrap()
                .receipt_reads
                .iter()
                .flatten()
                .map(|id| id["job_id"].as_str().unwrap().parse::<u64>().unwrap())
                .collect::<Vec<_>>();
            requests.sort_unstable();
            (report, requests, last_reach.borrow().clone().unwrap())
        };
        let (report, requests, reach) = refused();
        assert!(requests.contains(&30), "{requests:?}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "managed receipt unavailable"
        );
        assert_eq!(
            report["jobs"][0]["legs"][1]["reason"],
            "managed receipt unavailable"
        );

        // A tight remaining GitHub budget is not charged for receipt reads.
        let history = reach["github"]["history"].as_u64().unwrap();
        fs::write(
            dir.0.join("rate"),
            json!({"resources":{"core":{
                "limit": 5000, "remaining": 2500 + history + 1
            }}})
            .to_string(),
        )
        .unwrap();
        let (report, requests, reach) = refused();
        assert!(requests.contains(&30), "{requests:?}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "managed receipt unavailable"
        );
        assert_eq!(
            report["jobs"][0]["legs"][1]["reason"],
            "managed receipt unavailable"
        );
        assert_eq!(reach["github"]["logs"], 0);
        assert_eq!(reach["github"]["used"], history);
        assert!(
            reach["github"]["used"].as_u64().unwrap() <= reach["github"]["cap"].as_u64().unwrap()
        );

        // Each successful intervening step clears its own missing receipt.
        write_history("jobs11", 11, 30, 2);
        fs::write(
            dir.0.join("log31"),
            "2026-01-01T00:00:00.001Z unrelated step\n",
        )
        .unwrap();
        let allowance = |extra| {
            fs::write(
                dir.0.join("rate"),
                json!({"resources":{"core":{
                    "limit":5000,"remaining":2500 + history + extra
                }}})
                .to_string(),
            )
            .unwrap();
        };
        allowance(3_u64);
        let (report, requests, reach) = refused();
        assert!(
            requests.contains(&30) && requests.contains(&31),
            "{requests:?}"
        );
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "managed receipt unavailable"
        );
        assert_eq!(
            report["jobs"][0]["legs"][1]["reason"],
            "managed receipt unavailable"
        );
        assert_eq!(reach["github"]["logs"], 0);

        // B's history starts on a remote checkout. Receipt retrieval must
        // not consume the GitHub allowance needed for source comparison.
        let mut remote: Value =
            serde_json::from_slice(&fs::read(dir.0.join("jobs11")).unwrap()).unwrap();
        remote["jobs"].as_array_mut().unwrap().remove(0);
        remote["total_count"] = json!(1);
        fs::write(dir.0.join("jobs11"), remote.to_string()).unwrap();
        newer["head_sha"] = json!("f".repeat(40));
        fs::write(dir.0.join("run11"), newer.to_string()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":2,"workflow_runs":[newer,run]}).to_string(),
        )
        .unwrap();
        allowance(2_u64);
        let (_, requests, reach) = refused();
        assert!(requests.contains(&20), "{requests:?}");
        assert_eq!(reach["github"]["logs"], 0);
        assert!(
            reach["github"]["used"].as_u64().unwrap() <= reach["github"]["cap"].as_u64().unwrap()
        );

        // An empty terminal index disqualifies the same remote job
        // without spending any of the GitHub allowance on its checkout.
        managed_state.lock().unwrap().begin_plan("batch");
        let (report, _) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(
            report["jobs"][0]["legs"][1]["reason"],
            "no candidate: no usable hosted pass"
        );
        assert_eq!(
            last_reach.borrow().as_ref().unwrap()["github"]["sources"],
            0
        );
    }
    if mode == "checkout" {
        write_jobs(1);
        let mut runs = Vec::new();
        for (id, first_job) in [(12, 40), (11, 30)] {
            let mut newer = run.clone();
            newer["id"] = json!(id);
            newer["head_sha"] = json!(checkout_sha);
            fs::write(dir.0.join(format!("run{id}")), newer.to_string()).unwrap();
            write_history(&format!("jobs{id}"), id, first_job, 1);
            runs.push(newer);
        }
        let inspect = |universe: &[Value], history: &[Value], expected_waves: &[&[usize]]| {
            fs::write(
                dir.0.join("runs"),
                json!({"total_count":history.len(),"workflow_runs":history}).to_string(),
            )
            .unwrap();
            let calls = dir.0.join("gh-calls");
            fs::write(&calls, "").unwrap();
            managed_state.lock().unwrap().begin_plan("batch");
            let result = plan(universe, false, Some(&managed_socket));
            let requests = fs::read_to_string(calls).unwrap();
            assert!(!requests.contains("/logs"), "{requests}");
            let state = managed_state.lock().unwrap();
            let mut seen = std::collections::BTreeSet::new();
            for batch in &state.receipt_reads {
                assert!(!batch.is_empty() && batch.len() <= 256);
                for id in batch {
                    assert!(
                        seen.insert((
                            id["run_id"].as_str().unwrap().to_owned(),
                            id["run_attempt"].as_u64().unwrap(),
                            id["job_id"].as_str().unwrap().to_owned()
                        )),
                        "duplicate receipt {id}"
                    );
                }
            }
            for expected in expected_waves.iter().flat_map(|wave| wave.iter()) {
                assert!(
                    seen.iter().any(|(_, _, job)| job == &expected.to_string()),
                    "missing expected receipt {expected}: {seen:?}"
                );
            }
            result
        };
        let saved_log30 = fs::read(dir.0.join("log30")).unwrap();
        let saved_log40 = fs::read(dir.0.join("log40")).unwrap();
        let saved_log21 = fs::read(dir.0.join("log21")).unwrap();
        let key_a = expected_uses[0]["key"].as_str().unwrap();

        // Below pressure, there is no alternative to the disk check. Don't fetch run 11.
        let (report, remaining) = inspect(&legs[..1], &runs, &[&[40]]);
        assert_eq!(remaining.unwrap()["include"], json!(&legs[..1]));
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "unplannable: protected-disabled, step 1"
        );
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 1);
        assert!(managed_state.lock().unwrap().uses.is_empty());

        // Run 10 has a different list. Run 11 must now be read as an
        // intervening result, not as an independent source.
        runs.push(run.clone());
        let (report, remaining) = inspect(&legs[..1], &runs, &[&[40], &[30], &[20]]);
        assert!(remaining.is_none(), "{report}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["log"],
            "https://github.com/example/project/actions/runs/10/job/20"
        );
        assert_eq!(managed_state.lock().unwrap().uses, expected_uses[..1]);

        fs::write(
            dir.0.join("log30"),
            format!("2026-01-01T00:00:00.001Z stoop: run {key_a}: no pass\n"),
        )
        .unwrap();
        let (vetoed, remaining) = inspect(&legs[..1], &runs, &[&[40], &[30]]);
        assert_eq!(remaining.unwrap()["include"], json!(&legs[..1]));
        assert_eq!(
            vetoed["jobs"][0]["legs"][0]["reason"],
            "later-outcome-unknown"
        );
        assert!(managed_state.lock().unwrap().uses.is_empty());
        fs::write(dir.0.join("log30"), &saved_log30).unwrap();

        // Leg a has only protected runs 12 and 11; leg b is clean on run 10 (job 21).
        // Changing the GitHub allowance must not change either local decision.
        let run10_only_b = json!({"total_count":1,"jobs":[{
            "id":21,"run_id":10,"run_attempt":1,"name":"Part b",
            "status":"completed","conclusion":"success",
            "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
        }]});
        fs::write(dir.0.join("jobs"), run10_only_b.to_string()).unwrap();

        let (cheap, remaining) = inspect(&legs, &runs, &[&[21, 40]]);
        assert_eq!(remaining.unwrap()["include"], json!([legs[0]]));
        assert_eq!(
            cheap["jobs"][0]["legs"][0]["reason"],
            "unplannable: protected-disabled, step 1"
        );
        assert_eq!(cheap["jobs"][0]["legs"][1]["decision"], "skip");
        assert_eq!(
            cheap["jobs"][0]["legs"][1]["log"],
            "https://github.com/example/project/actions/runs/10/job/21"
        );
        assert_eq!(managed_state.lock().unwrap().uses, expected_uses[1..]);

        let history = last_reach.borrow().as_ref().unwrap()["github"]["history"]
            .as_u64()
            .unwrap();
        let rate = dir.0.join("rate");
        let set_allowance = |extra: u64| {
            fs::write(
                &rate,
                json!({"resources":{"core":{"limit":5000,"remaining":2500 + history + extra}}})
                    .to_string(),
            )
            .unwrap();
        };

        // Leave exactly three GitHub requests after metadata.
        set_allowance(3);
        let (boundary, remaining) = inspect(&legs, &runs, &[&[21, 40]]);
        assert_eq!(remaining.unwrap()["include"], json!([legs[0]]));
        assert_eq!(
            boundary["jobs"][0]["legs"][0]["reason"],
            "unplannable: protected-disabled, step 1"
        );
        assert_eq!(boundary["jobs"][0]["legs"][1]["decision"], "skip");
        assert_eq!(managed_state.lock().unwrap().uses, expected_uses[1..]);
        {
            let reach = last_reach.borrow();
            let reach = reach.as_ref().unwrap();
            assert_eq!(reach["github"]["logs"], 0);
            assert!(
                reach["github"]["used"].as_u64().unwrap()
                    <= reach["github"]["cap"].as_u64().unwrap()
            );
        }

        // With even less headroom the service can still verify both receipts.
        for extra in [1_u64, 2] {
            set_allowance(extra);
            let (pressured, remaining) = inspect(&legs, &runs, &[&[21]]);
            assert_eq!(remaining.unwrap()["include"], json!([legs[0]]));
            assert_eq!(pressured["skip"], ",");
            assert_eq!(pressured["jobs"][0]["legs"][0]["decision"], "run");
            assert_eq!(
                pressured["jobs"][0]["legs"][0]["reason"],
                "unplannable: protected-disabled, step 1"
            );
            assert_eq!(pressured["jobs"][0]["legs"][1]["decision"], "skip");
            assert_eq!(
                pressured["jobs"][0]["legs"][1]["log"],
                "https://github.com/example/project/actions/runs/10/job/21"
            );
            assert_eq!(managed_state.lock().unwrap().uses, expected_uses[1..]);
            let reach = last_reach.borrow();
            let reach = reach.as_ref().unwrap();
            assert_eq!(reach["github"]["logs"], 0);
            assert!(
                reach["github"]["used"].as_u64().unwrap()
                    <= reach["github"]["cap"].as_u64().unwrap()
            );
            assert_eq!(reach["github"]["cap"], history + extra);
            assert_eq!(reach["legs"]["unreached"]["github_requests"], 0);
            assert_eq!(reach["revalidation"]["omitted_commands"], 1);
            assert_eq!(reach["service"]["blobs"], 2);
        }

        // Keep the number of history reads fixed but remove run 11 as a
        // fallback to isolate the failed transfer from run 12.
        let jobs11 = dir.0.join("jobs11");
        let saved_jobs11 = fs::read(&jobs11).unwrap();
        let mut unavailable: Value = serde_json::from_slice(&saved_jobs11).unwrap();
        unavailable["jobs"][0]["conclusion"] = json!("failure");
        fs::write(&jobs11, unavailable.to_string()).unwrap();
        set_allowance(1);
        managed_state.lock().unwrap().withheld_blob = Some(checkout_hashes[1].clone());
        let (withheld, remaining) = inspect(&legs, &runs, &[&[40]]);
        assert_eq!(remaining.unwrap()["include"], json!([legs[0]]));
        assert_eq!(
            withheld["jobs"][0]["legs"][0]["reason"],
            "recorded proof unavailable"
        );
        assert_eq!(withheld["jobs"][0]["legs"][1]["decision"], "skip");
        assert_eq!(managed_state.lock().unwrap().uses, expected_uses[1..]);
        managed_state.lock().unwrap().withheld_blob = None;

        let saved_extra = managed_state.lock().unwrap().extra_candidates[key_a].clone();
        for label in ["pathset", "content", "signature", "source"] {
            {
                let mut state = managed_state.lock().unwrap();
                let entry = &mut state.extra_candidates.get_mut(key_a).unwrap()[0];
                match label {
                    "pathset" => {
                        entry["pathset"] = json!({
                            "id": format!("ps-{}", "0".repeat(64)),
                            "blob_hash": "0".repeat(64),
                        });
                    }
                    "content" => entry["content"] = json!(format!("c-{}", "a".repeat(64))),
                    "signature" => entry["signature"] = json!(format!("s-{}", "0".repeat(64))),
                    "source" => entry["producers"][0]["proof_hash"] = json!(checkout_hashes[0]),
                    _ => unreachable!(),
                }
            }
            let (mismatch, remaining) = inspect(&legs, &runs, &[&[40]]);
            assert_eq!(remaining.unwrap()["include"], json!([legs[0]]), "{label}");
            assert_eq!(
                mismatch["jobs"][0]["legs"][0]["reason"], "recorded proof unavailable",
                "{label}"
            );
            assert_eq!(
                mismatch["jobs"][0]["legs"][1]["decision"], "skip",
                "{label}"
            );
            assert_eq!(
                managed_state.lock().unwrap().uses,
                expected_uses[1..],
                "{label}"
            );
            managed_state
                .lock()
                .unwrap()
                .extra_candidates
                .insert(key_a.to_owned(), saved_extra.clone());
        }

        fs::write(&jobs11, saved_jobs11).unwrap();
        fs::write(
            dir.0.join("log21"),
            "2026-01-01T00:00:00.001Z unrelated step\n",
        )
        .unwrap();
        let (no_receipt, remaining) = inspect(&legs, &runs, &[&[21]]);
        assert_eq!(remaining.unwrap()["include"], json!(legs));
        assert_eq!(
            no_receipt["jobs"][0]["legs"][0]["reason"],
            "unplannable: protected-disabled, step 1"
        );
        assert_eq!(no_receipt["jobs"][0]["legs"][1]["decision"], "run");
        assert_eq!(
            no_receipt["jobs"][0]["legs"][1]["reason"],
            "managed receipt unavailable"
        );
        // Only a needs a blob. The missing receipt rejects b first.
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 1);
        assert!(managed_state.lock().unwrap().uses.is_empty());
        fs::write(dir.0.join("log21"), &saved_log21).unwrap();

        // Leg a needs all three receipts. Leg b has no successful source.
        let run10_a_and_failed_b = json!({"total_count":2,"jobs":[
            {
                "id":20,"run_id":10,"run_attempt":1,"name":"Part a",
                "status":"completed","conclusion":"success",
                "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"success"}]
            },
            {
                "id":21,"run_id":10,"run_attempt":1,"name":"Part b",
                "status":"completed","conclusion":"failure",
                "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
            }
        ]});
        fs::write(dir.0.join("jobs"), run10_a_and_failed_b.to_string()).unwrap();
        set_allowance(3);

        let (older_ok, remaining) = inspect(&legs, &runs, &[&[40], &[30], &[20]]);
        assert_eq!(remaining.unwrap()["include"], json!([legs[1]]));
        assert_eq!(older_ok["jobs"][0]["legs"][0]["decision"], "skip");
        assert_eq!(
            older_ok["jobs"][0]["legs"][0]["log"],
            "https://github.com/example/project/actions/runs/10/job/20"
        );
        assert_eq!(
            older_ok["jobs"][0]["legs"][1]["reason"],
            "no candidate: no successful prior job"
        );
        // Verifying both later receipts needs both later proofs, even
        // though they share a path list. Only the first is already cached.
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 3);
        assert_eq!(last_reach.borrow().as_ref().unwrap()["github"]["logs"], 0);
        assert_eq!(managed_state.lock().unwrap().uses, expected_uses[..1]);

        // A missing receipt on the newest candidate source still runs the leg:
        // there is nothing to verify that job against.
        let jobs12 = dir.0.join("jobs12");
        let original12 = fs::read(&jobs12).unwrap();
        fs::remove_file(dir.0.join("log40")).unwrap();
        let (unproven, _) = inspect(&legs, &runs, &[&[40]]);
        assert_eq!(
            unproven["jobs"][0]["legs"][0]["reason"],
            "managed receipt unavailable"
        );
        // A missing intervening receipt is safe only when the job succeeded and the
        // matching blocking step completed successfully or was skipped. A failed
        // non-blocking step keeps job 40 from being a source itself.
        for (job_conclusion, conclusion, skip) in [
            ("success", "success", true),
            ("success", "skipped", true),
            ("failure", "success", false),
            ("failure", "failure", false),
            ("failure", "timed_out", false),
            ("cancelled", "cancelled", false),
        ] {
            let mut job: Value = serde_json::from_slice(&original12).unwrap();
            job["jobs"][0]["conclusion"] = json!(job_conclusion);
            job["jobs"][0]["steps"][0]["conclusion"] = json!(conclusion);
            job["jobs"][0]["steps"].as_array_mut().unwrap().push(json!(
                {"number":4,"name":"Upload","status":"completed","conclusion":"failure"}
            ));
            fs::write(&jobs12, job.to_string()).unwrap();
            // A veto stops after the unreadable receipt; a skip goes on to verify the older passes.
            let waves: &[&[usize]] = if skip {
                &[&[40], &[30], &[20]]
            } else {
                &[&[40]]
            };
            let (report, _) = inspect(&legs, &runs, waves);
            assert_eq!(
                report["jobs"][0]["legs"][0]["decision"],
                if skip { "skip" } else { "run" },
                "{job_conclusion}/{conclusion}"
            );
        }
        // Only an absent receipt may fall back to step results. A receipt for
        // another matrix value, or one that can't be read, still vetoes.
        let mut clean: Value = serde_json::from_slice(&original12).unwrap();
        clean["jobs"][0]["steps"]
            .as_array_mut()
            .unwrap()
            .push(json!(
                {"number":4,"name":"Upload","status":"completed","conclusion":"failure"}
            ));
        fs::write(&jobs12, clean.to_string()).unwrap();
        for receipt in [
            json!({"status":"unreadable"}),
            json!({"status":"found","receipt":{
                "v":1,"job":"test","sha":checkout_sha,"leg":"l-other","outcomes":[],"sources":[]
            }}),
        ] {
            managed_state
                .lock()
                .unwrap()
                .receipt_overrides
                .insert("40".into(), receipt.clone());
            let (report, _) = inspect(&legs, &runs, &[&[40]]);
            assert_eq!(
                report["jobs"][0]["legs"][0]["reason"], "later-outcome-unknown",
                "{receipt}"
            );
        }
        // A cancelled job in which no step failed reported no verdict, so its
        // unreadable receipt cannot veto the older passes.
        let mut cancelled: Value = serde_json::from_slice(&original12).unwrap();
        cancelled["jobs"][0]["conclusion"] = json!("cancelled");
        cancelled["jobs"][0]["steps"][0]["conclusion"] = json!("cancelled");
        fs::write(&jobs12, cancelled.to_string()).unwrap();
        managed_state
            .lock()
            .unwrap()
            .receipt_overrides
            .insert("40".into(), json!({"status":"unreadable"}));
        let (report, _) = inspect(&legs, &runs, &[&[40], &[30], &[20]]);
        assert_eq!(report["jobs"][0]["legs"][0]["decision"], "skip");
        managed_state.lock().unwrap().receipt_overrides.remove("40");
        fs::write(&jobs12, &original12).unwrap();
        fs::write(dir.0.join("log40"), &saved_log40).unwrap();

        // Job 40 failed. Its receipt can contradict run 10, but never
        // authorize a skip. An unknown outcome stops before any blob read.
        let mut failed12: Value = serde_json::from_slice(&original12).unwrap();
        failed12["jobs"][0]["conclusion"] = json!("failure");
        failed12["jobs"][0]["steps"][0]["conclusion"] = json!("failure");
        fs::write(&jobs12, failed12.to_string()).unwrap();
        let fail_line = json!({"key": key_a, "signature": expected_uses[0]["signature"]});
        fs::write(
            dir.0.join("log40"),
            format!("2026-01-01T00:00:00.001Z stoop: ci-fail-v1 {fail_line}\n"),
        )
        .unwrap();
        let (contradicted, remaining) = inspect(&legs, &runs, &[&[40], &[30], &[20]]);
        assert_eq!(remaining.unwrap()["include"], json!(legs));
        assert_eq!(
            contradicted["jobs"][0]["legs"][0]["reason"],
            "pass-contradicted"
        );
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 2);
        assert!(managed_state.lock().unwrap().uses.is_empty());

        fs::write(
            dir.0.join("log40"),
            format!("2026-01-01T00:00:00.001Z stoop: run {key_a}: no pass\n"),
        )
        .unwrap();
        let (unknown, remaining) = inspect(&legs, &runs, &[&[40]]);
        assert_eq!(remaining.unwrap()["include"], json!(legs));
        assert_eq!(
            unknown["jobs"][0]["legs"][0]["reason"],
            "later-outcome-unknown"
        );
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 0);
        assert!(managed_state.lock().unwrap().uses.is_empty());

        fs::write(&jobs12, original12).unwrap();
        fs::write(dir.0.join("log40"), &saved_log40).unwrap();
        fs::write(
            dir.0.join("log30"),
            format!("2026-01-01T00:00:00.001Z stoop: run {key_a}: no pass\n"),
        )
        .unwrap();
        let (later_unknown, remaining) = inspect(&legs, &runs, &[&[40], &[30]]);
        assert_eq!(remaining.unwrap()["include"], json!(legs));
        assert_eq!(
            later_unknown["jobs"][0]["legs"][0]["reason"],
            "later-outcome-unknown"
        );
        assert_eq!(last_reach.borrow().as_ref().unwrap()["service"]["blobs"], 1);
        assert!(managed_state.lock().unwrap().uses.is_empty());
        fs::write(dir.0.join("log30"), &saved_log30).unwrap();
        let _ = fs::remove_file(&rate);
    }
    if mode == "turns" {
        write_jobs(legs.len());
        let keys: Vec<_> = expected_uses
            .iter()
            .map(|entry| entry["key"].as_str().unwrap())
            .collect();
        let calls = dir.0.join("gh-calls");
        let check = |scenario: &str,
                     kept: std::ops::Range<usize>,
                     refresh: &[&[&str]],
                     rounds: &[&[usize]]| {
            managed_state.lock().unwrap().begin_plan(scenario);
            fs::write(&calls, "").unwrap();
            let (report, emitted) = plan(&legs, false, Some(&managed_socket));
            let reach = last_reach.borrow().clone().unwrap();
            let state = managed_state.lock().unwrap();
            assert_eq!(state.candidate_reads, 0);
            assert_eq!(state.batches[0], keys[..16]);
            assert_eq!(state.batches[1], keys[16..]);
            assert_eq!(state.batches.len(), 2 + refresh.len(), "{scenario}");
            for (actual, expected) in state.batches[2..].iter().zip(refresh) {
                assert_eq!(actual.as_slice(), *expected, "{scenario}");
            }
            assert_eq!(
                report["pass_lookup"]["revalidation_requests"],
                refresh.len()
            );
            assert_eq!(state.uses.len(), kept.len(), "{scenario}: {report}");
            let mut remaining = Vec::new();
            for (i, leg) in legs.iter().enumerate() {
                let row = &report["jobs"][0]["legs"][i];
                if kept.contains(&i) {
                    assert_eq!(row["decision"], "skip", "{scenario}: {row}");
                    assert_eq!(
                        row["log"],
                        format!(
                            "https://github.com/example/project/actions/runs/10/job/{}",
                            20 + i
                        )
                    );
                    assert!(state.uses.contains(&expected_uses[i]));
                } else {
                    assert_eq!(row["decision"], "run", "{scenario}: {row}");
                    remaining.push(leg);
                }
            }
            if remaining.is_empty() {
                assert_eq!(report["skip"], ",test,");
                assert!(emitted.is_none());
            } else {
                assert_eq!(report["skip"], ",");
                assert_eq!(emitted.unwrap()["include"], json!(remaining));
            }

            // Bulk reads may fetch a wider history than the old log waves.
            // Every requested tuple is unique and each batch stays bounded.
            let requests = fs::read_to_string(&calls).unwrap();
            assert!(!requests.contains("/logs"), "{scenario}: {requests}");
            assert_eq!(reach["github"]["logs"], 0);
            let mut seen = std::collections::BTreeSet::new();
            for batch in &state.receipt_reads {
                assert!(!batch.is_empty() && batch.len() <= 256, "{scenario}");
                for id in batch {
                    assert!(
                        seen.insert((
                            id["run_id"].as_str().unwrap().to_owned(),
                            id["run_attempt"].as_u64().unwrap(),
                            id["job_id"].as_str().unwrap().to_owned()
                        )),
                        "{scenario}: duplicate {id}"
                    );
                }
            }
            for expected in rounds.iter().flat_map(|round| round.iter()) {
                assert!(
                    seen.iter().any(|(_, _, job)| job == &expected.to_string()),
                    "{scenario}: missing receipt {expected}: {seen:?}"
                );
            }
            (report, reach)
        };

        // An unmarked limit on batch two ends discovery. Only the first
        // batch gets a fresh read, and a new contest there still wins.
        let direct: Vec<_> = (20..20 + legs.len()).collect();
        for (scenario, first) in [("batch-stop-discovery", 0), ("batch-stop-and-contest", 1)] {
            let (report, reach) = check(scenario, first..16, &[&keys[..16]], &[&direct[..16]]);
            assert_eq!(report["pass_lookup"]["throttled"], true);
            assert_eq!(reach["legs"]["unreached"]["service"], legs.len() - 16);
            assert_eq!(reach["revalidation"]["vetoed"], first);
            assert_eq!(reach["second_pass"], json!({"legs":0,"unreached":0}));
            if first == 1 {
                assert_eq!(
                    report["jobs"][0]["legs"][0]["reason"],
                    "hosted pass unavailable or contested"
                );
            }
        }

        // Refresh can retry the demanded key alone, not its whole batch.
        let (recovered, _) = check(
            "batch-refresh-once",
            0..legs.len(),
            &[&keys[..16], &keys[..1], &keys[1..17], &keys[17..]],
            &[&direct],
        );
        assert_eq!(recovered["pass_lookup"]["revalidation_keys"], legs.len());
        let (limited, reach) = check(
            "batch-refresh-twice",
            0..0,
            &[&keys[..16], &keys[..1]],
            &[&direct],
        );
        assert_eq!(limited["pass_lookup"]["throttled"], true);
        assert_eq!(reach["revalidation"]["stopped"], legs.len());
        assert_eq!(
            limited["jobs"][0]["legs"][0]["reason"],
            "hosted pass service unavailable: rate limited"
        );

        let cancelled_prefix = |ids: std::ops::RangeInclusive<usize>,
                                attempt: usize,
                                names: &[String]| {
            let mut runs = Vec::new();
            for id in ids.rev() {
                let mut cancelled = run.clone();
                cancelled["id"] = json!(id);
                cancelled["run_attempt"] = json!(attempt);
                cancelled["conclusion"] = json!("cancelled");
                fs::write(dir.0.join(format!("run{id}")), cancelled.to_string()).unwrap();
                let jobs: Vec<_> = names.iter().enumerate().map(|(i, name)| json!({
                    "id":id*10+i, "run_id":id, "run_attempt":attempt, "name":name,
                    "status":"completed", "conclusion":"failure", "runner_id":42,
                    "steps":[{"number":3,"name":"Check input","status":"completed","conclusion":"failure"}]
                })).collect();
                fs::write(
                    dir.0.join(format!("jobs{id}")),
                    json!({"total_count":jobs.len(),"jobs":jobs}).to_string(),
                )
                .unwrap();
                runs.push(cancelled);
            }
            runs.push(run.clone());
            fs::write(
                dir.0.join("runs"),
                json!({"total_count":runs.len(),"workflow_runs":runs}).to_string(),
            )
            .unwrap();
        };
        let controls = ["stoop-plan".to_owned()];
        let rendered: Vec<_> = legs[..8]
            .iter()
            .map(|leg| format!("Part {}", leg["leg"]["id"].as_str().unwrap()))
            .collect();

        // Eight cancelled workflows started only the planner. The ninth
        // contains the exact recordings, with no exact-queue extension.
        cancelled_prefix(12..=19, 1, &controls);
        let (_, reach) = check(
            "batch",
            0..legs.len(),
            &[&keys[..16], &keys[16..]],
            &[&direct],
        );
        assert_eq!(reach["github"]["logs"], 0);
        let link = "[original job](https://github.com/example/project/actions/runs/10/job/20)";
        assert!(fs::read_to_string(&summary).unwrap().contains(link));

        // Even an unrelated cancelled rerun stops the search.
        cancelled_prefix(19..=19, 2, &controls);
        managed_state.lock().unwrap().begin_plan("batch");
        fs::write(&calls, "").unwrap();
        let (report, remaining) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(remaining.unwrap()["include"], json!(legs), "{report}");
        let requests = fs::read_to_string(&calls).unwrap();
        assert!(
            !requests.contains("/actions/runs/10/attempts/"),
            "{requests}"
        );
        assert!(!requests.contains("/logs"), "{requests}");

        // Cancelled runs without a success do not hide the older recordings,
        // and the failure they hold still stops its own leg from being reused.
        cancelled_prefix(12..=19, 1, &rendered[..1]);
        managed_state.lock().unwrap().begin_plan("batch");
        fs::write(&calls, "").unwrap();
        let (report, remaining) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(remaining.unwrap()["include"], json!(&legs[..1]), "{report}");
        let requests = fs::read_to_string(&calls).unwrap();
        assert!(
            requests.contains("/actions/runs/10/attempts/"),
            "{requests}"
        );

        // Eight legs have three intervening outcomes. The first two unknowns
        // stop only their own leg. A newer matching failure on the third
        // must still win over its subsequent unknown marker.
        cancelled_prefix(13..=15, 1, &rendered);
        for id in 13..=15 {
            for (i, key) in keys[..8].iter().enumerate() {
                let line = match (id, i) {
                    (15, 0) | (14, 1 | 2) => format!("stoop: run {key}: no pass"),
                    (15, 2) => {
                        let fail = json!({"key":key,"signature":expected_uses[i]["signature"]});
                        format!("stoop: ci-fail-v1 {fail}")
                    }
                    _ => {
                        managed_state.lock().unwrap().begin_plan("runtime-replay");
                        let leg = &legs[i];
                        let replay = stoop()
                            .env("STOOP_STORE", dir.0.join(format!("intervening-{id}-{i}")))
                            .env("STOOP_PASS_SEALED", "1")
                            .env("STOOP_PASS_MODE", "on")
                            .env("STOOP_PASS", &managed_socket)
                            .env("GITHUB_JOB", "test")
                            .env("GITHUB_RUN_ID", id.to_string())
                            .env("GITHUB_RUN_ATTEMPT", "1")
                            .env("GITHUB_CHECK_RUN_ID", (id * 10 + i).to_string())
                            .env("GITHUB_EVENT_NAME", "merge_group")
                            .env("GITHUB_SHA", &old)
                            .env("GITHUB_WORKFLOW_SHA", &old)
                            .env("STOOP_MATRIX", json!(leg["leg"]["id"]).to_string())
                            .env("STOOP_MATRIX_CONTEXT", leg.to_string())
                            .arg("sh")
                            .arg(dir.0.join("script"))
                            .output()
                            .unwrap();
                        let stderr = String::from_utf8(replay.stderr).unwrap();
                        assert!(replay.status.success(), "{stderr}");
                        let jobs_path = dir.0.join(format!("jobs{id}"));
                        let mut jobs: Value =
                            serde_json::from_slice(&fs::read(&jobs_path).unwrap()).unwrap();
                        jobs["jobs"][i]["steps"][0]["conclusion"] = json!("success");
                        fs::write(jobs_path, jobs.to_string()).unwrap();
                        stderr
                            .lines()
                            .find(|line| line.starts_with("stoop: ci-reuse-v1 "))
                            .unwrap_or_else(|| panic!("{stderr}"))
                            .to_owned()
                    }
                };
                fs::write(
                    dir.0.join(format!("log{}", id * 10 + i)),
                    format!("2026-01-01T00:00:00.001Z {line}\n"),
                )
                .unwrap();
            }
        }
        let (deep, reach) = check(
            "batch",
            3..legs.len(),
            &[&keys[3..19], &keys[19..]],
            &[
                &[150, 151, 152, 153, 154, 155, 156, 157],
                &[141, 142, 143, 144, 145, 146, 147],
                &[132, 133, 134, 135, 136, 137],
                &[22, 23, 24, 25, 26, 27],
                &direct[8..],
            ],
        );
        for i in [0, 1] {
            assert_eq!(
                deep["jobs"][0]["legs"][i]["reason"],
                "later-outcome-unknown"
            );
        }
        assert_eq!(deep["jobs"][0]["legs"][2]["reason"], "pass-contradicted");
        assert_eq!(reach["github"]["logs_unused"], 0);
        assert_eq!(reach["second_pass"], json!({"legs":0,"unreached":0}));
        assert_eq!(managed_state.lock().unwrap().blob_reads, legs.len() - 2);

        // Real newer passes on a different tracked input force a second
        // turn. An absent receipt would instead veto the leg immediately.
        fs::write(root.join("input"), "changed").unwrap();
        git(&["commit", "-qam", "change the input for newer producers"]);
        let changed = git(&["rev-parse", "HEAD"]);
        for (i, leg) in legs[..8].iter().enumerate() {
            let mut candidates = Vec::new();
            for id in 11..=if i == 0 { 12 } else { 11 } {
                managed_state.lock().unwrap().begin_plan("force-miss");
                let other = hosted(leg, &changed, &id.to_string())
                    .env("STOOP_STORE", dir.0.join(format!("producer-{id}")))
                    .output()
                    .unwrap();
                let stderr = String::from_utf8(other.stderr).unwrap();
                assert!(other.status.success(), "{stderr}");
                let receipt = stderr
                    .lines()
                    .find(|line| line.starts_with("stoop: ci-pass-v2 "))
                    .unwrap();
                fs::write(
                    dir.0.join(format!("log{}", id * 10 + i)),
                    format!("2026-01-01T00:00:00.001Z {receipt}\n"),
                )
                .unwrap();
                let mut state = managed_state.lock().unwrap();
                let extra = state.second_envelope.take().expect("new producer");
                assert_eq!(extra["key"], keys[i]);
                assert_ne!(extra["signature"], state.envelopes[keys[i]]["signature"]);
                candidates.push(extra);
            }
            let first = &candidates[0];
            let producers: Vec<_> = candidates[1..].iter().map(|other| {
                assert_eq!(other["signature"], first["signature"]);
                json!({"origin":{"run_id":"12","run_attempt":1},"proof_hash":other["proof_hash"]})
            }).collect();
            managed_state.lock().unwrap().extra_candidates.insert(keys[i].to_owned(),vec![json!({
                "signature":first["signature"], "pathset":first["pathset"],
                "content":first["content"], "proof_hash":first["proof_hash"],
                "origin":{"run_id":"11","run_attempt":1}, "contested_by":null, "producers":producers
            })]);
        }
        fs::write(root.join("input"), "first").unwrap();
        git(&["commit", "-qam", "restore the original input"]);
        let mut newer = run.clone();
        newer["id"] = json!(11);
        newer["head_sha"] = json!(changed);
        let mut newest = newer.clone();
        newest["id"] = json!(12);
        fs::write(dir.0.join("run11"), newer.to_string()).unwrap();
        fs::write(dir.0.join("run12"), newest.to_string()).unwrap();
        write_history("jobs11", 11, 110, 8);
        write_history("jobs12", 12, 120, 1);

        // A queued comparison is still discovery work. The throttle stops
        // it, but the fifteen proven siblings must get their final read.
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":2,"workflow_runs":[newest,run]}).to_string(),
        )
        .unwrap();
        let before_stop: Vec<_> = (21..36).chain([120]).collect();
        let (_, reach) = check(
            "batch-stop-discovery",
            1..16,
            &[&keys[1..16]],
            &[&before_stop],
        );
        assert_eq!(reach["second_pass"], json!({"legs":1,"unreached":1}));
        assert_eq!(reach["first_pass"], json!({"legs":16,"commands":16}));
        assert_eq!(reach["legs"]["unreached"]["service"], legs.len() - 15);

        // A matching failure must survive both yields for leg 0. Unknown
        // and missing outcomes on 2 and 3 must block only those legs.
        cancelled_prefix(13..=13, 1, &rendered[..4]);
        let failed: Value =
            serde_json::from_slice(&fs::read(dir.0.join("run13")).unwrap()).unwrap();
        fs::write(
            dir.0.join("runs"),
            json!({"total_count":4,"workflow_runs":[failed,newest,newer,run]}).to_string(),
        )
        .unwrap();
        for i in 0..2 {
            let fail = json!({"key":keys[i],"signature":expected_uses[i]["signature"]});
            fs::write(
                dir.0.join(format!("log{}", 130 + i)),
                format!("2026-01-01T00:00:00.001Z stoop: ci-fail-v1 {fail}\n"),
            )
            .unwrap();
        }
        let jobs = dir.0.join("jobs");
        let mut old_jobs: Value = serde_json::from_slice(&fs::read(&jobs).unwrap()).unwrap();
        let mut collision = old_jobs["jobs"][4].clone();
        collision["id"] = json!(144);
        old_jobs["jobs"].as_array_mut().unwrap().push(collision);
        old_jobs["total_count"] = json!(legs.len() + 1);
        fs::write(jobs, old_jobs.to_string()).unwrap();
        fs::write(
            dir.0.join("log132"),
            format!("2026-01-01T00:00:00.001Z stoop: run {}: no pass\n", keys[2]),
        )
        .unwrap();
        fs::remove_file(dir.0.join("log133")).unwrap();
        managed_state.lock().unwrap().withheld_blob =
            Some(expected_uses[5]["proof_hash"].as_str().unwrap().into());
        let first: Vec<_> = (28..44)
            .chain(111..118)
            .chain([120])
            .chain(130..134)
            .collect();
        let (broad, reach) = check(
            "batch",
            6..legs.len(),
            &[&keys[6..22], &keys[22..]],
            &[&first, &[21, 25, 26, 27, 110], &[20]],
        );
        assert_eq!(reach["second_pass"], json!({"legs":6,"unreached":0}));
        // 16 direct hits, seven changed recordings, five older attempts.
        assert_eq!(managed_state.lock().unwrap().blob_reads, 28);
        for (i, reason) in [
            "pass-contradicted",
            "pass-contradicted",
            "later-outcome-unknown",
            "later-outcome-unknown",
            "Ambiguous GitHub job names",
            // The earlier equal-rank refusal survives a missing older blob.
            "input-changed: input-content, step 1",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(broad["jobs"][0]["legs"][i]["reason"], *reason, "{broad}");
        }

        // Restricting the remaining GitHub allowance must not charge the
        // receipt batch or change any of the independently proven decisions.
        let history = reach["github"]["history"].as_u64().unwrap();
        for extra in [0, 1] {
            let cap = history + legs.len() as u64 + extra;
            fs::write(
                dir.0.join("rate"),
                json!({"resources":{"core":{"limit":5000,"remaining":2500+cap}}}).to_string(),
            )
            .unwrap();
            let (limited, reach) = check(
                "batch",
                6..legs.len(),
                &[&keys[6..22], &keys[22..]],
                &[&first, &[21, 25, 26, 27, 110], &[20]],
            );
            assert_eq!(limited["jobs"], broad["jobs"]);
            assert_eq!(reach["github"]["logs"], 0);
            assert_eq!(reach["github"]["cap"], cap);
            assert!(reach["github"]["used"].as_u64().unwrap() <= cap);
            assert_eq!(reach["second_pass"], json!({"legs":6,"unreached":0}));
        }
    }
    if mode == "overlap" {
        write_jobs(legs.len());
        managed_state.lock().unwrap().begin_plan("batch");
        let (control, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(control["skip"], ",test,", "{control}");
        assert!(emitted.is_none());

        // Keep all three receipts intact, but point b at a's valid blob.
        // Whichever leg starts that transfer, only a and c may use the pair.
        let keys: Vec<_> = expected_uses
            .iter()
            .map(|notice| notice["key"].as_str().unwrap())
            .collect();
        {
            let mut state = managed_state.lock().unwrap();
            state.begin_plan("batch-overlap");
            state.envelopes.get_mut(keys[1]).unwrap()["proof_hash"] =
                expected_uses[0]["proof_hash"].clone();
        }
        // The relay holds and reverses the two distinct blob responses.
        let (report, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(report["sha"], old);
        assert_eq!(report["skip"], ",", "{report}");
        assert_eq!(emitted.unwrap()["include"], json!([legs[1]]), "{report}");
        let rows = &report["jobs"][0]["legs"];
        assert_eq!(rows[1]["decision"], "run");
        assert_eq!(rows[1]["reason"], "recorded proof unavailable");
        assert!(rows[1]["log"].is_null());
        let reach = last_reach.borrow();
        let reach = reach.as_ref().unwrap();
        assert_eq!(reach["legs"]["eligible"], legs.len());
        assert_eq!(reach["commands"]["eligible"], legs.len());
        assert_eq!(reach["revalidation"]["omitted_commands"], 2);
        assert_eq!(last_timing.borrow().as_ref().unwrap()["blob_gets"], 2);
        let state = managed_state.lock().unwrap();
        assert_eq!(state.blob_reads, 2);
        assert_eq!(state.batches, [keys.clone(), vec![keys[0], keys[2]]]);
        assert_eq!(state.uses.len(), 2);
        for i in [0, 2] {
            assert_eq!(rows[i], control["jobs"][0]["legs"][i]);
            assert_eq!(rows[i]["decision"], "skip");
            assert_eq!(
                rows[i]["log"],
                format!(
                    "https://github.com/example/project/actions/runs/10/job/{}",
                    20 + i
                )
            );
            assert!(state.uses.contains(&expected_uses[i]));
        }
    }
    if mode == "slow" {
        include!("ci_plan_e2e/transport_cases.rs");
    }
    if mode != "recorded" {
        drop(UnixStream::connect(&socket).unwrap());
        worker.join().unwrap();
        drop(UnixStream::connect(&managed_socket).unwrap());
        managed_worker.join().unwrap();
        return;
    }

    // The push can be the exact commit the merge group just tested.
    // Only the two checks with source jobs may be omitted on that push.
    let calls = dir.0.join("gh-calls");
    fs::write(&calls, "").unwrap();
    let (on_main, remaining) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(remaining.unwrap()["include"], json!([legs[2]]));
    assert_eq!(
        on_main["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );
    {
        let mut state = managed_state.lock().unwrap();
        assert_eq!(state.uses.len(), 2);
        assert!(state.uses.contains(&expected_uses[0]));
        assert!(state.uses.contains(&expected_uses[1]));
        state.uses.clear();
    }

    // A tight metadata allowance must not spend a GitHub request per receipt.
    // The matrix stays stable whether historical job clocks are present or not.
    let history_calls = fs::read_to_string(&calls)
        .unwrap()
        .lines()
        .filter(|line| line.starts_with("/repos/") && !line.ends_with("/logs"))
        .count();
    let rate = dir.0.join("rate");
    fs::write(
        &rate,
        json!({"resources":{"core":{"limit":5000,"remaining":2500+history_calls+1}}}).to_string(),
    )
    .unwrap();
    let jobs_path = dir.0.join("jobs");
    let mut timed: Value = serde_json::from_slice(&fs::read(&jobs_path).unwrap()).unwrap();
    for (i, end) in ["2026-01-01T00:01:00Z", "2026-01-01T00:10:00Z"]
        .iter()
        .enumerate()
    {
        timed["jobs"][i]["started_at"] = json!("2026-01-01T00:00:00Z");
        timed["jobs"][i]["completed_at"] = json!(end);
    }
    for first in [0usize, 1] {
        if first == 1 {
            fs::write(&jobs_path, timed.to_string()).unwrap();
        }
        fs::write(&calls, "").unwrap();
        managed_state.lock().unwrap().begin_plan("batch");
        let (limited, emitted) = plan(&legs, false, Some(&managed_socket));
        assert_eq!(emitted.unwrap()["include"], json!([legs[2]]));
        let rows = &limited["jobs"][0]["legs"];
        assert_eq!(rows[0]["decision"], "skip", "{limited}");
        assert_eq!(rows[1]["decision"], "skip", "{limited}");
        let requests = fs::read_to_string(&calls).unwrap();
        assert!(!requests.contains("/logs"), "{requests}");
        let state = managed_state.lock().unwrap();
        assert_eq!(state.uses.len(), 2);
        assert!(state.uses.contains(&expected_uses[0]));
        assert!(state.uses.contains(&expected_uses[1]));
    }
    fs::remove_file(&rate).unwrap();
    managed_state.lock().unwrap().begin_plan("batch");
    let (unlimited, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(unlimited["jobs"], on_main["jobs"]);
    assert_eq!(emitted.unwrap()["include"], json!([legs[2]]));
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(
            state.batches[0][0],
            expected_uses[1]["key"].as_str().unwrap()
        );
        assert_eq!(state.batches[1], state.batches[0][..2]);
    }
    write_jobs(2);

    // A leg without a matching job must never enter discovery at all.
    managed_state.lock().unwrap().begin_plan("batch-deferred");
    let (deferred, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!([legs[2]]));
    assert_eq!(deferred["pass_lookup"]["discovery_requests"], 1);
    assert_eq!(deferred["pass_lookup"]["revalidation_keys"], 2);
    {
        let mut state = managed_state.lock().unwrap();
        assert_eq!(state.batches.len(), 2);
        assert_eq!(state.batches[0].len(), 2);
        assert_eq!(state.batches[1], state.batches[0]);
        assert_eq!(state.uses.len(), 2);
        state.begin_plan("legacy");
    }

    // Same SHA, but run 11 predates sharing. Only a and b have an older
    // candidate. Inspect the intervening receipts without candidate blobs.
    let mut local_run = run.clone();
    local_run["id"] = json!(11);
    fs::write(dir.0.join("run11"), local_run.to_string()).unwrap();
    write_history("jobs11", 11, 30, 3);
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":2,"workflow_runs":[local_run, run]}).to_string(),
    )
    .unwrap();
    fs::write(&calls, "").unwrap();
    managed_state.lock().unwrap().proof_read = false;
    let (blocked, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    let decisions = &blocked["jobs"][0]["legs"];
    for i in [0, 1] {
        assert_eq!(decisions[i]["reason"], "later-outcome-unknown", "{blocked}");
    }
    assert_eq!(
        decisions[2]["reason"],
        "no candidate: no hosted pass from a prior run of this job"
    );
    let requests = fs::read_to_string(calls).unwrap();
    assert!(!requests.contains("/logs"), "{requests}");
    {
        let state = managed_state.lock().unwrap();
        for job in ["30", "31"] {
            assert!(state
                .receipt_reads
                .iter()
                .flatten()
                .any(|id| id["job_id"] == job));
        }
        assert!(!state.proof_read);
        assert!(state.uses.is_empty());
    }
    fs::remove_file(dir.0.join("run11")).unwrap();
    fs::remove_file(dir.0.join("jobs11")).unwrap();
    fs::write(
        dir.0.join("runs"),
        json!({"total_count":1,"workflow_runs":[run]}).to_string(),
    )
    .unwrap();

    fs::write(root.join("unrelated"), "another revision").unwrap();
    git(&["add", "unrelated"]);
    git(&["commit", "-qm", "later"]);
    let (partial, emitted) = plan(&legs, false, None);
    assert_eq!(partial["skip"], ",", "{partial}");
    assert_eq!(emitted.unwrap()["include"], json!([legs[2]]));
    assert_eq!(partial["jobs"][0]["legs"][0]["decision"], "skip");
    assert_eq!(partial["jobs"][0]["legs"][1]["decision"], "skip");
    assert_eq!(partial["jobs"][0]["legs"][2]["decision"], "run");
    assert_eq!(
        partial["jobs"][0]["legs"][0]["log"],
        "https://github.com/example/project/actions/runs/10/job/20"
    );
    let (forced, forced_matrix) = plan(&legs, true, None);
    assert_eq!(forced["skip"], ",");
    assert_eq!(forced["what_if"], false);
    assert_eq!(forced["jobs"][0]["legs"][0]["would_skip"], false);
    assert_eq!(forced["jobs"][0]["legs"][0]["decision"], "run");
    assert_eq!(forced_matrix.unwrap()["include"], json!(legs));
    write_jobs(3);
    let (all, emitted) = plan(&legs, false, None);
    assert_eq!(all["skip"], ",test,", "{all}");
    assert!(emitted.is_none());

    // Refuse a on discovery and veto b at the final read. Only c can skip.
    managed_state.lock().unwrap().begin_plan("batch-mixed");
    let (mixed, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!([legs[0], legs[1]]));
    assert_eq!(mixed["pass_lookup"]["refused_keys"], 1);
    assert_eq!(mixed["pass_lookup"]["discovery_keys"], 3);
    assert_eq!(mixed["pass_lookup"]["revalidation_keys"], 2);
    assert_eq!(mixed["jobs"][0]["legs"][2]["decision"], "skip");
    let keys: Vec<_> = expected_uses
        .iter()
        .map(|entry| entry["key"].as_str().unwrap())
        .collect();
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches, [keys.clone(), keys[1..].to_vec()]);
        assert_eq!(state.candidate_reads, 0);
        assert_eq!(state.uses, expected_uses[2..]);
    }

    // Each key's first page is empty but nonterminal. The next page
    // must be checked independently in both discovery and revalidation.
    managed_state.lock().unwrap().begin_plan("batch-paged");
    let (paged, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(paged["skip"], ",test,", "{paged}");
    assert!(emitted.is_none());
    assert_eq!(paged["pass_lookup"]["discovery_requests"], 2);
    assert_eq!(paged["pass_lookup"]["revalidation_requests"], 2);
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches.len(), 4);
        assert!(state.batches.iter().all(|batch| *batch == keys));
        // Requests follow matrix order; use notices come from a set of
        // verified recordings. Require each exact notice once in any order.
        assert_eq!(state.uses.len(), expected_uses.len());
        for notice in &expected_uses {
            assert_eq!(state.uses.iter().filter(|item| *item == notice).count(), 1);
        }
    }

    // An ambiguous service 404 must be confirmed by one real demand read.
    // A denied tenant stops there instead of downgrading every command.
    managed_state.lock().unwrap().begin_plan("service-denied");
    let (denied, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    assert_eq!(denied["pass_lookup"]["fallback"], Value::Null);
    assert_eq!(denied["pass_lookup"]["mode"], "batch");
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches.len(), 1);
        assert_eq!(state.candidate_reads, 1);
        assert!(!state.proof_read);
        assert!(state.uses.is_empty());
    }

    // Only the first demanded key gets the bounded retry. The rest are
    // still eligible, and the final read is independent of discovery.
    managed_state.lock().unwrap().begin_plan("batch-admission");
    let (narrowed, emitted) = plan(&legs, false, Some(&managed_socket));
    assert!(emitted.is_none());
    assert_eq!(narrowed["skip"], ",test,", "{narrowed}");
    assert_eq!(narrowed["pass_lookup"]["discovery_requests"], 3);
    assert_eq!(narrowed["pass_lookup"]["discovery_keys"], 3);
    assert_eq!(narrowed["pass_lookup"]["revalidation_requests"], 1);
    assert_eq!(narrowed["pass_lookup"]["throttled"], false);
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(
            state.batches,
            [
                keys.clone(),
                vec![keys[0]],
                keys[1..].to_vec(),
                keys.clone()
            ]
        );
        assert_eq!(state.candidate_reads, 0);
        assert_eq!(state.uses.len(), 3);
    }

    managed_state
        .lock()
        .unwrap()
        .begin_plan("batch-admission-eof");
    let (failed_retry, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    assert_eq!(failed_retry["pass_lookup"]["throttled"], true);
    assert_eq!(failed_retry["pass_lookup"]["fallback"], Value::Null);
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.batches, [keys.clone(), vec![keys[0]]]);
        assert_eq!(state.candidate_reads, 0);
        assert!(state.uses.is_empty());
    }

    managed_state.lock().unwrap().begin_plan("batch-throttle");
    let (limited, emitted) = plan(&legs, false, Some(&managed_socket));
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    assert_eq!(limited["pass_lookup"]["throttled"], true);
    assert_eq!(limited["pass_lookup"]["revalidation_requests"], 0);
    assert_eq!(
        limited["jobs"][0]["legs"][0]["reason"],
        "hosted pass service unavailable: rate limited"
    );
    for i in [1, 2] {
        assert_eq!(
            limited["jobs"][0]["legs"][i]["reason"],
            "hosted pass service unavailable: rate limited earlier in this plan"
        );
    }
    {
        let mut state = managed_state.lock().unwrap();
        assert_eq!(state.batches, [keys]);
        assert_eq!(state.candidate_reads, 0);
        assert!(!state.proof_read);
        assert!(state.uses.is_empty());
        state.begin_plan("legacy");
    }
    let mut changed = legs.clone();
    changed[0]["leg"]["install"] = json!("changed");
    let (changed_plan, emitted) = plan(&changed, false, None);
    assert_eq!(changed_plan["skip"], ",");
    assert_eq!(emitted.unwrap()["include"], json!([changed[0]]));
    assert_eq!(
        changed_plan["jobs"][0]["legs"][0]["reason"],
        "leg value changed"
    );
    assert_eq!(changed_plan["jobs"][0]["legs"][1]["decision"], "skip");

    // All three commands have hosted passes. Only b and c are omitted.
    assert!(managed_state.lock().unwrap().uses.is_empty());
    let (mut managed, emitted) = plan(&changed, false, Some(&managed_socket));
    let lookup = managed
        .as_object_mut()
        .unwrap()
        .remove("pass_lookup")
        .unwrap();
    assert_eq!(lookup["fallback"], "relay");
    assert_eq!(managed, changed_plan);
    assert_eq!(emitted.unwrap()["include"], json!([changed[0]]));
    {
        let state = managed_state.lock().unwrap();
        assert_eq!(state.uses.len(), 2);
        assert!(state.uses.contains(&expected_uses[1]));
        assert!(state.uses.contains(&expected_uses[2]));
    }
    drop(UnixStream::connect(&managed_socket).unwrap());
    managed_worker.join().unwrap();

    // The primary check never reads setup.sh. Its committed change still
    // invalidates every leg that relied on the old setup.
    fs::write(root.join("setup.sh"), "echo different\n").unwrap();
    git(&["add", "setup.sh"]);
    git(&["commit", "-qm", "change only setup"]);
    let (setup_change, emitted) = plan(&legs, false, None);
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    assert_eq!(
        setup_change["jobs"][0]["legs"][0]["reason"],
        "setup changed or source unavailable"
    );
    fs::write(root.join("setup.sh"), "echo prepare\n").unwrap();
    git(&["add", "setup.sh"]);
    git(&["commit", "-qm", "restore setup bytes"]);
    // Reusing the same successful logs under a different source run must not
    // authenticate proofs recorded by the original run.
    for file in ["run", "runs", "jobs"] {
        let path = dir.0.join(file);
        let data = fs::read_to_string(&path)
            .unwrap()
            .replace("\"id\":10", "\"id\":11")
            .replace("\"run_id\":10", "\"run_id\":11");
        fs::write(path, data).unwrap();
    }
    let (wrong_origin, emitted) = plan(&legs, false, None);
    assert_eq!(wrong_origin["skip"], ",");
    assert_eq!(emitted.unwrap()["include"], json!(legs));
    assert_eq!(
        wrong_origin["jobs"][0]["legs"][0]["reason"],
        "command proof identity mismatch"
    );
    drop(UnixStream::connect(&socket).unwrap());
    worker.join().unwrap();
}

#[test]
fn dynamic_full_run_emits_universe_and_missing_universe_fails_closed() {
    let dir =
        Scratch(std::env::temp_dir().join(format!("stoop-plan-dynamic-{}", std::process::id())));
    let root = &dir.0;
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    let workflow = ".github/workflows/ci.yml";
    fs::write(root.join(workflow), r#"name: CI
on: push
jobs:
  stoop-plan:
    runs-on: ubuntu-latest
    outputs:
      skip: ${{ steps.plan.outputs.skip }}
      report: ${{ steps.plan.outputs.report }}
      matrix-test: ${{ steps.plan.outputs.matrix-test }}
    steps:
      - id: plan
        shell: bash
        run: stoop plan --ci --format github --matrix test=matrix.json
  test:
    name: Part ${{ matrix.leg.id }}
    needs: [stoop-plan]
    if: ${{ !cancelled() && needs.stoop-plan.result == 'success' && !contains(needs.stoop-plan.outputs.skip, ',test,') }}
    runs-on: ubuntu-latest
    strategy:
      matrix: ${{ fromJSON(needs.stoop-plan.outputs.matrix-test) }}
    env:
      STOOP_MATRIX_CONTEXT: ${{ toJSON(matrix) }}
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: Check
        shell: stoop sh {0}
        run: echo check
"#).unwrap();
    fs::write(
        root.join("matrix.json"),
        r#"{"include":[{"leg":{"id":"a","option":1}},{"leg":{"id":"b","option":2}}]}"#,
    )
    .unwrap();
    let output = root.join("output");
    let summary = root.join("summary");
    fs::write(&output, "").unwrap();
    fs::write(&summary, "").unwrap();
    let command = |file: &str| {
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(root)
            .env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_REPOSITORY", "example/project")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{workflow}@refs/heads/main"),
            )
            .env("GITHUB_OUTPUT", &output)
            .env("GITHUB_STEP_SUMMARY", &summary)
            .env("STOOP_FULL", "1")
            .args(["plan", "--ci", "--format", "github", "--matrix", file]);
        c.output().unwrap()
    };
    let full = command("test=matrix.json");
    assert!(
        full.status.success(),
        "{}",
        String::from_utf8_lossy(&full.stderr)
    );
    let content = fs::read_to_string(&output).unwrap();
    let matrix: Value = serde_json::from_str(
        content
            .lines()
            .find_map(|l| l.strip_prefix("matrix-test="))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(matrix["include"].as_array().unwrap().len(), 2);
    let report: Value = serde_json::from_str(
        content
            .lines()
            .find_map(|l| l.strip_prefix("report="))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(report["schema"], "stoop.ci.plan/2");
    assert_eq!(report["skip"], ",");
    assert_eq!(report["jobs"][0]["legs"].as_array().unwrap().len(), 2);
    assert!(!content.contains("\"commands\""));
    fs::write(&output, "").unwrap();
    let missing = command("test=missing.json");
    assert!(!missing.status.success());
    assert_eq!(fs::read_to_string(&output).unwrap(), "");
}

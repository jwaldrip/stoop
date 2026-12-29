//! The Linux runner records real overlay proofs and plans against a fixture
//! pass service. The planner must never call GitHub.
#![cfg(unix)]
// The fixture serves Linux recordings; other Unix hosts run only the full-run case.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
#[cfg(target_os = "linux")]
#[path = "ci_plan_e2e/key_planner.rs"]
mod key_planner;
mod support;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    os::unix::{
        fs::PermissionsExt,
        net::{UnixListener, UnixStream},
    },
    path::PathBuf,
    process::{Command, Output},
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
    /// The last pass published for each command key.
    envelopes: BTreeMap<String, Value>,
    /// Further passes for a key, each with its own witness.
    extra_rows: BTreeMap<String, Vec<(Value, Value)>>,
    blobs: BTreeMap<String, Vec<u8>>,
    withheld_blob: Option<String>,
    refused: BTreeSet<String>,
    scenario: String,
    batches: usize,
    blob_reads: usize,
    proof_reads: usize,
    uses: Vec<Value>,
    key_environments: BTreeMap<String, Vec<String>>,
    key_queries: Vec<Value>,
    key_witness: Option<Value>,
    witnesses: BTreeMap<String, Value>,
    key_contests: Vec<Value>,
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |n, (i, byte)| n | u32::from(*byte) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            text.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    text
}

fn decode(text: &str) -> Vec<u8> {
    let (mut bytes, mut acc, mut bits) = (Vec::new(), 0_u32, 0);
    for byte in text.bytes() {
        acc = acc << 6 | B64.iter().position(|b| *b == byte).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    bytes
}

impl ManagedFixture {
    fn begin_plan(&mut self, scenario: &str) {
        self.scenario = scenario.to_owned();
        self.batches = 0;
        self.blob_reads = 0;
        self.proof_reads = 0;
        self.uses.clear();
        self.key_queries.clear();
    }

    fn store(&mut self, bytes: Vec<u8>) -> String {
        let hash = blake3::hash(&bytes).to_hex().to_string();
        self.blobs.insert(hash.clone(), bytes);
        hash
    }

    /// Every pass the service holds for a key, before any scenario mutation.
    fn rows(&self, key: &str) -> Vec<Value> {
        let witness = self.witnesses.get(key).or(self.key_witness.as_ref());
        self.envelopes
            .get(key)
            .map(|envelope| (envelope, witness.cloned().unwrap_or(Value::Null)))
            .into_iter()
            .chain(
                self.extra_rows
                    .get(key)
                    .into_iter()
                    .flatten()
                    .map(|(envelope, witness)| (envelope, witness.clone())),
            )
            .map(|(envelope, witness)| {
                json!({
                    "signature": envelope["signature"],
                    "proof_hash": envelope["proof_hash"],
                    "origin": {"run_id":"10","run_attempt":1},
                    "contested_by": null,
                    "pathset": envelope["pathset"],
                    "content": envelope["content"],
                    "witness": witness,
                })
            })
            .collect()
    }

    fn contested(&self, key: &Value, signature: &Value) -> bool {
        self.key_contests
            .iter()
            .any(|c| c["key"] == *key && c["signature"] == *signature)
    }

    fn batch(&mut self, queries: &[Value]) -> Option<Value> {
        self.batches += 1;
        self.key_queries.extend_from_slice(queries);
        // Discovery starts at no cursor. The recheck of a chosen pass starts
        // just before its signature.
        let refresh = queries.iter().any(|q| q["cursor"].is_string());
        let error =
            |code: &str, message: &str| Some(json!({"type":"error","code":code,"message":message}));
        match self.scenario.as_str() {
            "key-plan-reject" => return error("invalid", "environment unsupported"),
            "key-plan-unsupported" => {
                return error("unsupported", "pass service does not support batch lookups")
            }
            "key-plan-unavailable" => return error("unavailable", "fixture unavailable"),
            "key-plan-unauthenticated" => return error("unauthenticated", "access denied"),
            "key-plan-rate-limited" => return error("rate_limited", "rate limit exceeded"),
            "key-plan-throttle-once" if self.batches == 1 => {
                return error("rate_limited", "rate limit exceeded")
            }
            "key-plan-admission-once" if self.batches == 1 => {
                return error("admission_limited", "admission refused")
            }
            "key-plan-refresh-unavailable" if refresh => {
                return error("unavailable", "fixture unavailable")
            }
            "key-plan-eof" => return None,
            "key-plan-refresh-eof" if refresh => return None,
            _ => {}
        }
        let mut results: Vec<_> = queries
            .iter()
            .map(|q| {
                let environment = q["environment"].as_str().expect("environment query");
                assert!(
                    environment.starts_with("je-") && environment.len() == 67,
                    "{q}"
                );
                let key = q["key"].as_str().unwrap();
                if self.refused.contains(key) {
                    return json!({"key":key,"cursor":q["cursor"],"refusal":"unavailable"});
                }
                if self.scenario == "key-plan-paged" && q["cursor"].is_null() {
                    // Expired entries can leave an empty page with a cursor.
                    let next = format!("s-{}", "0".repeat(64));
                    let page = json!({"candidates":[],"next_cursor":next});
                    return json!({"key":key,"cursor":q["cursor"],"page":page});
                }
                let matches = self
                    .key_environments
                    .get(key)
                    .is_some_and(|ids| ids.iter().any(|id| id == environment));
                let mut rows = if matches { self.rows(key) } else { Vec::new() };
                let contested = json!({"run_id":"12","run_attempt":1});
                if let Some(valid) = rows.first().cloned() {
                    match self.scenario.as_str() {
                        "key-plan-contested" => rows[0]["contested_by"] = contested,
                        "key-plan-contest-refresh" if refresh => {
                            rows[0]["contested_by"] = contested
                        }
                        "key-plan-removed-refresh" if refresh => rows.clear(),
                        "key-plan-proof-refresh" if refresh => {
                            rows[0]["proof_hash"] = json!("b".repeat(64))
                        }
                        "key-plan-witness-refresh" if refresh => {
                            rows[0]["witness"]["run_id"] = json!("12")
                        }
                        "key-plan-sibling" => {
                            let mut sibling = valid;
                            sibling["signature"] = json!(format!("s-{}", "0".repeat(64)));
                            sibling["contested_by"] = contested;
                            rows.push(sibling);
                        }
                        "key-plan-sibling-live" => {
                            if self.contested(&q["key"], &valid["signature"]) {
                                rows[0]["contested_by"] = contested.clone();
                            }
                            let mut sibling = valid.clone();
                            sibling["signature"] = json!(format!("s-{}", "1".repeat(64)));
                            if self.contested(&q["key"], &sibling["signature"]) {
                                sibling["contested_by"] = contested;
                            }
                            let mut different = valid;
                            different["signature"] = json!(format!("s-{}", "2".repeat(64)));
                            different["content"] = json!(format!("c-{}", "3".repeat(64)));
                            rows.extend([sibling, different]);
                        }
                        // A newer pass on the same path list whose proof
                        // cannot verify.
                        "key-plan-variant" => {
                            let hash = valid["proof_hash"].as_str().unwrap();
                            let mut spaced = self.blobs[hash].clone();
                            spaced.push(b' ');
                            let mut row = valid.clone();
                            row["proof_hash"] = json!(self.store(spaced));
                            row["signature"] = json!(format!("s-{}", "1".repeat(64)));
                            row["witness"]["run_id"] = json!("50");
                            rows.push(row);
                        }
                        // Eight newer passes, each on its own path list and
                        // proof, none of which can verify.
                        "key-plan-download-cap" => {
                            let hash = valid["proof_hash"].as_str().unwrap();
                            let proof = self.blobs[hash].clone();
                            for k in 1..=8 {
                                // A name too long to stat: the path list
                                // alone cannot rule the row out.
                                let paths = format!(
                                    r#"[{{"path":".env.{k}{}","listed":false}}]"#,
                                    "x".repeat(300)
                                );
                                let paths = self.store(paths.into_bytes());
                                let mut spaced = proof.clone();
                                spaced.resize(proof.len() + k, b' ');
                                let mut row = valid.clone();
                                row["pathset"] =
                                    json!({"id":format!("ps-{paths}"),"blob_hash":paths});
                                row["proof_hash"] = json!(self.store(spaced));
                                row["signature"] = json!(format!("s-{k:064x}"));
                                row["witness"]["run_id"] = json!((50 + k).to_string());
                                rows.push(row);
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(cursor) = q["cursor"].as_str() {
                    rows.retain(|row| row["signature"].as_str().unwrap() > cursor);
                }
                rows.sort_by(|a, b| a["signature"].as_str().cmp(&b["signature"].as_str()));
                json!({"key":key,"cursor":q["cursor"],"page":{"candidates":rows,"next_cursor":null}})
            })
            .collect();
        match self.scenario.as_str() {
            "key-plan-partial" => {
                results.pop();
            }
            "key-plan-wrong-echo" => results[0]["key"] = json!("wrong-key"),
            _ => {}
        }
        Some(json!({"type":"batch_candidates","results":results}))
    }

    fn answer(&mut self, request: Value) -> Option<Value> {
        let done = "0123456789abcdef0123456789abcdef";
        Some(match request["op"].as_str().unwrap() {
            "batch_candidates" => return self.batch(request["queries"].as_array().unwrap()),
            "candidates" => json!({
                "type":"candidates",
                "candidates":self.rows(request["key"].as_str().unwrap()),
                "next_cursor":null,
            }),
            "find" if self.scenario == "runtime-replay" => json!({
                "type":"found",
                "passes":self.rows(request["key"].as_str().unwrap()),
            }),
            "find" => json!({"type":"found","passes":[]}),
            "pathsets" => json!({"type":"pathsets","pathsets":[],"next_cursor":null}),
            "blob_put" => {
                assert_eq!(request["offset"], 0);
                self.blobs.insert(
                    request["hash"].as_str().unwrap().to_owned(),
                    decode(request["data"].as_str().unwrap()),
                );
                json!({"type":"ok"})
            }
            "blob_get" if self.scenario == "key-plan-stall" => json!({"type":"stall"}),
            "blob_get" => {
                assert_eq!(request["offset"], 0);
                self.blob_reads += 1;
                let hash = request["hash"].as_str().unwrap();
                match self.blobs.get(hash) {
                    Some(bytes) if self.withheld_blob.as_deref() != Some(hash) => {
                        // Proofs are objects and path lists are arrays.
                        let proof = bytes.starts_with(b"{");
                        self.proof_reads += usize::from(proof);
                        let mut data = bytes.clone();
                        if proof && self.scenario == "key-plan-tampered" {
                            *data.last_mut().unwrap() ^= 1;
                        }
                        json!({"type":"blob","hash":hash,"offset":0,"total":data.len(),"data":encode(&data)})
                    }
                    _ => json!({"type":"error","code":"unavailable","message":"missing"}),
                }
            }
            "publish" => {
                let envelope = request["envelope"].clone();
                let key = envelope["key"].as_str().unwrap().to_owned();
                if let Some(environment) = envelope["environment"].as_str() {
                    self.key_environments
                        .entry(key.clone())
                        .or_default()
                        .push(environment.to_owned());
                }
                self.envelopes.insert(key, envelope);
                json!({"type":"queued","instance_id":done})
            }
            "contradict" => {
                self.key_contests.push(request);
                json!({"type":"ok"})
            }
            "use" => {
                if let (Some(key), Some(environment)) =
                    (request["key"].as_str(), request["environment"].as_str())
                {
                    self.key_environments
                        .entry(key.to_owned())
                        .or_default()
                        .push(environment.to_owned());
                }
                let replay = request["replay"] == true;
                self.uses.push(request);
                if self.scenario == "use-unavailable" {
                    json!({"type":"error","code":"unavailable","message":"usage refused by fixture"})
                } else if replay {
                    json!({"type":"replay_queued","instance_id":done})
                } else {
                    json!({"type":"ok"})
                }
            }
            _ => json!({"type":"error","code":"unavailable","message":"fixture unsupported"}),
        })
    }
}

/// Serve until a connection closes without sending a frame.
fn managed_relay(
    socket: &std::path::Path,
) -> (Arc<Mutex<ManagedFixture>>, std::thread::JoinHandle<()>) {
    let listener = UnixListener::bind(socket).unwrap();
    let state = Arc::new(Mutex::new(ManagedFixture::default()));
    let worker_state = state.clone();
    let worker = std::thread::spawn(move || {
        for connection in listener.incoming() {
            let mut stream = connection.unwrap();
            let mut size = [0; 4];
            if stream.read_exact(&mut size).is_err() {
                break;
            }
            let mut bytes = vec![0; u32::from_be_bytes(size) as usize];
            stream.read_exact(&mut bytes).unwrap();
            let request = serde_json::from_slice(&bytes).unwrap();
            let Some(response) = worker_state.lock().unwrap().answer(request) else {
                continue;
            };
            // Outlast the planner's two-second budget, then drop the read,
            // without holding up the reads made beside it.
            if response["type"] == "stall" {
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    drop(stream);
                });
                continue;
            }
            let body = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(body.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&body).unwrap();
        }
    });
    (state, worker)
}

/// Three recorded legs of a dynamic matrix, each with a witnessed pass.
#[cfg(target_os = "linux")]
struct Matrix {
    dir: Scratch,
    root: PathBuf,
    socket: PathBuf,
    state: Arc<Mutex<ManagedFixture>>,
    worker: std::thread::JoinHandle<()>,
    legs: Vec<Value>,
    keys: Vec<String>,
    recorded: String,
    plans: std::cell::Cell<usize>,
}

#[cfg(target_os = "linux")]
struct Planned {
    output: Output,
    outputs: String,
    summary: String,
}

#[cfg(target_os = "linux")]
impl Planned {
    fn report(&self) -> Value {
        assert!(
            self.output.status.success(),
            "{}",
            String::from_utf8_lossy(&self.output.stderr)
        );
        let line = self.outputs.lines().find_map(|l| l.strip_prefix("report="));
        serde_json::from_str(line.expect("report output")).unwrap()
    }

    fn matrix(&self) -> Option<Value> {
        self.outputs
            .lines()
            .find_map(|l| l.strip_prefix("matrix-test="))
            .map(|s| serde_json::from_str(s).unwrap())
    }
}

#[cfg(target_os = "linux")]
const WORKFLOW: &str = ".github/workflows/ci.yml";
/// The planner's time budget, short enough for a stalled service to use up.
#[cfg(target_os = "linux")]
const BUDGET: &str = "2";

#[cfg(target_os = "linux")]
impl Matrix {
    fn recorded(name: &str, check: &str) -> Self {
        let dir =
            Scratch(std::env::temp_dir().join(format!("stoop-key-{name}-{}", std::process::id())));
        let root = dir.0.join("checkout");
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        let runner = if cfg!(target_arch = "aarch64") {
            "ubuntu-24.04-arm"
        } else {
            "ubuntu-24.04"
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
        run: stoop plan --ci --format github --matrix test=matrix.json --budget {BUDGET} --neutral-setup test --setup-input setup.sh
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
        fs::write(root.join(WORKFLOW), text).unwrap();
        fs::write(root.join("input"), "first").unwrap();
        fs::write(root.join("setup.sh"), "echo prepare\n").unwrap();
        fs::write(
            dir.0.join("script"),
            format!("{check}\nprintf 'checked\\n'\n"),
        )
        .unwrap();
        fs::write(dir.0.join("event"), "{}").unwrap();
        let gh = dir.0.join("gh");
        fs::write(
            &gh,
            "#!/bin/sh\necho called >> \"$HOME/gh-calls\"\nexit 99\n",
        )
        .unwrap();
        fs::set_permissions(&gh, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.0.join("managed.sock");
        let (state, worker) = managed_relay(&socket);
        let legs: Vec<_> = [("a", "one"), ("b", "two"), ("c", "three")]
            .iter()
            .map(|(id, install)| json!({"leg":{"id":id,"install":install}}))
            .collect();
        let mut matrix = Self {
            root,
            dir,
            socket,
            state,
            worker,
            legs,
            keys: Vec::new(),
            recorded: String::new(),
            plans: Default::default(),
        };
        matrix.git(&["init", "-q"]);
        matrix.git(&[
            "remote",
            "add",
            "origin",
            "https://github.com/example/project",
        ]);
        matrix.recorded = matrix.commit("fixture");
        for i in 0..matrix.legs.len() {
            let key = matrix.record(&matrix.legs[i].clone(), "10");
            matrix.keys.push(key);
        }
        let mut state = matrix.state.lock().unwrap();
        for (i, key) in matrix.keys.iter().enumerate() {
            assert!(state.key_environments.contains_key(key), "{key}");
            let witness = json!({"run_id":"10","run_attempt":1,"sha":matrix.recorded,"job_id":(20 + i).to_string()});
            state.witnesses.insert(key.clone(), witness);
        }
        drop(state);
        matrix
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.dir.0)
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
    }

    fn commit(&self, message: &str) -> String {
        self.git(&["add", WORKFLOW, "input", "setup.sh"]);
        self.git(&["commit", "-qm", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn stoop(&self, store: &str) -> Command {
        let sha = self.git(&["rev-parse", "HEAD"]);
        let mut c = support::stoop();
        c.clear_stoop_env()
            .current_dir(&self.root)
            .env("HOME", &self.dir.0)
            .env("STOOP_STORE", self.dir.0.join(store))
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("PATH", format!("{}:/usr/bin:/bin", self.dir.0.display()))
            .env("GITHUB_WORKSPACE", &self.root)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_REPOSITORY", "example/project")
            .env("GITHUB_EVENT_NAME", "push")
            .env("GITHUB_EVENT_PATH", self.dir.0.join("event"))
            .env("GITHUB_SERVER_URL", "https://github.com")
            .env(
                "GITHUB_WORKFLOW_REF",
                format!("example/project/{WORKFLOW}@refs/heads/main"),
            )
            .env("GITHUB_SHA", &sha)
            .env("GITHUB_WORKFLOW_SHA", &sha)
            .env("STOOP_PASS_SEALED", "1")
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", &self.socket);
        c
    }

    /// Run one leg's command on a fresh runner and return its command key.
    fn record(&self, leg: &Value, run_id: &str) -> String {
        let id = leg["leg"]["id"].as_str().unwrap();
        let output = self
            .stoop(&format!("store-{run_id}-{id}"))
            .env("GITHUB_JOB", "test")
            .env("GITHUB_RUN_ID", run_id)
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("STOOP_MATRIX", leg["leg"]["id"].to_string())
            .env("STOOP_MATRIX_CONTEXT", leg.to_string())
            .arg("sh")
            .arg(self.dir.0.join("script"))
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success(), "{stderr}");
        assert_eq!(output.stdout, b"checked\n");
        let receipt = stderr
            .lines()
            .find(|line| {
                line.starts_with("stoop: ci-pass-v2 ") || line.starts_with("stoop: ci-reuse-v1 ")
            })
            .unwrap_or_else(|| panic!("{stderr}"));
        receipt.split_ascii_whitespace().nth(4).unwrap().to_owned()
    }

    fn planner(&self, scenario: &str, universe: &[Value], format: &str) -> Command {
        self.state.lock().unwrap().begin_plan(scenario);
        fs::write(
            self.root.join("matrix.json"),
            json!({"include":universe}).to_string(),
        )
        .unwrap();
        for name in ["outputs", "summary"] {
            fs::write(self.dir.0.join(name), "").unwrap();
        }
        self.plans.set(self.plans.get() + 1);
        let mut c = self.stoop(&format!("plan-{}", self.plans.get()));
        c.env("GITHUB_JOB", "stoop-plan")
            .env("GITHUB_RUN_ID", "99")
            .env("GITHUB_RUN_ATTEMPT", "1")
            .env("GITHUB_OUTPUT", self.dir.0.join("outputs"))
            .env("GITHUB_STEP_SUMMARY", self.dir.0.join("summary"))
            .args(["plan", "--ci", "--format", format])
            .args(["--matrix", "test=matrix.json", "--budget", BUDGET])
            .args(["--neutral-setup", "test", "--setup-input", "setup.sh"]);
        c
    }

    fn run(&self, mut command: Command) -> Planned {
        let output = command.output().unwrap();
        assert!(!self.dir.0.join("gh-calls").exists(), "planner invoked gh");
        Planned {
            output,
            outputs: fs::read_to_string(self.dir.0.join("outputs")).unwrap(),
            summary: fs::read_to_string(self.dir.0.join("summary")).unwrap(),
        }
    }

    fn plan(&self, scenario: &str, universe: &[Value]) -> Planned {
        self.run(self.planner(scenario, universe, "github"))
    }

    /// Require which legs still start a runner, and that only the omitted
    /// original recordings are reported as used.
    fn expect(&self, label: &str, scenario: &str, universe: &[Value], omit: [bool; 3]) -> Value {
        let planned = self.plan(scenario, universe);
        let report = planned.report();
        let rows = report["jobs"][0]["legs"].as_array().unwrap();
        let decisions: Vec<_> = rows.iter().map(|row| row["decision"] == "skip").collect();
        assert_eq!(decisions, omit, "{label}: {report}");
        let remaining: Vec<_> = universe
            .iter()
            .zip(omit)
            .filter_map(|(leg, omit)| (!omit).then_some(leg))
            .collect();
        if remaining.is_empty() {
            assert_eq!(report["skip"], ",test,", "{label}: {report}");
            assert_eq!(planned.matrix(), None, "{label}");
        } else {
            assert_eq!(report["skip"], ",", "{label}: {report}");
            assert_eq!(
                planned.matrix().unwrap()["include"],
                json!(remaining),
                "{label}"
            );
        }
        let state = self.state.lock().unwrap();
        let used: BTreeSet<_> = state
            .uses
            .iter()
            .map(|u| u["key"].as_str().unwrap().to_owned())
            .collect();
        let expected: BTreeSet<_> = rows
            .iter()
            .zip(&self.keys)
            .filter(|(row, _)| row["decision"] == "skip" && row.get("reused").is_none())
            .map(|(_, key)| key.clone())
            .collect();
        assert_eq!(used, expected, "{label}");
        for notice in &state.uses {
            let envelope = &state.envelopes[notice["key"].as_str().unwrap()];
            assert_eq!(notice["signature"], envelope["signature"], "{label}");
            assert_eq!(notice["proof_hash"], envelope["proof_hash"], "{label}");
        }
        report
    }

    fn finish(self) {
        drop(UnixStream::connect(&self.socket).unwrap());
        self.worker.join().unwrap();
    }
}

#[cfg(target_os = "linux")]
fn job_url(run: u64, job: u64) -> Value {
    json!(format!(
        "https://github.com/example/project/actions/runs/{run}/job/{job}"
    ))
}

#[cfg(target_os = "linux")]
#[test]
fn each_matrix_leg_is_omitted_only_by_its_own_pass() {
    let m = Matrix::recorded("matrix", "test -s input");
    let all = m.expect("recorded", "key-plan", &m.legs, [true; 3]);
    for i in 0..3 {
        let row = &all["jobs"][0]["legs"][i];
        assert_eq!(row["log"], job_url(10, 20 + i as u64), "{all}");
        assert!(row.get("reused").is_none(), "{all}");
    }
    m.expect("paged lookup", "key-plan-paged", &m.legs, [true; 3]);

    let b = m.keys[1].clone();
    let envelope = m.state.lock().unwrap().envelopes.remove(&b).unwrap();
    m.expect("no pass", "key-plan", &m.legs, [true, false, true]);

    // Leg a's proof under leg b's key and signature.
    let mut borrowed = envelope.clone();
    borrowed["proof_hash"] = m.state.lock().unwrap().envelopes[&m.keys[0]]["proof_hash"].clone();
    m.state
        .lock()
        .unwrap()
        .envelopes
        .insert(b.clone(), borrowed);
    m.expect(
        "another leg's proof",
        "key-plan",
        &m.legs,
        [true, false, true],
    );

    let mut altered = envelope.clone();
    altered["content"] = json!(format!("c-{}", "a".repeat(64)));
    m.state.lock().unwrap().envelopes.insert(b.clone(), altered);
    m.expect("altered content", "key-plan", &m.legs, [true, false, true]);
    m.state
        .lock()
        .unwrap()
        .envelopes
        .insert(b.clone(), envelope.clone());

    let proof = envelope["proof_hash"].as_str().unwrap().to_owned();
    m.state.lock().unwrap().withheld_blob = Some(proof);
    m.expect("missing proof", "key-plan", &m.legs, [true, false, true]);
    m.state.lock().unwrap().withheld_blob = None;

    m.state.lock().unwrap().refused.insert(b);
    let refused = m.expect("refused key", "key-plan", &m.legs, [true, false, true]);
    assert_eq!(
        refused["jobs"][0]["legs"][1]["reason"],
        "hosted pass service refused lookup"
    );
    m.state.lock().unwrap().refused.clear();

    let mut changed = m.legs.clone();
    changed[0]["leg"]["install"] = json!("changed");
    m.expect(
        "changed leg value",
        "key-plan",
        &changed,
        [false, true, true],
    );

    fs::write(m.root.join("setup.sh"), "echo different\n").unwrap();
    m.commit("change only setup");
    m.expect("changed setup input", "key-plan", &m.legs, [false; 3]);
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn a_replay_witness_credits_the_original_run() {
    let m = Matrix::recorded("replay", "test -s input");
    m.state.lock().unwrap().scenario = "runtime-replay".into();
    assert_eq!(m.record(&m.legs[0], "11"), m.keys[0]);
    assert!(m
        .state
        .lock()
        .unwrap()
        .uses
        .iter()
        .any(|u| u["replay"] == true && u["key"] == m.keys[0].as_str()));
    let witness = json!({"run_id":"11","run_attempt":1,"sha":m.recorded,"job_id":"30"});
    m.state
        .lock()
        .unwrap()
        .witnesses
        .insert(m.keys[0].clone(), witness);
    let report = m.expect("replayed leg", "key-plan", &m.legs, [true; 3]);
    let rows = &report["jobs"][0]["legs"];
    assert_eq!(rows[0]["log"], job_url(11, 30), "{report}");
    assert_eq!(rows[0]["reused"], json!(["10/1"]), "{report}");
    assert!(rows[1].get("reused").is_none(), "{report}");

    // Evidence from the planning run cannot authorize its own omission.
    let current = json!({"run_id":"99","run_attempt":1,"sha":m.recorded,"job_id":"31"});
    m.state
        .lock()
        .unwrap()
        .witnesses
        .insert(m.keys[0].clone(), current);
    m.expect("current run", "key-plan", &m.legs, [false, true, true]);
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn a_pass_that_changes_or_cannot_be_read_before_use_keeps_the_runner() {
    let m = Matrix::recorded("recheck", "test -s input");
    m.expect("control", "key-plan", &m.legs, [true; 3]);
    for scenario in [
        "key-plan-contest-refresh",
        "key-plan-removed-refresh",
        "key-plan-proof-refresh",
        "key-plan-witness-refresh",
        "key-plan-refresh-unavailable",
        "key-plan-refresh-eof",
    ] {
        let report = m.expect(scenario, scenario, &m.legs, [false; 3]);
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"], "pass changed during planning",
            "{scenario}"
        );
        assert!(m.state.lock().unwrap().proof_reads > 0, "{scenario}");
    }
    m.expect("tampered proof", "key-plan-tampered", &m.legs, [false; 3]);
    let report = m.expect("exhausted budget", "key-plan-stall", &m.legs, [false; 3]);
    for row in report["jobs"][0]["legs"].as_array().unwrap() {
        assert_eq!(row["reason"], "budget exhausted");
    }
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn an_unanswered_lookup_keeps_every_runner_and_a_single_throttle_is_retried() {
    let m = Matrix::recorded("lookup", "test -s input");
    const UNAVAILABLE: &str = "stored pass service unavailable";
    const UNSUPPORTED: &str = "stored pass service does not support environment lookup";
    for (scenario, reason) in [
        ("key-plan-unsupported", UNSUPPORTED),
        ("key-plan-eof", UNSUPPORTED),
        ("key-plan-reject", UNAVAILABLE),
        ("key-plan-unavailable", UNAVAILABLE),
        ("key-plan-unauthenticated", UNAVAILABLE),
        ("key-plan-partial", UNAVAILABLE),
        ("key-plan-wrong-echo", UNAVAILABLE),
        ("key-plan-rate-limited", "stored pass service rate limited"),
    ] {
        let report = m.expect(scenario, scenario, &m.legs, [false; 3]);
        for row in report["jobs"][0]["legs"].as_array().unwrap() {
            assert_eq!(row["reason"], reason, "{scenario}");
        }
        assert_eq!(m.state.lock().unwrap().blob_reads, 0, "{scenario}");
    }
    for scenario in ["key-plan-throttle-once", "key-plan-admission-once"] {
        m.expect(scenario, scenario, &m.legs, [true; 3]);
    }
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn a_newer_pass_for_other_content_does_not_hide_the_matching_one() {
    let m = Matrix::recorded("newer", "cat input >/dev/null");
    let key = m.keys[0].clone();
    let older = m.state.lock().unwrap().envelopes[&key].clone();
    fs::write(m.root.join("input"), "second").unwrap();
    let changed = m.commit("second version");
    m.expect("changed input", "key-plan", &m.legs, [false; 3]);
    m.record(&m.legs[0], "12");
    {
        let mut state = m.state.lock().unwrap();
        let newer = state.envelopes.insert(key.clone(), older.clone()).unwrap();
        assert_eq!(newer["pathset"], older["pathset"]);
        assert_ne!(newer["content"], older["content"]);
        let witness = json!({"run_id":"12","run_attempt":1,"sha":changed,"job_id":"40"});
        state.extra_rows.insert(key, vec![(newer, witness)]);
    }
    fs::write(m.root.join("input"), "first").unwrap();
    m.commit("restore");
    let report = m.expect("restored input", "key-plan", &m.legs, [true; 3]);
    assert_eq!(report["jobs"][0]["legs"][0]["log"], job_url(10, 20));
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn only_a_committed_github_omission_reports_pass_use() {
    let m = Matrix::recorded("notices", "test -s input");
    let control = m.expect("control", "key-plan", &m.legs, [true; 3]);
    let unused = |label: &str| assert!(m.state.lock().unwrap().uses.is_empty(), "{label}");

    // A refused use notice cannot change a decision already published.
    let refused = m.plan("use-unavailable", &m.legs).report();
    assert_eq!(refused["jobs"], control["jobs"]);

    // The summary already says skip, but GitHub cannot consume it.
    let mut command = m.planner("key-plan", &m.legs, "github");
    command.env("GITHUB_OUTPUT", &m.dir.0);
    let failed = m.run(command);
    assert!(!failed.output.status.success());
    assert!(String::from_utf8_lossy(&failed.output.stderr).contains("cannot write GITHUB_OUTPUT"));
    assert!(failed.summary.contains(": skip,"), "{}", failed.summary);
    unused("write failed");

    for format in ["json", "text"] {
        let diagnostic = m.run(m.planner("key-plan", &m.legs, format));
        assert!(diagnostic.output.status.success(), "{format}");
        assert!(!diagnostic.output.stdout.is_empty(), "{format}");
        unused(format);
    }

    for (name, value) in [
        ("STOOP_FULL", "1"),
        ("STOOP_OFF", "1"),
        ("STOOP_SHADOW", "1"),
    ] {
        // The workflow command accepts only `--format github`.
        let mut command = m.planner("key-plan", &m.legs, "github");
        command.env(name, value);
        assert_eq!(m.run(command).report()["skip"], ",", "{name}");
        assert_eq!(m.state.lock().unwrap().batches, 0, "{name}");
        unused(name);
    }

    // Without the managed service an inherited peer relay is never consulted.
    let peer = m.dir.0.join("peer.sock");
    let listener = UnixListener::bind(&peer).unwrap();
    listener.set_nonblocking(true).unwrap();
    for (mode, socket) in [("on", ""), ("off", "")] {
        let mut command = m.planner("key-plan", &m.legs, "github");
        command
            .env("STOOP_PASS_MODE", mode)
            .env("STOOP_PASS", socket)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &peer);
        let report = m.run(command).report();
        assert_eq!(report["skip"], ",", "{mode}");
        assert_eq!(
            report["jobs"][0]["legs"][0]["reason"],
            "stored pass service unavailable"
        );
        assert!(listener.accept().is_err(), "{mode}: peer consulted");
    }

    // A scheduled run reuses passes like any other event.
    let mut scheduled = m.planner("key-plan", &m.legs, "github");
    scheduled.env("GITHUB_EVENT_NAME", "schedule");
    assert_eq!(m.run(scheduled).report()["jobs"], control["jobs"]);
    m.finish();
}

#[cfg(target_os = "linux")]
#[test]
fn a_pass_that_read_an_untracked_protected_file_keeps_the_runner() {
    let secret = ".env.zzprivate";
    let m = Matrix::recorded(
        "protected",
        "if grep -q optional input; then cat .env.zzprivate >/dev/null 2>&1 || :; fi",
    );
    fs::write(m.root.join("input"), "optional").unwrap();
    m.commit("read optional settings");
    fs::write(m.root.join(secret), "private fixture").unwrap();
    for leg in &m.legs {
        m.record(leg, "12");
    }
    {
        let mut state = m.state.lock().unwrap();
        let head = m.git(&["rev-parse", "HEAD"]);
        for key in &m.keys {
            let witness = json!({"run_id":"12","run_attempt":1,"sha":head,"job_id":"40"});
            state.witnesses.insert(key.clone(), witness);
        }
    }
    m.expect("file present", "key-plan", &m.legs, [false; 3]);
    fs::remove_file(m.root.join(secret)).unwrap();
    m.expect("file absent", "key-plan", &m.legs, [false; 3]);
    m.finish();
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

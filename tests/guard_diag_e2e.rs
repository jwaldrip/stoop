//! What the path guard refused is reported as counts, by observation kind and rule class, in the
//! command's log, the ledger and the job summary. No name, fragment or hash of one is ever printed.
#![cfg(unix)]

mod support;

use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// A relay that has nothing to give and refuses every publication with `message`.
struct Relay {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Relay {
    fn start(socket: &std::path::Path, message: &'static str) -> Self {
        let listener = UnixListener::bind(socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut prefix = [0u8; 4];
                if stream.read_exact(&mut prefix).is_err() {
                    continue;
                }
                let mut body = vec![0u8; u32::from_be_bytes(prefix) as usize];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let request: Value = serde_json::from_slice(&body).unwrap();
                let reply = if request["op"] == "pass-publish" {
                    json!({"status": "error", "kind": "refused", "message": message})
                } else {
                    json!({"status": "miss"})
                };
                let bytes = serde_json::to_vec(&reply).unwrap();
                let _ = stream.write_all(&(bytes.len() as u32).to_be_bytes());
                let _ = stream.write_all(&bytes);
            }
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Job {
    base: PathBuf,
    root: PathBuf,
}

impl Job {
    fn new() -> Self {
        let base = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "stoop-guard-diag-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("work");
        fs::create_dir_all(&root).unwrap();
        Self { base, root }
    }

    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env("RUNNER_TEMP", &self.base)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_JOB", "lint")
            .env("STOOP_STORE", self.base.join("store"))
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_STORE_STATE", "verified");
        for name in [
            "STOOP_NO_RECORD",
            "STOOP_SHADOW",
            "STOOP_FULL",
            "STOOP_OFF",
            "STOOP_SYNC",
            "STOOP_SYNC_WRITE",
            "STOOP_PASS_ENV",
            "STOOP_NO_OUTPUTS",
            "STOOP_OUTPUTS_STORE",
            "STOOP_QUIET",
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        ] {
            command.env_remove(name);
        }
        command
    }

    /// One command, recorded under `scope`, whose publication the relay refuses with `message`.
    fn publish(&self, scope: &str, key: &str, message: &'static str) -> Output {
        let socket = self.base.join(format!("{key}.sock"));
        let _relay = Relay::start(&socket, message);
        self.command()
            .env("STOOP_SCOPE", scope)
            .env("STOOP_PEER_RELAY", "1")
            .env("STOOP_OUTPUTS_RELAY", &socket)
            .args(["run", "--key", key, "--", "sh", "-c", "echo hi"])
            .output()
            .unwrap()
    }

    fn summary(&self) -> (String, Output) {
        let file = self.base.join("summary.md");
        let _ = fs::remove_file(&file);
        let out = self
            .command()
            .arg("summary")
            .env("STOOP_SCOPE", "summary-scope")
            .env("GITHUB_STEP_SUMMARY", &file)
            .output()
            .unwrap();
        (fs::read_to_string(&file).unwrap_or_default(), out)
    }

    fn ledger(&self) -> String {
        fs::read_to_string(self.base.join("stoop/ledger-v1.jsonl")).unwrap_or_default()
    }

    fn guard_rows(&self) -> Vec<Value> {
        self.ledger()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| row["kind"] == "guard-refusal")
            .collect()
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_guard_refusal_is_counted_in_the_log_the_ledger_and_the_summary_by_scope() {
    let job = Job::new();
    let first = job.publish(
        "owner/one",
        "k1",
        "refused by secret path guard [tracked-input/credentials-name=2, untracked-marker/env-file=1]",
    );
    let second = job.publish(
        "owner/two",
        "k2",
        "refused by secret path and text guard [output/key-material=1]",
    );
    let third = job.publish(
        "owner/one",
        "k3",
        "refused by secret path guard [tracked-input/credentials-name=1]",
    );
    for out in [&first, &second, &third] {
        assert!(out.status.success(), "{}", text(out));
    }
    let log = String::from_utf8_lossy(&first.stderr).into_owned();
    assert!(
        log.contains(
            "stoop: pass not shared for k1: refused: refused by secret path guard; \
             tracked-input/credentials-name=2, untracked-marker/env-file=1"
        ),
        "{log}"
    );
    assert!(!log.contains('['), "{log}");

    // The ledger keeps counts, a scope and nothing else.
    let rows = job.guard_rows();
    assert_eq!(rows.len(), 3, "{}", job.ledger());
    for row in &rows {
        let mut fields: Vec<_> = row.as_object().unwrap().keys().cloned().collect();
        fields.sort();
        assert_eq!(fields, ["counts", "kind", "scope", "v"], "{row}");
    }
    assert_eq!(rows[0]["scope"], "owner/one");
    assert_eq!(
        rows[0]["counts"],
        "tracked-input/credentials-name=2, untracked-marker/env-file=1"
    );

    let (markdown, out) = job.summary();
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut lines = stdout.lines();
    let totals: Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: totals ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(totals["guard_refused_commands"], 3);
    assert_eq!(
        totals["guard_refused"],
        json!({
            "output/key-material": 1,
            "tracked-input/credentials-name": 3,
            "untracked-marker/env-file": 1,
        })
    );
    let grouped: Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: guard-refusals ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        grouped,
        json!({
            "v": 1,
            "job": "lint",
            "scopes": [
                {"scope": "owner/one", "commands": 2, "counts": {
                    "tracked-input/credentials-name": 3,
                    "untracked-marker/env-file": 1,
                }},
                {"scope": "owner/two", "commands": 1, "counts": {"output/key-material": 1}},
            ],
        })
    );
    assert_eq!(lines.next(), None, "{stdout}");
    assert!(
        markdown.contains("Path guard kept 3 commands out of the relay."),
        "{markdown}"
    );
}

#[test]
fn a_run_with_no_guard_refusal_prints_no_guard_line_and_no_field() {
    let job = Job::new();
    let out = job.publish("owner/one", "k1", "pass service unavailable");
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("stoop: pass not shared: refused: pass service unavailable"),
        "{}",
        text(&out)
    );
    assert!(job.guard_rows().is_empty());
    let (_, out) = job.summary();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let totals: Value =
        serde_json::from_str(stdout.strip_prefix("stoop: totals ").unwrap()).unwrap();
    assert!(totals.get("guard_refused").is_none(), "{totals}");
    assert!(totals.get("guard_refused_commands").is_none(), "{totals}");
}

#[test]
fn words_off_the_fixed_lists_are_never_echoed_recorded_or_summarized() {
    let job = Job::new();
    for (key, message) in [
        ("k1", "refused by secret path guard [zzleak.pem=1]"),
        (
            "k2",
            "refused by secret path guard [tracked-input/zzleak.pem=1]",
        ),
        (
            "k3",
            "refused by secret path guard [tracked-input/env-file=1, tracked-input/zzleak=2]",
        ),
        (
            "k4",
            "refused by secret path guard [tracked-input/env-file=0]",
        ),
        ("k5", "refused by secret path guard []"),
    ] {
        let out = job.publish("owner/one", key, message);
        assert!(out.status.success(), "{}", text(&out));
        let log = text(&out);
        assert!(!log.contains("zzleak"), "{key}: {log}");
        assert!(!log.contains('['), "{key}: {log}");
        assert!(
            log.contains("stoop: pass not shared: refused: refused by secret path guard"),
            "{key}: {log}"
        );
    }
    assert!(job.guard_rows().is_empty(), "{}", job.ledger());
    assert!(!job.ledger().contains("zzleak"), "{}", job.ledger());
    let (markdown, out) = job.summary();
    let report = format!("{}{markdown}", text(&out));
    assert!(!report.contains("zzleak"), "{report}");
    assert!(!report.contains("guard-refusals"), "{report}");
    assert!(!report.contains("guard_refused"), "{report}");
}

#[test]
fn a_hand_written_ledger_row_with_a_name_in_its_counts_is_ignored_by_the_summary() {
    let job = Job::new();
    fs::create_dir_all(job.base.join("stoop")).unwrap();
    let rows = [
        json!({"v": 1, "kind": "guard-refusal", "scope": "s", "counts": "tracked-input/env-file=1"}),
        json!({"v": 1, "kind": "guard-refusal", "scope": "s", "counts": "zzleak.pem=1"}),
        json!({"v": 1, "kind": "guard-refusal", "scope": "s", "counts": "tracked-input/zzleak.pem=1"}),
        json!({"v": 2, "kind": "guard-refusal", "scope": "s", "counts": "tracked-input/env-file=1"}),
        json!({"v": 1, "kind": "other", "scope": "s", "counts": "tracked-input/env-file=1"}),
    ];
    let body: String = rows.iter().map(|row| format!("{row}\n")).collect();
    fs::write(job.base.join("stoop/ledger-v1.jsonl"), body).unwrap();
    let (_, out) = job.summary();
    assert!(out.status.success(), "{}", text(&out));
    let report = text(&out);
    assert!(!report.contains("zzleak"), "{report}");
    assert_eq!(report.matches("ledger: invalid row").count(), 4, "{report}");
    let line = report
        .lines()
        .find_map(|line| line.strip_prefix("stoop: guard-refusals "))
        .unwrap();
    let grouped: Value = serde_json::from_str(line).unwrap();
    assert_eq!(
        grouped["scopes"],
        json!([{"scope": "s", "commands": 1, "counts": {"tracked-input/env-file": 1}}])
    );
}

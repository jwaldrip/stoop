#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Job {
    base: PathBuf,
    root: PathBuf,
}
impl Job {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "stoop-always-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let root = base.join("work");
        fs::create_dir_all(&root).unwrap();
        Self { base, root }
    }
    fn command(&self) -> Command {
        let mut c = support::stoop();
        c.current_dir(&self.root)
            .env("RUNNER_TEMP", &self.base)
            .env("GITHUB_ACTIONS", "true")
            .env("GITHUB_JOB", "always-test")
            .env("STOOP_STORE", self.base.join("store"))
            .env("STOOP_REPORT", "off");
        for name in [
            "STOOP_OFF",
            "STOOP_FULL",
            "STOOP_SHADOW",
            "STOOP_SYNC",
            "STOOP_SYNC_WRITE",
            "STOOP_NO_RECORD",
            "STOOP_QUIET",
            "STOOP_PASS_ENV",
            "STOOP_IDENTITY_ENV",
            "STOOP_MATRIX",
            "STOOP_OUTPUTS_RELAY",
            "STOOP_PASS",
            "STOOP_PASS_MODE",
        ] {
            c.env_remove(name);
        }
        c
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}
fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn always_executes_with_timing_and_no_relay_or_proof() {
    let j = Job::new();
    let pass = UnixListener::bind(j.base.join("pass.sock")).unwrap();
    let outputs = UnixListener::bind(j.base.join("outputs.sock")).unwrap();
    pass.set_nonblocking(true).unwrap();
    outputs.set_nonblocking(true).unwrap();
    let marker = j.root.join("marker");
    for input in ["one", "two"] {
        fs::write(j.root.join("input"), input).unwrap();
        let out = j
            .command()
            .env("STOOP_PASS_MODE", "on")
            .env("STOOP_PASS", j.base.join("pass.sock"))
            .env("STOOP_OUTPUTS_RELAY", j.base.join("outputs.sock"))
            .args([
                "run",
                "--always",
                "--key",
                "my-key",
                "--",
                "sh",
                "-c",
                "cat input >> marker",
            ])
            .output()
            .unwrap();
        let log = text(&out);
        assert!(out.status.success(), "{log}");
        assert!(log.contains("stoop: run full my-key (always)"), "{log}");
        assert!(log.contains("stoop: ci-time-v1 "), "{log}");
        assert!(!log.contains("stoop: ci-pass"), "{log}");
    }
    assert_eq!(fs::read_to_string(marker).unwrap(), "onetwo");
    assert!(pass.accept().is_err());
    assert!(outputs.accept().is_err());
    assert!(!j.base.join("store").exists());
    let out = j.command().args(["summary"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let totals: serde_json::Value = serde_json::from_str(
        stdout
            .lines()
            .find_map(|l| l.strip_prefix("stoop: totals "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(totals["commands"], 2);
    assert_eq!(totals["ran"], 2);
    assert_eq!(totals["recorded"], 0);
    assert_eq!(totals["lookup_ms"], 0);
    let rows = fs::read_to_string(j.base.join("stoop/ledger-v1.jsonl")).unwrap();
    for row in rows
        .lines()
        .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
    {
        assert_eq!(row["key"], "my-key");
        assert_eq!(row["decision"], "ran");
        assert_eq!(row["reason_code"], "forced");
        assert_eq!(row["lookup_ms"], 0);
    }
}

#[test]
fn exit_status_conflicting_flags_and_off_are_preserved() {
    let j = Job::new();
    let failure = j
        .command()
        .args([
            "run", "--always", "--key", "failure", "--", "sh", "-c", "exit 37",
        ])
        .output()
        .unwrap();
    assert_eq!(failure.status.code(), Some(37));
    assert!(text(&failure).contains("(always)"));
    for flags in [
        &["--restore", "x"][..],
        &["--probe", "x"],
        &["--sync", "x"],
        &["--sync-write"],
        &["--quiet"],
    ] {
        for command in ["run", "sh"] {
            let mut c = j.command();
            c.args([command, "--always"])
                .args(flags)
                .args(["--", "true"]);
            let out = c.output().unwrap();
            assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        }
    }
    let off = j
        .command()
        .env("STOOP_OFF", "1")
        .args(["run", "--always", "--key", "off", "--", "true"])
        .output()
        .unwrap();
    assert!(off.status.success(), "{}", text(&off));
    assert!(!text(&off).contains("(always)"));
    let rows = fs::read_to_string(j.base.join("stoop/ledger-v1.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = rows
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows[0]["status"], 37);
    assert_eq!(rows[0]["decision"], "ran");
    assert_eq!(rows[1]["decision"], "off");
}

#[test]
fn shell_key_stays_stable_and_executes_every_time() {
    let j = Job::new();
    let script = j.root.join("step.sh");
    fs::write(&script, "printf x >> marker\n").unwrap();
    let mut keys = Vec::new();
    for _ in 0..2 {
        let out = j
            .command()
            .env("STOOP_STORE", j.root.join(".stoop"))
            .args(["sh", "--always"])
            .arg(&script)
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        let log = text(&out);
        let line = log
            .lines()
            .find(|l| l.starts_with("stoop: run full ") && l.ends_with(" (always)"))
            .unwrap();
        keys.push(line.to_owned());
    }
    assert_eq!(keys[0], keys[1]);
    assert_eq!(fs::read_to_string(j.root.join("marker")).unwrap(), "xx");
    let out = j
        .command()
        .env("STOOP_STORE", j.root.join(".stoop"))
        .env("STOOP_OFF", "1")
        .arg("sh")
        .arg(&script)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out));
    let rows = fs::read_to_string(j.base.join("stoop/ledger-v1.jsonl")).unwrap();
    let rows: Vec<serde_json::Value> = rows
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows[0]["key"], rows[2]["key"]);
}

#[test]
fn default_run_key_matches_explain() {
    let j = Job::new();
    let run = j
        .command()
        .args(["run", "--always", "--", "true"])
        .output()
        .unwrap();
    let explain = j
        .command()
        .args(["explain", "--", "true"])
        .output()
        .unwrap();
    assert!(run.status.success(), "{}", text(&run));
    let key = text(&run)
        .lines()
        .find_map(|line| {
            line.strip_prefix("stoop: run full ")
                .and_then(|s| s.strip_suffix(" (always)"))
        })
        .unwrap()
        .to_owned();
    assert!(
        text(&explain).contains(&format!("would run {key}:")),
        "{}",
        text(&explain)
    );
}

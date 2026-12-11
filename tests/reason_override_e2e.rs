#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod support;
use support::ClearStoopEnv;

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    temp: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let temp = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
                "stoop-reason-override-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        let root = temp.join("root");
        fs::create_dir_all(&root).unwrap();
        Self { temp, root }
    }

    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &self.temp)
            .env("STOOP_LEARN_VOLATILE", "0")
            .current_dir(&self.root);
        command
    }

    fn run(&self, options: &[&str], script: &str, full: bool) -> Output {
        let mut command = self.command();
        command
            .args(["run", "--key", "override", "--ignore-env", "STOOP_FULL"])
            .args(options);
        if full {
            command.env("STOOP_FULL", "1");
        }
        command.args(["--", "sh", "-c", script]).output().unwrap()
    }

    fn rows(&self) -> Vec<Value> {
        fs::read_to_string(self.temp.join("stoop/ledger-v1.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn summary(&self) -> String {
        let path = self.temp.join("summary.md");
        let output = self
            .command()
            .arg("summary")
            .env("GITHUB_STEP_SUMMARY", &path)
            .output()
            .unwrap();
        success(&output);
        fs::read_to_string(path).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp);
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn success(output: &Output) {
    assert!(output.status.success(), "{}", text(output));
}

#[test]
fn matched_forced_check_is_counted_as_forced() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join("input"), b"first").unwrap();
    let script = "cat input >/dev/null";

    success(&fixture.run(&[], script, false));
    success(&fixture.run(&["--no-record"], script, false));
    let forced = fixture.run(&["--no-record"], script, true);
    success(&forced);

    let rows = fixture.rows();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0]["decision"], "recorded", "{:?}", rows[0]);
    assert_eq!(rows[1]["decision"], "skipped", "{:?}", rows[1]);
    assert_eq!(rows[2]["decision"], "ran", "{:?}", rows[2]);
    assert_eq!(rows[2]["reason"], "STOOP_FULL is set");
    assert_eq!(rows[2]["reason_code"], "forced");
    let summary = fixture.summary();
    assert!(summary.contains("- forced: 1"), "{summary}");
    assert!(!summary.contains("- no-proof:"), "{summary}");
}

#[test]
fn restore_apply_failure_is_counted_as_restore() {
    let fixture = Fixture::new();
    fs::write(fixture.root.join(".stoopignore"), "counter\n").unwrap();
    let script = "mkdir -p counter; if test -e counter/runs; then printf x >> counter/runs; exit 0; fi; printf x > counter/runs; mkdir -p out; printf hi > out/file";
    let first = fixture.run(&["--restore", "out"], script, false);
    success(&first);
    assert!(
        text(&first).contains("stored 2 outputs"),
        "{}",
        text(&first)
    );
    let proof: Value = serde_json::from_slice(
        &fs::read(fixture.root.join(".stoop/proofs/override.json")).unwrap(),
    )
    .unwrap();
    assert!(proof["proofs"][0]["restore"].is_object(), "{proof}");
    assert_eq!(fs::read(fixture.root.join("counter/runs")).unwrap(), b"x");

    fs::remove_dir_all(fixture.root.join("out")).unwrap();
    let hash = blake3::hash(b"hi").to_hex().to_string();
    let object = fixture
        .root
        .join(".stoop/outputs/v1/objects")
        .join(&hash[..2])
        .join(&hash[2..]);
    // The same-length object passes lookup's size check but fails the hash check while restoring.
    fs::write(object, b"ho").unwrap();
    let second = fixture.run(&["--restore", "out", "--no-record"], script, false);
    success(&second);
    assert!(
        text(&second).contains("does not match its hash"),
        "{}",
        text(&second)
    );
    assert_eq!(fs::read(fixture.root.join("counter/runs")).unwrap(), b"xx");
    assert!(!fixture.root.join("out").exists());

    let rows = fixture.rows();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["decision"], "recorded", "{:?}", rows[0]);
    assert_eq!(rows[1]["decision"], "ran", "{:?}", rows[1]);
    assert!(
        rows[1]["reason"]
            .as_str()
            .unwrap()
            .contains("does not match its hash"),
        "{:?}",
        rows[1]
    );
    assert_eq!(rows[1]["reason_code"], "restore");
    let summary = fixture.summary();
    assert!(summary.contains("- restore: 1"), "{summary}");
    assert!(!summary.contains("- no-proof:"), "{summary}");
}

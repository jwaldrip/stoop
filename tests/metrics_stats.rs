//! Local statistics through the CLI, including traced decisions on Linux.
#![cfg(unix)]

mod support;
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use support::ClearStoopEnv;

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace(PathBuf);
impl Workspace {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-metrics-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        support::git(&root, &["init", "-q"]);
        Self(root)
    }
    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", "/usr/bin:/bin");
        support::preserve_observer(&mut command);
        if support::tracer_pinned() {
            command.env("STOOP_OBSERVER", "ptrace");
        }
        command
    }
    fn cli(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
    fn stats(&self) -> Value {
        let output = self.cli(&["stats", "--json"]);
        success(&output);
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn file(&self) -> PathBuf {
        self.0.join(".stoop/metrics/v1/days.json")
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
fn window(stats: &Value) -> &Value {
    &stats["windows"][0]
}
fn text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn empty_and_seeded_statistics_have_stable_windows_and_signed_net() {
    let w = Workspace::new();
    let empty = w.stats();
    assert_eq!(empty["v"], 1);
    assert_eq!(
        empty["windows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["1d", "7d", "30d", "all"]
    );
    assert_eq!(window(&empty)["checks"], 0);
    assert!(window(&empty)["skip_rate_pct"].is_null());
    assert!(!w.file().exists());
    let day = window(&empty)["to"].as_str().unwrap();
    fs::create_dir_all(w.file().parent().unwrap()).unwrap();
    let counters = json!({"checks": 3, "skipped": 2, "skipped_unknown": 1, "saved_ms": 1000, "overhead_ms": 1400, "largest_saved_ms": 900, "longest_unchanged_s": 22, "inputs_checked": 7});
    fs::write(
        w.file(),
        serde_json::to_vec(&json!({"v":1,"days":{day:counters}})).unwrap(),
    )
    .unwrap();
    let output = w.stats();
    for win in output["windows"].as_array().unwrap() {
        assert_eq!(win["checks"], 3);
        assert_eq!(win["skipped"], 2);
        assert_eq!(win["skipped_unknown"], 1);
        assert_eq!(win["skip_rate_pct"], 66);
        assert_eq!(win["net_saved_ms"], -400);
        assert_eq!(win["largest_saved_ms"], 900);
        assert_eq!(win["longest_unchanged_s"], 22);
        assert_eq!(win["inputs_checked"], 7);
    }
    let text = w.cli(&["stats"]);
    success(&text);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(
        text.contains("net time saved") && text.contains("-400ms"),
        "{text}"
    );
    assert!(
        text.contains("minutes saved") && text.contains("inputs verified"),
        "{text}"
    );
    let custom = w.cli(&[
        "stats",
        "--json",
        "--store",
        w.0.join("elsewhere").to_str().unwrap(),
    ]);
    success(&custom);
    let custom: Value = serde_json::from_slice(&custom.stdout).unwrap();
    assert_eq!(window(&custom)["checks"], 0);
}

#[test]
fn caller_skips_is_explain_only_and_stats_rejects_other_flags() {
    let w = Workspace::new();
    for args in [
        &["run", "--caller-skips", "--", "true"][..],
        &["ls", "--caller-skips"][..],
        &["stats", "--caller-skips"][..],
        &["stats", "--json", "--json"][..],
        &["stats", "--store"][..],
    ] {
        let output = w.cli(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {}", text(&output));
    }
    assert!(!w.file().exists());
}

#[test]
fn stoop_off_does_not_create_metrics() {
    let w = Workspace::new();
    let output = w
        .command()
        .env("STOOP_OFF", "1")
        .args(["run", "--", "sh", "-c", "exit 0"])
        .output()
        .unwrap();
    success(&output);
    assert!(!w.file().exists());
    fs::create_dir_all(w.file().parent().unwrap()).unwrap();
    let before = br#"{"v":1,"days":{}}"#;
    fs::write(w.file(), before).unwrap();
    let output = w
        .command()
        .env("STOOP_OFF", "1")
        .args(["run", "--", "sh", "-c", "exit 0"])
        .output()
        .unwrap();
    success(&output);
    assert_eq!(fs::read(w.file()).unwrap(), before);
    assert_eq!(window(&w.stats())["checks"], 0);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "removed in Z1"]
fn untraced_macos_run_does_not_create_metrics() {
    let _tracer = support::pin_tracer_for_unavailable_case();
    let w = Workspace::new();
    success(&w.cli(&["run", "--", "sh", "-c", "exit 0"]));
    assert!(!w.file().exists());
    fs::create_dir_all(w.file().parent().unwrap()).unwrap();
    let before = br#"{"v":1,"days":{}}"#;
    fs::write(w.file(), before).unwrap();
    success(&w.cli(&["run", "--", "sh", "-c", "exit 0"]));
    assert_eq!(fs::read(w.file()).unwrap(), before);
    assert_eq!(window(&w.stats())["checks"], 0);
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod traced {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    fn assert_skip(output: &Output) {
        success(output);
        assert!(text(output).contains("stoop: skip"), "{}", text(output));
    }
    fn run_args() -> &'static [&'static str] {
        &[
            "run",
            "--key",
            "slow",
            "--",
            "sh",
            "-c",
            "cat input >/dev/null; sleep 1",
        ]
    }

    #[test]
    fn recording_skip_and_caller_skips_update_local_totals() {
        let w = Workspace::new();
        fs::write(w.0.join("input"), b"tracked input").unwrap();
        support::git(&w.0, &["add", "input"]);
        let first = w.cli(run_args());
        success(&first);
        assert!(
            text(&first).contains("stoop: recorded "),
            "{}",
            text(&first)
        );
        assert_skip(&w.cli(run_args()));
        let initial = w.stats();
        assert_eq!(window(&initial)["checks"], 2);
        assert_eq!(window(&initial)["skipped"], 1);
        assert!(window(&initial)["saved_ms"].as_u64().unwrap() > 0);
        let explain = w.cli(&[
            "explain",
            "--key",
            "slow",
            "--probe",
            "sleep 0.1",
            "--",
            "sh",
            "-c",
            "cat input >/dev/null; sleep 1",
        ]);
        assert_eq!(explain.status.code(), Some(1), "{}", text(&explain));
        let after_explain = w.stats();
        assert_eq!(window(&after_explain)["checks"], 2);
        assert!(
            window(&after_explain)["overhead_ms"].as_u64().unwrap()
                > window(&initial)["overhead_ms"].as_u64().unwrap()
        );
        let caller = w.cli(&[
            "explain",
            "--caller-skips",
            "--key",
            "slow",
            "--",
            "sh",
            "-c",
            "cat input >/dev/null; sleep 1",
        ]);
        assert_skip(&caller);
        let after_caller = w.stats();
        assert_eq!(window(&after_caller)["checks"], 3);
        assert_eq!(window(&after_caller)["skipped"], 2);
        assert!(window(&after_caller)["inputs_checked"].as_u64().unwrap() > 0);
    }

    #[test]
    fn old_proof_without_duration_counts_as_unknown() {
        let w = Workspace::new();
        let args = ["run", "--key", "old", "--", "sh", "-c", "exit 0"];
        success(&w.cli(&args));
        let path = w.0.join(".stoop/proofs/old.json");
        let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        file["proofs"][0]
            .as_object_mut()
            .unwrap()
            .remove("duration_ms");
        fs::write(path, serde_json::to_vec(&file).unwrap()).unwrap();
        assert_skip(&w.cli(&args));
        let stats = w.stats();
        assert_eq!(window(&stats)["checks"], 2);
        assert_eq!(window(&stats)["skipped"], 1);
        assert_eq!(window(&stats)["skipped_unknown"], 1);
        assert_eq!(window(&stats)["saved_ms"], 0);
    }

    #[test]
    fn caller_skips_counts_an_explain_miss() {
        let w = Workspace::new();
        let output = w.cli(&[
            "explain",
            "--caller-skips",
            "--key",
            "missing",
            "--",
            "sh",
            "-c",
            "exit 0",
        ]);
        assert_eq!(output.status.code(), Some(1), "{}", text(&output));
        let stats = w.stats();
        assert_eq!(window(&stats)["checks"], 1);
        assert_eq!(window(&stats)["skipped"], 0);
    }

    #[test]
    fn sixteen_parallel_skips_account_for_successful_day_updates() {
        let w = Workspace::new();
        fs::write(w.0.join("input"), b"unchanged").unwrap();
        let args = [
            "run",
            "--key",
            "parallel",
            "--",
            "sh",
            "-c",
            "cat input >/dev/null",
        ];
        success(
            &w.command()
                .env("STOOP_DEBUG", "1")
                .args(args)
                .output()
                .unwrap(),
        );
        let barrier = Arc::new(Barrier::new(17));
        let mut threads = Vec::new();
        for _ in 0..16 {
            let barrier = barrier.clone();
            let root = w.0.clone();
            threads.push(std::thread::spawn(move || {
                let mut command = support::stoop();
                command
                    .current_dir(root)
                    .clear_stoop_env()
                    .env("PATH", "/usr/bin:/bin")
                    .env("STOOP_DEBUG", "1")
                    .args(args);
                barrier.wait();
                command.output().unwrap()
            }));
        }
        barrier.wait();
        let lock_timeout = format!(
            "stoop: metrics: {}",
            std::io::Error::from(std::io::ErrorKind::WouldBlock)
        );
        let mut successful_updates = 0u64;
        for thread in threads {
            let output = thread.join().unwrap();
            assert_skip(&output);
            let stderr = text(&output);
            let errors: Vec<_> = stderr
                .lines()
                .filter(|line| line.starts_with("stoop: metrics: "))
                .collect();
            match errors.as_slice() {
                [] => successful_updates += 1,
                [error] => assert_eq!(*error, lock_timeout),
                _ => panic!("multiple metrics errors: {errors:?}"),
            }
        }
        assert!(
            successful_updates > 0,
            "no concurrent day updates succeeded"
        );
        let stats = w.stats();
        assert_eq!(window(&stats)["checks"], 1 + successful_updates);
        assert_eq!(window(&stats)["skipped"], successful_updates);
    }

    #[test]
    fn held_metrics_lock_reports_the_would_block_error() {
        let w = Workspace::new();
        let args = ["run", "--key", "debug-lock", "--", "sh", "-c", "exit 0"];
        let run = || {
            w.command()
                .env("STOOP_DEBUG", "1")
                .args(args)
                .output()
                .unwrap()
        };
        success(&run());
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(w.file().parent().unwrap().join("days.lock"))
            .unwrap();
        lock.lock().unwrap();
        let output = run();
        assert_skip(&output);
        let expected = format!(
            "stoop: metrics: {}",
            std::io::Error::from(std::io::ErrorKind::WouldBlock)
        );
        assert!(
            text(&output).lines().any(|line| line == expected),
            "{}",
            text(&output)
        );
    }

    #[test]
    fn a_held_metrics_lock_does_not_block_the_command() {
        let w = Workspace::new();
        let args = ["run", "--key", "lock", "--", "sh", "-c", "exit 0"];
        success(&w.cli(&args));
        let before = fs::read(w.file()).unwrap();
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(w.file().parent().unwrap().join("days.lock"))
            .unwrap();
        lock.lock().unwrap();
        let started = Instant::now();
        let output = w.cli(&args);
        let elapsed = started.elapsed();
        assert_skip(&output);
        assert!(
            elapsed < Duration::from_secs(1),
            "lock blocked for {elapsed:?}"
        );
        assert_eq!(fs::read(w.file()).unwrap(), before);
    }

    #[test]
    fn no_record_runs_are_counted_without_saving_a_proof() {
        let w = Workspace::new();
        let output = w.cli(&[
            "run",
            "--no-record",
            "--key",
            "no-record",
            "--",
            "sh",
            "-c",
            "sleep 0.1",
        ]);
        success(&output);
        let stats = w.stats();
        assert_eq!(window(&stats)["checks"], 1);
        assert_eq!(window(&stats)["skipped"], 0);
        assert!(!w.0.join(".stoop/proofs/no-record.json").exists());
    }
}

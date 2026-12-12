//! End-to-end checks for the ptrace tracer, the fallback where the overlay cannot start.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-ptrace-fallback-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        let path = fs::canonicalize(path).unwrap();
        fs::write(path.join("in.txt"), "in").unwrap();
        Self(path)
    }

    fn run(&self, observer: &[&str], overlay_fails: bool) -> Output {
        let mut command = support::stoop();
        command
            .args(["run", "--root", ".", "--key", "ptrace-fallback"])
            .args(observer)
            .args(["--", "/bin/sh", "-c", "cat in.txt > out.txt"])
            .current_dir(&self.0)
            .env("STOOP_STORE", self.0.join("store"))
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_FULL")
            .env_remove("GITHUB_ACTIONS");
        if overlay_fails {
            support::fail_overlay_start(&mut command, &self.0);
        }
        command.output().unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn the_tracer_records_reuses_and_reruns_on_a_change() {
    let w = Workspace::new();
    let first = w.run(&["--observer", "ptrace"], false);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("stoop: recorded"),
        "{}",
        stderr(&first)
    );
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "in");

    let second = w.run(&["--observer", "ptrace"], false);
    assert!(second.status.success(), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("stoop: skip"),
        "{}",
        stderr(&second)
    );

    fs::write(w.0.join("in.txt"), "changed").unwrap();
    let third = w.run(&["--observer", "ptrace"], false);
    assert!(third.status.success(), "{}", stderr(&third));
    assert!(
        !stderr(&third).contains("stoop: skip"),
        "{}",
        stderr(&third)
    );
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "changed");
}

#[test]
fn auto_records_with_the_tracer_where_the_overlay_cannot_start() {
    let w = Workspace::new();
    let first = w.run(&[], true);
    let first_error = stderr(&first);
    assert!(first.status.success(), "{first_error}");
    assert!(
        first_error.contains("recording with the ptrace tracer instead"),
        "{first_error}"
    );
    assert!(first_error.contains("stoop: recorded"), "{first_error}");
    assert!(
        !first_error.contains("running without a proof"),
        "{first_error}"
    );
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "in");

    let second = w.run(&[], true);
    let second_error = stderr(&second);
    assert!(second.status.success(), "{second_error}");
    assert!(second_error.contains("stoop: skip"), "{second_error}");
    assert!(
        !second_error.contains("ptrace tracer instead"),
        "{second_error}"
    );

    fs::write(w.0.join("in.txt"), "changed").unwrap();
    let third = w.run(&[], true);
    assert!(third.status.success(), "{}", stderr(&third));
    assert!(
        !stderr(&third).contains("stoop: skip"),
        "{}",
        stderr(&third)
    );
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "changed");
}

#[test]
fn the_overlay_alone_does_not_fall_back_and_stores_no_proof() {
    let w = Workspace::new();
    let output = w.run(&["--observer", "overlay"], true);
    let error = stderr(&output);
    assert!(output.status.success(), "{error}");
    assert!(
        error.contains("not traced (overlay could not start:"),
        "{error}"
    );
    assert!(!error.contains("ptrace tracer instead"), "{error}");
    assert_eq!(fs::read_to_string(w.0.join("out.txt")).unwrap(), "in");
    let again = w.run(&["--observer", "overlay"], true);
    assert!(
        !stderr(&again).contains("stoop: skip"),
        "{}",
        stderr(&again)
    );
}

#[test]
fn a_tracer_proof_is_never_read_as_an_overlay_proof() {
    let w = Workspace::new();
    let recorded = w.run(&["--observer", "ptrace"], false);
    assert!(recorded.status.success(), "{}", stderr(&recorded));
    assert!(stderr(&recorded).contains("stoop: recorded"));
    // Where the overlay runs it finds no proof of its own, and where it cannot start it runs
    // without one; neither skips on the tracer's proof.
    let overlay = w.run(&["--observer", "overlay"], false);
    assert!(overlay.status.success(), "{}", stderr(&overlay));
    assert!(
        !stderr(&overlay).contains("stoop: skip"),
        "{}",
        stderr(&overlay)
    );
}

#[test]
fn a_command_that_uses_the_network_is_not_recorded_by_the_tracer_unless_allowed() {
    let w = Workspace::new();
    let mut command = support::stoop();
    command
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "ptrace-network",
            "--observer",
            "ptrace",
        ])
        .args([
            "--",
            "/bin/bash",
            "-c",
            "exec 3<>/dev/tcp/127.0.0.1/1 2>/dev/null || true; cat in.txt",
        ])
        .current_dir(&w.0)
        .env("STOOP_STORE", w.0.join("store"))
        .env_remove("STOOP_OFF")
        .env_remove("STOOP_FULL")
        .env_remove("GITHUB_ACTIONS");
    let output = command.output().unwrap();
    let error = stderr(&output);
    assert!(output.status.success(), "{error}");
    assert!(
        !error.contains("stoop: recorded"),
        "a network connect must keep the tracer from recording: {error}"
    );
}

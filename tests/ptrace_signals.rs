//! The ptrace tracer is transparent to signals: a command sees the same stops, continues and
//! traps under it as it does untraced. A real SIGSTOP stops the process, SIGCONT resumes it, and a
//! SIGTRAP the program raises kills it, instead of the tracer taking them for its own.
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
            "stoop-ptrace-signals-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    /// Runs the script under the tracer, or untraced as the control.
    fn run(&self, traced: bool, script: &str) -> Output {
        let mut command = support::stoop();
        command
            .args(["run", "--root", ".", "--key", "ptrace-signals"])
            .args(if traced {
                &["--observer", "ptrace"][..]
            } else {
                &[][..]
            })
            .args(["--", "/bin/sh", "-c", script])
            .current_dir(&self.0)
            .env("STOOP_STORE", self.0.join("store"))
            .env("STOOP_NO_OUTPUTS", "1")
            .env_remove("STOOP_FULL")
            .env_remove("GITHUB_ACTIONS");
        if traced {
            command.env_remove("STOOP_OFF");
        } else {
            command.env("STOOP_OFF", "1");
        }
        command.output().unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn lines(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A child that is stopped and then continued, with its state read from outside in between.
const STOP_A_CHILD: &str = "sleep 5 & p=$!; sleep 0.3; kill -STOP $p; sleep 0.5; \
     echo \"stopped: $(ps -o stat= -p $p)\"; kill -CONT $p; sleep 0.5; \
     echo \"continued: $(ps -o stat= -p $p)\"; kill $p; wait $p 2>/dev/null; echo end";

/// The pattern of a supervisor test: a process stops itself, and a third process reads its state
/// and continues it.
const STOP_ITSELF: &str =
    "a=$$; (sleep 0.5; echo \"stopped: $(ps -o stat= -p $a)\"; kill -CONT $a) & \
     kill -STOP $a; wait; echo resumed";

fn state_after(output: &Output, label: &str) -> String {
    lines(output)
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label} line in:\n{}", lines(output)))
        .trim()
        .to_string()
}

fn is_stopped(state: &str) -> bool {
    state.starts_with('T') || state.starts_with('t')
}

#[test]
fn a_real_sigstop_stops_a_traced_process_and_sigcont_resumes_it() {
    let w = Workspace::new();
    for traced in [false, true] {
        let out = w.run(traced, STOP_A_CHILD);
        assert!(out.status.success(), "traced={traced}\n{}", lines(&out));
        let stopped = state_after(&out, "stopped:");
        assert!(
            is_stopped(&stopped),
            "traced={traced}: SIGSTOP left the process in state {stopped:?}\n{}",
            lines(&out)
        );
        let continued = state_after(&out, "continued:");
        assert!(
            !is_stopped(&continued),
            "traced={traced}: SIGCONT left the process in state {continued:?}\n{}",
            lines(&out)
        );
        assert!(lines(&out).contains("end"), "{}", lines(&out));
    }
}

#[test]
fn a_process_that_stops_itself_is_stopped_until_another_continues_it() {
    let w = Workspace::new();
    for traced in [false, true] {
        let out = w.run(traced, STOP_ITSELF);
        assert!(out.status.success(), "traced={traced}\n{}", lines(&out));
        let stopped = state_after(&out, "stopped:");
        assert!(
            is_stopped(&stopped),
            "traced={traced}: the process was in state {stopped:?} while it should be stopped\n{}",
            lines(&out)
        );
        assert!(lines(&out).contains("resumed"), "{}", lines(&out));
    }
}

#[test]
fn a_sigtrap_the_program_raises_kills_it_as_it_does_untraced() {
    let w = Workspace::new();
    for traced in [false, true] {
        let out = w.run(traced, "sh -c 'kill -TRAP $$'; echo \"status: $?\"");
        assert!(out.status.success(), "traced={traced}\n{}", lines(&out));
        assert_eq!(
            state_after(&out, "status:"),
            "133",
            "traced={traced}\n{}",
            lines(&out)
        );
    }
}

#[test]
fn a_stopped_group_does_not_keep_the_tracer_waiting_after_it_is_killed() {
    let w = Workspace::new();
    let out = w.run(
        true,
        "sh -c 'kill -STOP $$' & p=$!; sleep 0.5; kill -KILL $p; wait $p; echo \"status: $?\"",
    );
    assert!(out.status.success(), "{}", lines(&out));
    assert_eq!(state_after(&out, "status:"), "137", "{}", lines(&out));
}

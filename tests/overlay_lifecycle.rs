//! A command under the overlay sees process lifecycles as it does untraced: a process that dies is
//! gone, an orphan is reaped by whatever adopts it, a killed process group leaves no member
//! behind, and the command's exit status is the one stoop returns. The overlay runs the command
//! in its own PID namespace, and whatever is pid 1 there must reap what it adopts.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Output;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-overlay-lifecycle-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }

    /// Runs the script under the overlay, or untraced as the control.
    fn run(&self, overlay: bool, script: &str) -> Output {
        let mut command = support::stoop();
        command
            .args(["run", "--root", ".", "--key", "overlay-lifecycle"])
            .args(["--", "/bin/sh", "-c", script])
            .current_dir(&self.0)
            .env("STOOP_STORE", self.0.join("store"))
            .env("STOOP_NO_OUTPUTS", "1")
            .env_remove("STOOP_FULL")
            .env_remove("GITHUB_ACTIONS");
        if overlay {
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

fn answer(output: &Output, label: &str) -> String {
    lines(output)
        .lines()
        .find_map(|line| line.strip_prefix(label))
        .unwrap_or_else(|| panic!("no {label} line in:\n{}", lines(output)))
        .trim()
        .to_string()
}

/// A grandchild whose parent has exited, killed, and then asked about with kill(pid, 0) and ps.
/// Whatever adopted it must reap it, so the pid stops existing.
const KILL_AN_ORPHAN: &str = "sh -c 'sleep 60 & echo $! > pid'; p=$(cat pid); kill -KILL $p; i=0; \
     while kill -0 $p 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; \
     if kill -0 $p 2>/dev/null; then echo \"orphan: alive, state $(ps -o stat= -p $p)\"; \
     else echo 'orphan: gone'; fi";

/// A process group whose leader has exited, killed as a group. The members are orphans, and each
/// must stop existing: kill(pid, 0) keeps answering for a zombie that nothing reaped. setsid makes
/// the group, because a script without a terminal has no job control.
const KILL_A_GROUP: &str = "setsid sh -c 'sleep 60 & echo $! > a; sleep 60 & echo $! > b' & \
     g=$!; wait $g; sleep 0.3; \
     echo \"group: $g\"; if /bin/kill -KILL -- -$g; then echo 'group kill: ok'; else echo 'group kill: failed'; fi; \
     n=0; for f in a b; do p=$(cat $f); i=0; \
     while kill -0 $p 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; \
     if kill -0 $p 2>/dev/null; then n=$((n+1)); fi; done; echo \"group members left: $n\"";

#[test]
fn an_orphan_that_is_killed_is_gone_not_a_zombie() {
    let w = Workspace::new();
    for overlay in [false, true] {
        let out = w.run(overlay, KILL_AN_ORPHAN);
        assert!(out.status.success(), "overlay={overlay}\n{}", lines(&out));
        assert_eq!(
            answer(&out, "orphan:"),
            "gone",
            "overlay={overlay}\n{}",
            lines(&out)
        );
    }
}

#[test]
fn an_orphaned_process_group_leaves_no_member_behind() {
    let w = Workspace::new();
    for overlay in [false, true] {
        let out = w.run(overlay, KILL_A_GROUP);
        assert!(out.status.success(), "overlay={overlay}\n{}", lines(&out));
        assert_eq!(
            answer(&out, "group kill:"),
            "ok",
            "overlay={overlay}\n{}",
            lines(&out)
        );
        assert_eq!(
            answer(&out, "group members left:"),
            "0",
            "overlay={overlay}\n{}",
            lines(&out)
        );
    }
}

#[test]
fn the_exit_status_of_the_command_is_the_one_returned() {
    let w = Workspace::new();
    for script in ["exit 7", "kill -KILL $$", "kill -TERM $$", "true"] {
        let control = w.run(false, script);
        let overlay = w.run(true, script);
        assert_eq!(
            (control.status.code(), signal(&control)),
            (overlay.status.code(), signal(&overlay)),
            "{script}\n{}",
            lines(&overlay)
        );
    }
}

#[cfg(unix)]
fn signal(output: &Output) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;
    output.status.signal()
}

#[test]
fn a_command_that_exits_while_a_child_still_runs_returns_at_once() {
    let w = Workspace::new();
    let started = Instant::now();
    let out = w.run(true, "sleep 60 & exit 3");
    assert_eq!(out.status.code(), Some(3), "{}", lines(&out));
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "the run waited for the leftover child: {:?}",
        started.elapsed()
    );
}

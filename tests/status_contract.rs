#![cfg(unix)]
mod common;
mod support;

use common::{clear_env, temp_dir};
use std::fs::{self, File};
use std::os::unix::io::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn with_status(dir: &Path, extra: &[&str], script: &str) -> Command {
    let file = File::create(dir.join("status")).unwrap();
    let fd = file.as_raw_fd();
    let mut cmd = support::stoop();
    clear_env(&mut cmd);
    cmd.current_dir(dir)
        .args(["run", "--status-fd", "3"])
        .args(extra)
        .args(["--", "sh", "-c", script, "stoop-test"]);
    // Keep the source descriptor alive until the child has inherited it.
    unsafe {
        cmd.pre_exec(move || {
            let _keep_open = &file;
            if libc::dup2(fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    cmd
}

fn with_retained_status(dir: &Path, extra: &[&str], script: &str) -> (Command, File) {
    let file = File::create(dir.join("status")).unwrap();
    let fd = file.as_raw_fd();
    let mut cmd = support::stoop();
    clear_env(&mut cmd);
    cmd.current_dir(dir)
        .args(["run", "--status-fd", "3"])
        .args(extra)
        .args(["--", "sh", "-c", script, "stoop-test"]);
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(fd, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    (cmd, file)
}

fn records(dir: &Path) -> Vec<serde_json::Value> {
    fs::read_to_string(dir.join("status"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn command_exit_two_has_launch_and_result() {
    let dir = temp_dir("status-exit-two");
    let out = with_status(&dir, &[], "exit 2").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let lines = records(&dir);
    assert_eq!(lines[0]["event"], "launched");
    assert_eq!(lines.last().unwrap()["exit"], 2);
    assert_eq!(lines.last().unwrap()["started"], true);
}

#[test]
fn early_parse_and_environment_errors_leave_unknown_status() {
    for (name, option, env) in [
        ("option", vec!["--unknown-option"], None),
        ("environment", vec![], Some("BAD_NAME")),
    ] {
        let dir = temp_dir(&format!("status-{name}"));
        let mut cmd = with_status(&dir, &option, "touch ran");
        if let Some(value) = env {
            cmd.env("STOOP_PASS_ENV", value);
        }
        assert_eq!(cmd.output().unwrap().status.code(), Some(2));
        assert!(records(&dir).is_empty());
        assert!(!dir.join("ran").exists());
    }
}
#[test]
fn an_accessible_status_file_can_be_erased_after_launch() {
    let dir = temp_dir("status-untrusted-file");
    let mut cmd = with_status(&dir, &[], ": > status; touch ran; kill -KILL \"$PPID\"");
    cmd.env("STOOP_OFF", "1");
    let out = cmd.output().unwrap();
    assert!(!out.status.success());
    assert!(dir.join("ran").exists());
    assert!(fs::read(dir.join("status")).unwrap().is_empty());
}

#[test]
fn malformed_identity_still_rejects_unusable_status_descriptor() {
    let dir = temp_dir("status-invalid-identity-fd");
    let mut cmd = support::stoop();
    clear_env(&mut cmd);
    let out = cmd
        .current_dir(&dir)
        .env("STOOP_MATRIX", "not-json")
        .args(["run", "--status-fd", "1", "--", "sh", "-c", "touch ran"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(!dir.join("ran").exists());
}

#[test]
fn malformed_identity_reports_one_untraced_launch() {
    let dir = temp_dir("status-invalid-identity-frame");
    let (mut cmd, _status) = with_retained_status(&dir, &[], "printf x >> ran");
    let out = cmd
        .env("STOOP_MATRIX", "not-json")
        .env("STOOP_PASS_MODE", "on")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("pass store unavailable"));
    assert_eq!(fs::read(dir.join("ran")).unwrap(), b"x");
    let lines = records(&dir);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0]["event"], "launched");
    assert_eq!(lines[1]["event"], "result");
    assert_eq!(lines[1]["decision"], "ran");
    assert_eq!(lines[1]["how"], "untraced");
    assert_eq!(lines[1]["started"], true);
    assert_eq!(lines[1]["exit"], 0);
}

#[test]
fn malformed_identity_does_not_bypass_restore_validation() {
    let dir = temp_dir("status-invalid-identity-restore");
    let (mut cmd, _status) = with_retained_status(&dir, &["--restore", "../outside"], "touch ran");
    let out = cmd.env("STOOP_MATRIX", "not-json").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.join("ran").exists());
    let lines = records(&dir);
    assert!(lines.iter().all(|line| line["event"] != "launched"));
    assert_eq!(lines.last().unwrap()["decision"], "error");
    assert_eq!(lines.last().unwrap()["started"], false);
}

#[test]
fn refused_hook_and_invalid_restore_never_launch() {
    for name in ["hook", "restore"] {
        let dir = temp_dir(&format!("status-refuse-{name}"));
        let mut cmd = if name == "restore" {
            with_status(&dir, &["--restore", "../outside"], "touch ran")
        } else {
            let mut cmd = with_status(&dir, &[], "touch ran");
            cmd.arg("{changed:}");
            cmd
        };
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!dir.join("ran").exists());
        let lines = records(&dir);
        assert!(lines.iter().all(|line| line["event"] != "launched"));
        assert_eq!(
            lines.last().unwrap()["decision"],
            if name == "hook" { "refused" } else { "error" }
        );
        assert_eq!(
            lines.last().unwrap()["retry_safe"],
            if name == "hook" {
                serde_json::json!(true)
            } else {
                serde_json::Value::Null
            }
        );
        assert_eq!(lines.last().unwrap()["started"], false);
    }
}

#[test]
fn unusable_store_does_not_hide_launch() {
    let dir = temp_dir("status-store");
    fs::write(dir.join("not-a-directory"), b"file").unwrap();
    let mut cmd = with_status(&dir, &["--store", "not-a-directory/proofs"], "touch ran");
    let out = cmd.output().unwrap();
    let lines = records(&dir);
    if dir.join("ran").exists() {
        assert_eq!(lines[0]["event"], "launched");
    } else {
        assert!(!out.status.success());
        assert!(lines.iter().all(|line| line["event"] != "launched"));
    }
}
#[test]
fn expanded_and_ambiguous_hook_shapes_report_launch() {
    for ambiguous in [false, true] {
        let dir = temp_dir(if ambiguous {
            "status-ambiguous"
        } else {
            "status-expanded"
        });
        for args in if ambiguous {
            vec![vec!["{changed}", "-x"], vec!["-x", "{changed}"]]
        } else {
            vec![vec!["--files", "{changed}"]]
        } {
            let mut seed = with_status(&dir, &[], "touch ran");
            seed.args(&args);
            let out = seed.output().unwrap();
            assert!(
                out.status.success(),
                "args={args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        fs::remove_file(dir.join("ran")).unwrap();
        let mut cmd = with_status(&dir, &[], "touch ran");
        if ambiguous {
            cmd.arg("-x");
        } else {
            cmd.args(["--files", ""]);
        }
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(dir.join("ran").exists());
        let lines = records(&dir);
        assert_eq!(lines[0]["event"], "launched");
        assert_eq!(lines.last().unwrap()["started"], true);
    }
}

#[test]
fn stopped_after_launch_keeps_launch_record() {
    stopped_after_launch(false);
}

/// The same kill while the run's output is captured: the guard's pipe then ends in a stoop that is
/// gone, so what it says is lost, but it must still unmount and the launch record must stay.
#[test]
fn stopped_after_launch_while_capturing_still_unmounts() {
    stopped_after_launch(true);
}

fn stopped_after_launch(capture: bool) {
    let name = if capture {
        "status-killed-capturing"
    } else {
        "status-killed"
    };
    let dir = temp_dir(name);
    let mut command = with_status(&dir, &[], "touch ran; exec sleep 30");
    command.process_group(0).stdout(Stdio::null());
    if !capture {
        command.env("STOOP_NO_OUTPUTS", "1");
    }
    #[cfg(target_os = "macos")]
    let guard_log = temp_dir(&format!("{name}-guard")).join("stderr");
    #[cfg(target_os = "macos")]
    if support::observer() == support::Observer::Overlay {
        command
            .env("STOOP_DEBUG", "1")
            .stderr(File::create(&guard_log).unwrap());
    } else {
        command.stderr(Stdio::null());
    }
    #[cfg(not(target_os = "macos"))]
    command.stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !dir.join("ran").exists() {
        assert!(Instant::now() < deadline, "command did not start");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) },
        0
    );
    child.wait().unwrap();
    #[cfg(target_os = "macos")]
    let lines = if support::observer() == support::Observer::Overlay {
        use std::io::Write;
        use std::os::unix::fs::MetadataExt;
        let started = Instant::now();
        let content = loop {
            match fs::read_to_string(dir.join("status")) {
                Ok(content) => break content,
                Err(_) if started.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => {
                    let guard = fs::read_to_string(&guard_log).unwrap_or_default();
                    let _ = writeln!(
                        std::io::stderr(),
                        "killed-run window: {} ms",
                        started.elapsed().as_millis()
                    );
                    let _ = writeln!(std::io::stderr(), "guard stderr:\n{guard}");
                    panic!("status remained unreadable: {error}");
                }
            }
        };
        let elapsed = started.elapsed();
        let guard = loop {
            let guard = fs::read_to_string(&guard_log).unwrap_or_default();
            if guard.contains("stoop: overlay unmounted in ")
                || started.elapsed() >= Duration::from_secs(10)
            {
                break guard;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _ = writeln!(
            std::io::stderr(),
            "killed-run window: {} ms",
            elapsed.as_millis()
        );
        let _ = writeln!(std::io::stderr(), "guard stderr:\n{guard}");
        // With the output captured the guard's pipe is gone with stoop, so its report is lost.
        assert!(
            capture || guard.contains("stoop: overlay unmounted in "),
            "guard did not report unmount timing"
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().dev(),
            fs::metadata(dir.parent().unwrap()).unwrap().dev(),
            "checkout is still a mount point"
        );
        content
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect::<Vec<serde_json::Value>>()
    } else {
        records(&dir)
    };
    #[cfg(not(target_os = "macos"))]
    let lines = records(&dir);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["event"], "launched");
}

#[test]
fn disabled_and_untraced_runs_report_launch() {
    for name in ["off", "untraced"] {
        let dir = temp_dir(&format!("status-{name}"));
        let mut cmd = with_status(&dir, &[], "touch ran");
        if name == "off" {
            cmd.env("STOOP_OFF", "1");
        } else {
            cmd.env("STOOP_NO_RECORD", "1");
        }
        assert!(cmd.output().unwrap().status.success());
        assert!(dir.join("ran").exists());
        let lines = records(&dir);
        assert_eq!(lines[0]["event"], "launched");
        assert_eq!(lines.last().unwrap()["started"], true);
    }
}

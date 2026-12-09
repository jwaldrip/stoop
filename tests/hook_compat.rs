#![cfg(unix)]

mod support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Work(PathBuf);

impl Work {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-hook-compat-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        let runner = root.join("runner");
        fs::write(
            &runner,
            "#!/bin/sh\nfor arg in \"$@\"; do printf '<%s>' \"$arg\"; done\nprintf '|changed=[%s]' \"$STOOP_CHANGED\"\n",
        )
        .unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o755)).unwrap();
        Self(root)
    }

    fn command(&self) -> std::process::Command {
        let mut command = support::stoop();
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.0)
            .env("STOOP_OFF", "1")
            .env("STOOP_SPLIT", "1")
            .env("STOOP_CHANGED", "inherited")
            .current_dir(&self.0);
        command
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn legacy_options_remove_the_placeholder_and_run_the_whole_command() {
    let work = Work::new();
    fs::write(
        work.0.join(".stoop.toml"),
        r#"
[units]
enabled = true
verify_every = 3

[[units.suite]]
id = "legacy"
match = ["./runner", "--files", "old", "{changed:*.rs}", "--tail", "kept"]
units = ["tests/**"]
independent = false

[[units.suite.options]]
names = ["--files"]
values = "many"
"#,
    )
    .unwrap();
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--",
            "./runner",
            "--files",
            "old",
            "{changed:*.rs}",
            "--tail",
            "kept",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(output.stdout, b"<--tail><kept>|changed=[]");
    assert!(stderr.contains("removed"), "{stderr}");
    assert_eq!(
        stderr.matches("unit mode has been removed").count(),
        1,
        "{stderr}"
    );
}

#[test]
fn legacy_unit_settings_warn_once_without_a_placeholder() {
    let work = Work::new();
    fs::write(work.0.join(".stoop.toml"), "[units]\nenabled = false\n").unwrap();
    let output = work
        .command()
        .args(["run", "--root", ".", "--", "./runner", "full"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(output.stdout, b"<full>|changed=[]");
    assert_eq!(
        stderr.matches("unit mode has been removed").count(),
        1,
        "{stderr}"
    );
}

#[test]
fn forget_units_is_rejected() {
    let work = Work::new();
    let output = work
        .command()
        .args(["forget", "--units", "x"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("--units was removed with unit mode"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn environment_spelling_runs_the_whole_command() {
    let work = Work::new();
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--",
            "./runner",
            "--files",
            "$STOOP_CHANGED",
            "--tail",
            "kept",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(output.stdout, b"<--tail><kept>|changed=[]");
    assert!(
        stderr.contains("removed") && stderr.contains("$STOOP_CHANGED"),
        "{stderr}"
    );
}

#[test]
fn full_command_preserves_its_exit_status() {
    let work = Work::new();
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--",
            "/bin/sh",
            "-c",
            "exit 37",
            "sh",
            "{changed}",
        ])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(37),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn literal_mode_preserves_placeholder_arguments() {
    let work = Work::new();
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--literal",
            "--",
            "./runner",
            "{changed}",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"<{changed}>|changed=[inherited]");
}

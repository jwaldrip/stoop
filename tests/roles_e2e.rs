//! Check roles, shadow runs, and failed proof invalidation through the real binary.
#![cfg(unix)]

mod common;
mod support;
use support::ClearStoopEnv;

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SCRIPT: &str = "cat input >/dev/null; printf x > marker; [ \"$CONTROL\" != fail ] || exit 17";
const ROLE_PROBE: &str = "cat input";

struct Workspace {
    base: PathBuf,
    root: PathBuf,
    store: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "stoop-roles-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let root = base.join("root");
        let store = base.join("store");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("input"), b"first").unwrap();
        Self { base, root, store }
    }
    fn init_git(&self) {
        common::git(&self.root, &["init", "-q"]);
        common::git(&self.root, &["add", "--", "input"]);
    }

    fn command(&self, action: &str, opts: &[&str], script: &str) -> Command {
        let mut command = support::stoop();
        command.clear_stoop_env();
        common::clear_env(&mut command);
        command
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("CONTROL", "pass")
            .current_dir(&self.root)
            .args([action, "--root", ".", "--store"])
            .arg(&self.store)
            .args([
                "--key",
                "role",
                "--ignore",
                "marker",
                "--ignore-env",
                "CONTROL",
                "--ignore-env",
                "STOOP_FULL",
                "--ignore-env",
                "STOOP_SHADOW",
                "--ignore-env",
                "STOOP_DROP_ON_FAILURE",
                "--ignore-env",
                "STOOP_NO_RECORD",
            ])
            .args(opts)
            .args(["--", "sh", "-c", script]);
        command
    }

    fn run(&self, opts: &[&str], script: &str, env: &[(&str, &str)]) -> Output {
        let mut command = self.command("run", opts, script);
        for (name, value) in env {
            command.env(name, value);
        }
        command.output().unwrap()
    }

    fn proof_path(&self) -> PathBuf {
        self.store.join("proofs/role.json")
    }

    fn proofs(&self) -> Vec<Value> {
        let value: Value = serde_json::from_slice(&fs::read(self.proof_path()).unwrap()).unwrap();
        value["proofs"].as_array().unwrap().clone()
    }

    fn record(&self) {
        let output = self.run(&[], SCRIPT, &[]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("stoop: recorded "),
            "{}",
            stderr(&output)
        );
        fs::remove_file(self.root.join("marker")).unwrap();
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn overlay_was_launched(output: &Output) -> bool {
    stderr(output).lines().any(|line| {
        line.starts_with("stoop: overlay frontend=")
            || line.starts_with("stoop: mounted NFS with")
            || line.starts_with("stoop: overlay mounting ")
    })
}

/// Compare proof and output state while ignoring local metrics bookkeeping.
fn snapshot(path: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(root: &Path, path: &Path, items: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        if !path.exists() {
            return;
        }
        let relative = path.strip_prefix(root).unwrap().to_path_buf();
        let store_root = root.ends_with("store");
        if store_root && (relative == Path::new("metrics") || relative == Path::new(".gitignore")) {
            return;
        }
        if path.is_dir() {
            if !store_root || !relative.as_os_str().is_empty() {
                items.insert(relative, None);
            }
            for entry in fs::read_dir(path).unwrap() {
                visit(root, &entry.unwrap().path(), items);
            }
        } else {
            items.insert(relative, Some(fs::read(path).unwrap()));
        }
    }
    let mut items = BTreeMap::new();
    visit(path, path, &mut items);
    items
}

#[test]
fn check_role_without_record_reports_run_decision() {
    let work = Workspace::new();
    let output = work.run(&["--no-record"], "exit 0", &[]);
    let err = stderr(&output);
    assert!(output.status.success(), "{err}");
    assert!(err.contains("stoop: run role:"), "{err}");
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn check_role_miss_runs_without_overlay_launch() {
    let work = Workspace::new();
    let output = work.run(
        &[],
        ROLE_PROBE,
        &[("STOOP_NO_RECORD", "1"), ("STOOP_DEBUG", "1")],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"first");
    assert!(!overlay_was_launched(&output), "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("not traced"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn check_role_miss_leaves_proof_store_files_unchanged() {
    let work = Workspace::new();
    fs::create_dir_all(work.store.join("proofs")).unwrap();
    fs::write(work.store.join("proofs/other.json"), b"other proof").unwrap();
    let before = snapshot(&work.store);
    let output = work.run(&[], "cat input >/dev/null", &[("STOOP_NO_RECORD", "1")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        !work.proof_path().exists(),
        "check role wrote a proof: {}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("stoop: recorded "),
        "check role recorded a proof: {}",
        stderr(&output)
    );
    assert_eq!(
        snapshot(&work.store),
        before,
        "check role changed proof or output state"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn false_no_record_switch_launches_overlay_and_records() {
    let work = Workspace::new();
    let output = work.run(
        &[],
        ROLE_PROBE,
        &[("STOOP_NO_RECORD", "0"), ("STOOP_DEBUG", "1")],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, b"first");
    assert!(overlay_was_launched(&output), "{}", stderr(&output));
    assert!(
        work.proof_path().exists(),
        "STOOP_NO_RECORD=0 did not record: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("stoop: recorded "),
        "{}",
        stderr(&output)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn no_record_hit_skips_and_restores_outputs() {
    let work = Workspace::new();
    let script = "cat input >/dev/null; mkdir -p out; printf result > out/file; printf x > marker";
    let first = work.run(&["--restore", "out"], script, &[]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(work.proof_path().exists(), "{}", stderr(&first));
    fs::remove_dir_all(work.root.join("out")).unwrap();
    fs::remove_file(work.root.join("marker")).unwrap();
    let before = snapshot(&work.store);
    let second = work.run(&["--no-record", "--restore", "out"], script, &[]);
    assert!(second.status.success(), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("stoop: skip role:"),
        "{}",
        stderr(&second)
    );
    assert!(stderr(&second).contains("restored"), "{}", stderr(&second));
    assert_eq!(fs::read(work.root.join("out/file")).unwrap(), b"result");
    assert!(!work.root.join("marker").exists());
    assert_eq!(snapshot(&work.store), before);
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn shadow_hit_runs_and_prints_would_skip() {
    let work = Workspace::new();
    work.record();
    let output = work.run(&[], SCRIPT, &[("STOOP_SHADOW", "1")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(work.root.join("marker").exists());
    assert!(
        stderr(&output).contains("stoop: would skip role: "),
        "{}",
        stderr(&output)
    );
    assert!(
        !stderr(&output).contains("would-skip-failed"),
        "successful shadow run reported failure: {}",
        stderr(&output)
    );
    assert!(
        stderr(&output).contains("stoop: recorded "),
        "{}",
        stderr(&output)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn shadow_failure_warns_only_in_github_actions() {
    for github in [false, true] {
        let work = Workspace::new();
        work.record();
        let mut env = vec![("STOOP_SHADOW", "1"), ("CONTROL", "fail")];
        if github {
            env.push(("GITHUB_ACTIONS", "true"));
        }
        let output = work.run(&["--no-record"], SCRIPT, &env);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(17), "{err}");
        assert!(err.contains("stoop: would-skip-failed role: the command exited 17 although its inputs matched a proof from "), "{err}");
        assert_eq!(
            err.contains("::warning title=stoop would-skip-failed::role: the command exited 17"),
            github,
            "{err}"
        );
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn shadow_zero_skips_without_running_the_command() {
    let work = Workspace::new();
    work.record();
    let output = work.run(&[], SCRIPT, &[("STOOP_SHADOW", "0")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("stoop: skip role:"),
        "shadow=0 did not skip: {}",
        stderr(&output)
    );
    assert!(
        !work.root.join("marker").exists(),
        "shadow=0 ran the command"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn shadow_miss_has_no_would_skip_line() {
    let work = Workspace::new();
    let output = work.run(&[], SCRIPT, &[("STOOP_SHADOW", "1")]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(work.root.join("marker").exists());
    assert!(
        !stderr(&output).contains("stoop: would skip "),
        "shadow miss reported a skip: {}",
        stderr(&output)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn opted_in_failure_with_changed_inputs_drops_proofs() {
    let work = Workspace::new();
    work.record();
    fs::write(work.root.join("input"), b"changed input").unwrap();
    let output = work.run(
        &[],
        SCRIPT,
        &[("STOOP_DROP_ON_FAILURE", "1"), ("CONTROL", "fail")],
    );
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(17), "{err}");
    assert!(
        !work.proof_path().exists(),
        "opted-in failure retained its proof: {err}"
    );
    assert!(
        err.contains("stoop: dropped 1 proofs for role because the command failed"),
        "{err}"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn a_whole_command_recorded_under_shadow_skips_without_it() {
    let work = Workspace::new();
    let first = work.run(&[], SCRIPT, &[("STOOP_SHADOW", "1")]);
    assert!(
        first.status.success() && stderr(&first).contains("stoop: recorded "),
        "{}",
        stderr(&first)
    );
    fs::remove_file(work.root.join("marker")).unwrap();
    let second = work.run(&[], SCRIPT, &[]);
    assert!(
        second.status.success() && stderr(&second).contains("stoop: skip"),
        "{}",
        stderr(&second)
    );
    assert!(!work.root.join("marker").exists());
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn failed_forced_matching_runs_drop_refuted_proofs() {
    for switch in ["STOOP_FULL", "STOOP_SHADOW"] {
        let work = Workspace::new();
        work.record();
        let output = work.run(&[], SCRIPT, &[(switch, "1"), ("CONTROL", "fail")]);
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(17), "{switch}: {err}");
        assert!(
            !work.proof_path().exists(),
            "{switch} retained a refuted proof: {err}"
        );
        let dropped = err
            .find("stoop: dropped 1 proofs for role because the command failed although its inputs matched a proof")
            .expect("refuted proof drop line missing");
        if switch == "STOOP_SHADOW" {
            let failed = err
                .find("stoop: would-skip-failed role:")
                .expect("shadow failure line missing");
            assert!(
                failed < dropped,
                "shadow failure must precede proof removal: {err}"
            );
        }
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn forced_restore_hits_run_without_restoring_and_drop_on_failure() {
    let script = "cat input >/dev/null; if [ \"$CONTROL\" = fail ]; then [ ! -e out/file ] || exit 99; exit 17; fi; mkdir -p out; printf result > out/file";
    for switch in ["STOOP_FULL", "STOOP_SHADOW"] {
        let work = Workspace::new();
        let first = work.run(&["--restore", "out"], script, &[]);
        assert!(first.status.success(), "{}", stderr(&first));
        assert!(work.proof_path().exists(), "{}", stderr(&first));
        fs::remove_dir_all(work.root.join("out")).unwrap();
        let output = work.run(
            &["--restore", "out"],
            script,
            &[(switch, "1"), ("CONTROL", "fail")],
        );
        let err = stderr(&output);
        assert_eq!(output.status.code(), Some(17), "{switch}: {err}");
        assert!(!work.root.join("out").exists(), "{switch}: {err}");
        assert!(
            !work.proof_path().exists(),
            "forced restore hit retained its proof: {switch}: {err}"
        );
        assert!(
            err.contains("stoop: dropped 1 proofs for role because the command failed although its inputs matched a proof"),
            "{switch}: {err}"
        );
        if switch == "STOOP_SHADOW" {
            assert!(err.contains("stoop: would skip role:"), "{err}");
            assert!(err.contains("stoop: would-skip-failed role:"), "{err}");
        }
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn matching_failure_prefers_c3a_when_both_drop_rules_apply() {
    let work = Workspace::new();
    work.record();
    let output = work.run(
        &[],
        SCRIPT,
        &[
            ("STOOP_FULL", "1"),
            ("STOOP_DROP_ON_FAILURE", "1"),
            ("CONTROL", "fail"),
        ],
    );
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(17), "{err}");
    assert!(
        err.contains("stoop: dropped 1 proofs for role because the command failed although its inputs matched a proof"),
        "C3a reason did not win: {err}"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn explain_under_shadow_still_explains_the_skip() {
    let work = Workspace::new();
    work.record();
    let output = work
        .command("explain", &[], SCRIPT)
        .env("STOOP_SHADOW", "1")
        .output()
        .unwrap();
    let err = stderr(&output);
    assert!(
        output.status.success(),
        "shadow explain did not preserve the skip: {err}"
    );
    assert!(err.contains("stoop: skip role:"), "{err}");
    assert!(!err.contains("would skip"), "{err}");
    assert!(!work.root.join("marker").exists(), "{err}");
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn failed_restore_usage_before_launch_never_drops_a_proof() {
    let work = Workspace::new();
    work.record();
    let before = fs::read(work.proof_path()).unwrap();
    fs::create_dir(work.root.join("target")).unwrap();
    symlink("target", work.root.join("linked")).unwrap();
    let output = work.run(
        &["--restore", "linked/out"],
        SCRIPT,
        &[("STOOP_DROP_ON_FAILURE", "1"), ("CONTROL", "fail")],
    );
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(2), "{err}");
    assert!(!work.root.join("marker").exists(), "{err}");
    assert!(
        work.proof_path().exists(),
        "non-launched failure removed the proof: {err}"
    );
    assert_eq!(fs::read(work.proof_path()).unwrap(), before, "{err}");
    assert!(!err.contains("stoop: dropped "), "{err}");
}

#[test]
fn unreadable_new_switches_are_on() {
    for switch in ["STOOP_NO_RECORD", "STOOP_SHADOW", "STOOP_DROP_ON_FAILURE"] {
        let work = Workspace::new();
        work.record();
        let before = fs::read(work.proof_path()).unwrap();
        if switch == "STOOP_DROP_ON_FAILURE" || switch == "STOOP_NO_RECORD" {
            fs::write(work.root.join("input"), b"changed").unwrap();
        }
        let mut command = work.command("run", &[], SCRIPT);
        command.env(switch, std::ffi::OsString::from_vec(vec![0xff]));
        if switch == "STOOP_DROP_ON_FAILURE" {
            command.env("CONTROL", "fail");
        }
        let output = command.output().unwrap();
        let err = stderr(&output);
        match switch {
            "STOOP_NO_RECORD" => {
                assert!(work.root.join("marker").exists(), "{err}");
                assert_eq!(
                    fs::read(work.proof_path()).unwrap(),
                    before,
                    "unreadable STOOP_NO_RECORD wrote a proof: {err}"
                );
            }
            "STOOP_SHADOW" => {
                assert!(err.contains("stoop: would skip role:"), "{err}");
                assert!(
                    work.root.join("marker").exists(),
                    "unreadable STOOP_SHADOW skipped execution: {err}"
                );
            }
            _ => {
                assert_eq!(output.status.code(), Some(17), "{err}");
                assert!(
                    !work.proof_path().exists(),
                    "unreadable STOOP_DROP_ON_FAILURE retained a proof: {err}"
                );
                assert!(err.contains("stoop: dropped 1 proofs for role"), "{err}");
            }
        }
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn hook_forced_failure_does_not_drop_a_matching_proof() {
    let work = Workspace::new();
    fs::write(work.root.join(".stoop.toml"), "[invalid").unwrap();
    let first = work
        .command("run", &[], SCRIPT)
        .args(["stoop-shell", "{changed}"])
        .output()
        .unwrap();
    let first_err = stderr(&first);
    assert!(first.status.success(), "{first_err}");
    assert!(
        first_err.contains("invalid hook configuration"),
        "{first_err}"
    );
    let proofs = snapshot(&work.store.join("proofs"));
    assert!(!proofs.is_empty(), "{first_err}");
    fs::remove_file(work.root.join("marker")).unwrap();
    let shadow = work
        .command("run", &["--no-record"], SCRIPT)
        .args(["stoop-shell", "{changed}"])
        .env("STOOP_SHADOW", "1")
        .output()
        .unwrap();
    assert!(
        stderr(&shadow).contains("stoop: would skip"),
        "{}",
        stderr(&shadow)
    );
    fs::remove_file(work.root.join("marker")).unwrap();
    let failed = work
        .command("run", &[], SCRIPT)
        .args(["stoop-shell", "{changed}"])
        .env("CONTROL", "fail")
        .output()
        .unwrap();
    let err = stderr(&failed);
    assert_eq!(failed.status.code(), Some(17), "{err}");
    assert!(err.contains("invalid hook configuration"), "{err}");
    assert!(
        !err.contains("stoop: dropped "),
        "hook-forced failure dropped a proof: {err}"
    );
    assert_eq!(snapshot(&work.store.join("proofs")), proofs, "{err}");
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn hook_shadow_reuses_the_old_full_environment_guard() {
    let work = Workspace::new();
    fs::write(work.root.join(".stoop.toml"), "[invalid").unwrap();
    let first = work
        .command("run", &[], SCRIPT)
        .args(["stoop-shell", "{changed}"])
        .env("STOOP_SHADOW", "1")
        .env("RUNNER_EPHEMERAL", "old")
        .env("CI_JOB_ID", "100")
        .env("ORDINARY_INPUT", "stable")
        .output()
        .unwrap();
    assert!(
        first.status.success() && stderr(&first).contains("stoop: recorded "),
        "{}",
        stderr(&first)
    );
    let shadow = |stoop: &str, runner: &str, job: &str, ordinary: &str| {
        work.command("run", &["--no-record"], SCRIPT)
            .args(["stoop-shell", "{changed}"])
            .env("STOOP_SHADOW", stoop)
            .env("RUNNER_EPHEMERAL", runner)
            .env("CI_JOB_ID", job)
            .env("ORDINARY_INPUT", ordinary)
            .output()
            .unwrap()
    };
    let mut decisions = Vec::new();
    let mut details = String::new();
    for (stoop, runner, job) in [
        ("2", "old", "100"),
        ("1", "new", "100"),
        ("1", "old", "101"),
    ] {
        let unchanged = shadow(stoop, runner, job, "stable");
        let text = stderr(&unchanged);
        decisions.push(text.contains("stoop: would skip"));
        details.push_str(&text);
    }
    assert_eq!(decisions, [true, true, true], "{details}");
    let changed = shadow("1", "old", "100", "changed");
    assert!(
        !stderr(&changed).contains("stoop: would skip"),
        "{}",
        stderr(&changed)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn hook_force_includes_a_noisy_environment_name() {
    let work = Workspace::new();
    fs::write(work.root.join(".stoop.toml"), "[invalid").unwrap();
    let first = work
        .command("run", &["--env", "RUNNER_EPHEMERAL"], SCRIPT)
        .args(["stoop-shell", "{changed}"])
        .env("STOOP_SHADOW", "1")
        .env("RUNNER_EPHEMERAL", "old")
        .output()
        .unwrap();
    assert!(
        first.status.success() && stderr(&first).contains("stoop: recorded "),
        "{}",
        stderr(&first)
    );
    let shadow = |value: &str| {
        work.command("run", &["--no-record", "--env", "RUNNER_EPHEMERAL"], SCRIPT)
            .args(["stoop-shell", "{changed}"])
            .env("STOOP_SHADOW", "1")
            .env("RUNNER_EPHEMERAL", value)
            .output()
            .unwrap()
    };
    let unchanged = shadow("old");
    assert!(
        stderr(&unchanged).contains("stoop: would skip"),
        "{}",
        stderr(&unchanged)
    );
    let changed = shadow("new");
    assert!(
        !stderr(&changed).contains("stoop: would skip"),
        "{}",
        stderr(&changed)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn local_drop_warns_that_sync_copies_may_be_used_again() {
    for write in [false, true] {
        let work = Workspace::new();
        let remote = work.base.join("remote.git");
        assert!(Command::new("git")
            .args(["init", "--bare", "-q"])
            .arg(&remote)
            .status()
            .unwrap()
            .success());
        work.init_git();
        assert!(Command::new("git")
            .arg("-C")
            .arg(&work.root)
            .args(["remote", "add", "origin"])
            .arg(&remote)
            .status()
            .unwrap()
            .success());
        let first = work.run(&["--sync", "git", "--sync-write"], SCRIPT, &[]);
        assert!(first.status.success(), "{}", stderr(&first));
        assert!(
            stderr(&first).contains("published role"),
            "{}",
            stderr(&first)
        );
        fs::remove_file(work.root.join("marker")).unwrap();
        let opts: &[&str] = if write {
            &["--sync", "git", "--sync-write"]
        } else {
            &["--sync", "git"]
        };
        let failed = work.run(opts, SCRIPT, &[("STOOP_FULL", "1"), ("CONTROL", "fail")]);
        let err = stderr(&failed);
        assert_eq!(failed.status.code(), Some(17), "{err}");
        assert!(!work.proof_path().exists(), "{err}");
        assert!(err.contains("stoop: dropped 1 proofs for role here; copies on the sync remote, if any, are not invalidated and may be used again"), "missing remote warning: {err}");
        fs::remove_file(work.root.join("marker")).unwrap();
        let lookup = work.run(&["--no-record", "--sync", "git"], SCRIPT, &[]);
        assert!(lookup.status.success(), "{}", stderr(&lookup));
        assert!(
            stderr(&lookup).contains("stoop: skip role:"),
            "{}",
            stderr(&lookup)
        );
        assert!(!work.root.join("marker").exists());
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn drop_warning_requires_sync_and_does_not_contact_a_remote() {
    for sync in [false, true] {
        let work = Workspace::new();
        let bin = work.base.join("bin");
        fs::create_dir(&bin).unwrap();
        let git = bin.join("git");
        let contacted = work.base.join("git-contacted");
        fs::write(
            &git,
            format!(
                "#!/bin/sh\nprintf invoked > '{}'\nexit 1\n",
                contacted.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let initial = work.run(&[], SCRIPT, &[("PATH", &path)]);
        assert!(
            initial.status.success() && work.proof_path().exists(),
            "{}",
            stderr(&initial)
        );
        fs::remove_file(work.root.join("marker")).unwrap();
        let opts: &[&str] = if sync { &["--sync", "git"] } else { &[] };
        let failed = work.run(
            opts,
            SCRIPT,
            &[("PATH", &path), ("STOOP_FULL", "1"), ("CONTROL", "fail")],
        );
        let err = stderr(&failed);
        assert_eq!(failed.status.code(), Some(17), "{err}");
        assert_eq!(
            err.contains(
                "copies on the sync remote, if any, are not invalidated and may be used again"
            ),
            sync,
            "incorrect sync warning: {err}"
        );
        assert!(!contacted.exists(), "proof invalidation contacted git");
    }
}

#[test]
fn successful_refusal_reports_local_and_sync_caveat() {
    for sync in [false, true] {
        let work = Workspace::new();
        fs::create_dir_all(work.proof_path().parent().unwrap()).unwrap();
        let target = work.base.join("external-proof");
        fs::write(&target, b"do not follow").unwrap();
        symlink(&target, work.proof_path()).unwrap();
        let opts: &[&str] = if sync { &["--sync", "git"] } else { &[] };
        let failed = work.run(
            opts,
            SCRIPT,
            &[("STOOP_DROP_ON_FAILURE", "1"), ("CONTROL", "fail")],
        );
        let err = stderr(&failed);
        assert_eq!(failed.status.code(), Some(17), "{err}");
        assert!(
            err.contains("stoop: future lookups for role are refused until a proof is recorded or stoop forget role"),
            "successful refusal did not report the local marker: {err}"
        );
        assert_eq!(
            err.contains(
                "copies on the sync remote, if any, are not invalidated and may be used again"
            ),
            sync,
            "incorrect refusal sync caveat: {err}"
        );
        assert!(work.store.join("proofs/role.refused").exists());
        assert!(fs::symlink_metadata(work.proof_path())
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read(target).unwrap(), b"do not follow");
    }
}

#[test]
fn explicit_forget_clears_a_refusal_only_key() {
    let work = Workspace::new();
    let refusal = work.store.join("proofs/role.refused");
    fs::create_dir_all(&refusal).unwrap();
    fs::write(refusal.join("foreign"), b"keep until forget").unwrap();
    let out = support::stoop()
        .current_dir(&work.root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &work.root)
        .args(["forget", "--store"])
        .arg(&work.store)
        .arg("role")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "forget failed to clear a refusal-only key: {}",
        stderr(&out)
    );
    assert!(
        !refusal.exists(),
        "forget retained the refusal and foreign entry"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn refused_key_bypasses_synced_proof_and_late_refusal_stops_a_hit() {
    let work = Workspace::new();
    let remote = work.base.join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(&remote)
        .status()
        .unwrap()
        .success());
    work.init_git();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&work.root)
        .args(["remote", "add", "origin"])
        .arg(&remote)
        .status()
        .unwrap()
        .success());

    let bin = work.base.join("bin");
    fs::create_dir(&bin).unwrap();
    let git = bin.join("git");
    let fetched = work.base.join("fetch-called");
    fs::write(
        &git,
        format!(
            "#!/bin/sh\ncase \" $* \" in *' fetch '*) : > '{}';; esac\nexec /usr/bin/git \"$@\"\n",
            fetched.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:/usr/bin:/bin", bin.display());
    let probe = "if test -f \"$HOME/probe-block\"; then : > \"$HOME/probe-ready\"; while ! test -f \"$HOME/probe-release\"; do sleep 0.05; done; fi; printf ok";
    let initial = work.run(
        &["--sync", "git", "--sync-write", "--probe", probe],
        SCRIPT,
        &[("PATH", &path)],
    );
    assert!(initial.status.success(), "{}", stderr(&initial));
    assert!(
        stderr(&initial).contains("published role"),
        "remote proof was not published: {}",
        stderr(&initial)
    );
    let before = fs::read(work.proof_path()).unwrap();
    fs::remove_file(work.root.join("marker")).unwrap();
    let _ = fs::remove_file(&fetched);
    let refusal = work.store.join("proofs/role.refused");
    fs::create_dir(&refusal).unwrap();
    fs::write(refusal.join("mark-test"), b"").unwrap();
    let blocked = work.run(
        &["--no-record", "--sync", "git", "--probe", probe],
        SCRIPT,
        &[("PATH", &path), ("CONTROL", "fail")],
    );
    assert_eq!(
        blocked.status.code(),
        Some(17),
        "refused remote proof was used: {}",
        stderr(&blocked)
    );
    assert!(
        stderr(&blocked).contains("proof refused after failed command"),
        "{}",
        stderr(&blocked)
    );
    assert!(
        !fetched.exists(),
        "worker fetched a remote proof for a refused key"
    );
    assert_eq!(
        fs::read(work.proof_path()).unwrap(),
        before,
        "refused remote proof was imported"
    );
    fs::remove_dir_all(&refusal).unwrap();
    fs::remove_file(work.root.join("marker")).unwrap();

    fs::write(work.root.join("probe-block"), b"").unwrap();
    let mut child = work
        .command(
            "run",
            &["--no-record", "--sync", "git", "--probe", probe],
            SCRIPT,
        )
        .env("PATH", &path)
        .env("CONTROL", "fail")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    while !work.root.join("probe-ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !work.root.join("probe-ready").exists() {
        let _ = child.kill();
        let _ = child.wait();
        panic!("lookup never reached the probe");
    }
    fs::create_dir(&refusal).unwrap();
    fs::write(refusal.join("mark-test"), b"").unwrap();
    fs::write(work.root.join("probe-release"), b"").unwrap();
    let finish_by = Instant::now() + Duration::from_secs(8);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= finish_by {
            let _ = child.kill();
            let _ = child.wait();
            panic!("lookup did not finish after the probe was released");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let result = child.wait_with_output().unwrap();
    assert_eq!(
        result.status.code(),
        Some(17),
        "late refusal did not stop a selected hit: {}",
        stderr(&result)
    );
    assert!(
        stderr(&result).contains("proof refused after failed command"),
        "{}",
        stderr(&result)
    );
    assert!(
        work.root.join("marker").exists(),
        "the command did not run after the late refusal"
    );
    assert!(!fetched.exists(), "late refusal imported a remote proof");
}

#[test]
fn default_failed_miss_keeps_proofs_and_reverting_skips() {
    let work = Workspace::new();
    work.record();
    let before = fs::read(work.proof_path()).unwrap();
    fs::write(work.root.join("input"), b"changed input").unwrap();
    let failed = work.run(
        &[],
        SCRIPT,
        &[("STOOP_DROP_ON_FAILURE", "0"), ("CONTROL", "fail")],
    );
    assert_eq!(failed.status.code(), Some(17), "{}", stderr(&failed));
    assert_eq!(
        fs::read(work.proof_path()).expect("default failed run removed its prior proof"),
        before
    );
    assert!(
        !stderr(&failed).contains("stoop: dropped "),
        "{}",
        stderr(&failed)
    );
    fs::write(work.root.join("input"), b"first").unwrap();
    let reverted = work.run(&[], SCRIPT, &[("STOOP_DROP_ON_FAILURE", "0")]);
    assert!(reverted.status.success(), "{}", stderr(&reverted));
    assert!(
        stderr(&reverted).contains("stoop: skip role:"),
        "reverted input did not skip: {}",
        stderr(&reverted)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn off_run_does_not_drop_proofs_even_when_opted_in() {
    let work = Workspace::new();
    work.record();
    let before = fs::read(work.proof_path()).unwrap();
    let output = work.run(
        &[],
        SCRIPT,
        &[
            ("STOOP_OFF", "1"),
            ("STOOP_DROP_ON_FAILURE", "1"),
            ("CONTROL", "fail"),
        ],
    );
    assert_eq!(output.status.code(), Some(17), "{}", stderr(&output));
    assert_eq!(
        fs::read(work.proof_path()).expect("STOOP_OFF run removed its prior proof"),
        before
    );
    assert!(
        !stderr(&output).contains("stoop: dropped "),
        "{}",
        stderr(&output)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn failed_no_record_run_keeps_proof_bytes() {
    let work = Workspace::new();
    work.record();
    let before = fs::read(work.proof_path()).unwrap();
    let output = work.run(
        &["--no-record"],
        SCRIPT,
        &[
            ("STOOP_FULL", "1"),
            ("STOOP_DROP_ON_FAILURE", "1"),
            ("CONTROL", "fail"),
        ],
    );
    assert_eq!(output.status.code(), Some(17), "{}", stderr(&output));
    assert_eq!(
        fs::read(work.proof_path()).expect("check role deleted its prior proof"),
        before,
        "check role removed or changed the proof"
    );
    assert!(
        !stderr(&output).contains("stoop: dropped "),
        "{}",
        stderr(&output)
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn passing_record_run_keeps_the_previous_seven_proofs() {
    let work = Workspace::new();
    for length in 1..=7 {
        fs::write(work.root.join("input"), "x".repeat(length)).unwrap();
        let output = work.run(&[], SCRIPT, &[("STOOP_DROP_ON_FAILURE", "1")]);
        assert!(output.status.success(), "{}", stderr(&output));
        assert!(
            stderr(&output).contains("stoop: recorded "),
            "{}",
            stderr(&output)
        );
        assert!(
            work.proof_path().exists(),
            "passing record run removed its proof"
        );
    }
    let before = work.proofs();
    assert_eq!(before.len(), 7);
    fs::write(work.root.join("input"), "x".repeat(8)).unwrap();
    let output = work.run(&[], SCRIPT, &[("STOOP_DROP_ON_FAILURE", "1")]);
    assert!(output.status.success(), "{}", stderr(&output));
    let after = work.proofs();
    assert_eq!(after.len(), 8);
    for proof in before {
        assert!(
            after.contains(&proof),
            "passing run discarded an earlier proof"
        );
    }
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn shadow_check_hit_runs_without_overlay_and_keeps_proof_bytes() {
    let work = Workspace::new();
    let script = "cat input >/dev/null; printf x > marker; printf role-probe";
    let first = work.run(&[], script, &[("STOOP_DEBUG", "1")]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(overlay_was_launched(&first), "{}", stderr(&first));
    let before = fs::read(work.proof_path()).unwrap();
    fs::remove_file(work.root.join("marker")).unwrap();
    let output = work.run(
        &["--no-record"],
        script,
        &[("STOOP_SHADOW", "1"), ("STOOP_DEBUG", "1")],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("stoop: would skip role:"),
        "{}",
        stderr(&output)
    );
    assert_eq!(output.stdout, b"role-probe");
    assert!(!overlay_was_launched(&output), "{}", stderr(&output));
    assert!(work.root.join("marker").exists());
    assert_eq!(fs::read(work.proof_path()).unwrap(), before);
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn check_role_can_use_a_remote_proof_without_writing_its_store() {
    let work = Workspace::new();
    let remote = work.base.join("remote.git");
    assert!(Command::new("git")
        .args(["init", "--bare", "-q"])
        .arg(&remote)
        .status()
        .unwrap()
        .success());
    work.init_git();
    assert!(Command::new("git")
        .arg("-C")
        .arg(&work.root)
        .args(["remote", "add", "origin"])
        .arg(&remote)
        .status()
        .unwrap()
        .success());
    let first = work.run(&["--sync", "git", "--sync-write"], SCRIPT, &[]);
    assert!(first.status.success(), "{}", stderr(&first));
    assert!(
        stderr(&first).contains("published role"),
        "{}",
        stderr(&first)
    );
    fs::remove_dir_all(&work.store).unwrap();
    fs::remove_file(work.root.join("marker")).unwrap();
    let before = snapshot(&work.store);
    let second = work.run(&["--no-record", "--sync", "git"], SCRIPT, &[]);
    assert!(second.status.success(), "{}", stderr(&second));
    assert!(
        stderr(&second).contains("stoop: skip role:"),
        "{}",
        stderr(&second)
    );
    assert!(!work.root.join("marker").exists());
    assert_eq!(
        snapshot(&work.store),
        before,
        "remote lookup changed proof or output state"
    );
}

#[cfg_attr(not(target_os = "linux"), ignore = "requires Linux tracing")]
#[test]
fn failed_record_without_proofs_leaves_proof_store_untouched() {
    for existing_store in [false, true] {
        let work = Workspace::new();
        if existing_store {
            fs::create_dir_all(work.store.join("proofs")).unwrap();
            fs::write(work.store.join("proofs/other.json"), b"other proof").unwrap();
        }
        let before = snapshot(&work.store);
        let output = work.run(
            &[],
            SCRIPT,
            &[("STOOP_DROP_ON_FAILURE", "1"), ("CONTROL", "fail")],
        );
        assert_eq!(output.status.code(), Some(17), "{}", stderr(&output));
        assert_eq!(
            snapshot(&work.store),
            before,
            "failure with no proof changed proof or output state"
        );
        assert!(
            !stderr(&output).contains("stoop: dropped "),
            "{}",
            stderr(&output)
        );
    }
}

fn assert_overlay_start_failed(err: &str) {
    let line = err
        .lines()
        .find(|line| line.starts_with("stoop: not traced (overlay could not start:"))
        .unwrap_or_else(|| panic!("missing overlay startup refusal: {err}"));
    println!("{line}");
}

#[test]
fn unavailable_overlay_keeps_prior_proof_for_record_and_check_runs() {
    let work = Workspace::new();
    work.record();
    let before = fs::read(work.proof_path()).unwrap();
    fs::write(work.root.join("input"), b"changed").unwrap();
    for (check, fail) in [(false, false), (false, true), (true, false), (true, true)] {
        let options: &[&str] = if check { &["--no-record"] } else { &[] };
        let mut command = work.command("run", options, SCRIPT);
        support::fail_overlay_start(&mut command, &work.base);
        let output = command
            .env("CONTROL", if fail { "fail" } else { "pass" })
            .output()
            .unwrap();
        let err = stderr(&output);
        assert_eq!(
            output.status.code(),
            Some(if fail { 17 } else { 0 }),
            "{err}"
        );
        assert!(work.root.join("marker").exists(), "{err}");
        if !check {
            assert_overlay_start_failed(&err);
        }
        assert_eq!(fs::read(work.proof_path()).unwrap(), before, "{err}");
        fs::remove_file(work.root.join("marker")).unwrap();
    }
}

#[test]
fn unavailable_overlay_without_a_prior_proof_stores_no_proof() {
    let work = Workspace::new();
    let mut command = work.command("run", &[], SCRIPT);
    support::fail_overlay_start(&mut command, &work.base);
    let output = command.env("CONTROL", "fail").output().unwrap();
    let err = stderr(&output);
    assert_eq!(output.status.code(), Some(17), "{err}");
    assert_overlay_start_failed(&err);
    assert!(!work.proof_path().exists(), "proof was stored: {err}");
}

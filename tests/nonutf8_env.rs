//! Non-UTF-8 environment bytes must never crash stoop, must not change an unrelated
//! decision, and must make a variable stoop needs unavailable so the job runs.
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

const WORKFLOW: &str = "name: fixture\non: push\ndefaults:\n  run:\n    shell: stoop sh {0}\njobs:\n  stoop-plan:\n    runs-on: ubuntu-latest\n    steps: []\n  a:\n    needs: [stoop-plan]\n    if: ${{ !cancelled() && !contains(needs.stoop-plan.outputs.skip, ',a,') }}\n    runs-on: ubuntu-latest\n    steps:\n      - run: cat a.txt > /dev/null\n";

fn raw(bytes: &[u8]) -> OsString {
    OsString::from_vec(bytes.to_vec())
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-nonutf8-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Dir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.org",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

fn repo(dir: &Path, files: &[(&str, &str)]) {
    for (path, text) in files {
        let file = dir.join(path);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    }
    git(dir, &["init", "-q", "-b", "main"]);
    git(dir, &["add", "."]);
    git(dir, &["commit", "-qm", "fixture"]);
}

fn stoop(dir: &Path, args: &[&str]) -> Command {
    let mut command = support::stoop();
    command
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

fn text(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn assert_no_panic(output: &Output) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "stoop panicked on a non-UTF-8 environment value:\n{}",
        text(output)
    );
}

#[test]
fn plan_survives_an_unrelated_non_utf8_variable() {
    let dir = Dir::new("plan");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = stoop(
        dir.path(),
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--format",
            "json",
        ],
    )
    .env("GITHUB_JOB", "stoop-plan")
    .env("NONUTF8_TEST", raw(b"raw-\xff"))
    .output()
    .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["schema"], "stoop.plan/1");
}

#[test]
fn a_non_utf8_needed_variable_makes_planning_fail_wide() {
    let dir = Dir::new("plan-sha");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = stoop(
        dir.path(),
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--format",
            "json",
        ],
    )
    .env("GITHUB_JOB", "stoop-plan")
    .env("GITHUB_ACTIONS", "true")
    .env("GITHUB_SHA", raw(b"\xff\xfe"))
    .output()
    .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["skip"], serde_json::json!([]), "{plan}");
}

#[test]
fn shell_mode_survives_an_unrelated_non_utf8_variable() {
    let dir = Dir::new("sh");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let runner = dir.path().join("runner");
    fs::create_dir_all(&runner).unwrap();
    fs::write(dir.path().join("step.sh"), "echo ok\n").unwrap();
    let output = stoop(dir.path(), &["sh", "step.sh"])
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_REPOSITORY", "owner/repo")
        .env(
            "GITHUB_WORKFLOW_REF",
            "owner/repo/.github/workflows/ci.yml@refs/heads/main",
        )
        .env("GITHUB_WORKFLOW", "fixture")
        .env("GITHUB_JOB", "a")
        .env("GITHUB_SHA", "1111111111111111111111111111111111111111")
        .env("GITHUB_RUN_ID", "1")
        .env("GITHUB_RUN_ATTEMPT", "1")
        .env("RUNNER_TEMP", &runner)
        .env("NONUTF8_TEST", raw(b"raw-\xff"))
        .output()
        .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("ok"),
        "{}",
        text(&output)
    );
}

#[test]
fn pull_and_ls_survive_an_unrelated_non_utf8_variable() {
    let dir = Dir::new("pull-ls");
    repo(dir.path(), &[("in.txt", "one\n")]);
    let remote = dir.path().join("remote.git");
    git(
        dir.path(),
        &["init", "-q", "--bare", remote.to_str().unwrap()],
    );
    git(
        dir.path(),
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    let ls = stoop(dir.path(), &["ls"])
        .env("NONUTF8_TEST", raw(b"raw-\xff"))
        .output()
        .unwrap();
    assert_no_panic(&ls);
    assert!(ls.status.success(), "{}", text(&ls));
    let pull = stoop(dir.path(), &["pull", "--sync", "git"])
        .env("NONUTF8_TEST", raw(b"raw-\xff"))
        .output()
        .unwrap();
    assert_no_panic(&pull);
    assert!(pull.status.success(), "{}", text(&pull));
}

#[cfg(target_os = "linux")]
#[test]
fn a_changed_non_utf8_variable_invalidates_a_proof() {
    let dir = Dir::new("run-changed");
    repo(dir.path(), &[("in.txt", "NONUTF8_TEST\n")]);
    let first = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("NONUTF8_TEST", raw(b"\xfe"))
        .output()
        .unwrap();
    assert_no_panic(&first);
    assert!(first.status.success(), "{}", text(&first));
    let second = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("NONUTF8_TEST", raw(b"\xff"))
        .output()
        .unwrap();
    assert_no_panic(&second);
    assert!(second.status.success(), "{}", text(&second));
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("stoop: skip"),
        "a changed non-UTF-8 value must not skip:\n{stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn explain_reports_a_changed_non_utf8_variable_as_a_run() {
    let dir = Dir::new("explain-changed");
    repo(dir.path(), &[("in.txt", "NONUTF8_TEST\n")]);
    let first = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("NONUTF8_TEST", raw(b"a-\xfe"))
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", text(&first));
    let explain = stoop(dir.path(), &["explain", "--", "cat", "in.txt"])
        .env("NONUTF8_TEST", raw(b"b-\xfe"))
        .output()
        .unwrap();
    assert_no_panic(&explain);
    assert_eq!(explain.status.code(), Some(1), "{}", text(&explain));
}

#[cfg(target_os = "linux")]
#[test]
fn an_unrelated_non_utf8_value_can_change_without_invalidating_a_proof() {
    let dir = Dir::new("run-unrelated");
    repo(dir.path(), &[("in.txt", "one\n")]);
    let first = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("NONUTF8_UNRELATED", raw(b"\xfe"))
        .output()
        .unwrap();
    assert_no_panic(&first);
    assert!(first.status.success(), "{}", text(&first));
    assert!(String::from_utf8_lossy(&first.stderr).contains("recorded"));
    let second = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("NONUTF8_UNRELATED", raw(b"\xff"))
        .output()
        .unwrap();
    assert_no_panic(&second);
    assert!(second.status.success(), "{}", text(&second));
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("stoop: skip"),
        "{}",
        text(&second)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_non_utf8_stoop_full_still_forces_a_run() {
    let dir = Dir::new("full-non-utf8");
    repo(dir.path(), &[("in.txt", "one\n")]);
    let first = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .output()
        .unwrap();
    assert!(first.status.success(), "{}", text(&first));
    let second = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("STOOP_FULL", raw(b"\xff"))
        .output()
        .unwrap();
    assert_no_panic(&second);
    assert!(second.status.success(), "{}", text(&second));
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        !stderr.contains("stoop: skip"),
        "an unreadable STOOP_FULL must never skip:\n{stderr}"
    );
}

/// The fixture plan, with extra environment, as JSON.
fn plan_with(dir: &Path, env: &[(&str, OsString)]) -> Output {
    let mut command = stoop(
        dir,
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--format",
            "json",
        ],
    );
    command.env("GITHUB_JOB", "stoop-plan");
    for (name, value) in env {
        command.env(name, value);
    }
    command.output().unwrap()
}

#[test]
fn a_non_utf8_stoop_off_bypasses_stoop_and_prints_nothing() {
    let dir = Dir::new("stoop-off");
    repo(dir.path(), &[("a.txt", "a\n")]);
    let output = stoop(dir.path(), &["run", "--", "true"])
        .env("STOOP_OFF", raw(b"\xff"))
        .output()
        .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("stoop:"),
        "a non-UTF-8 STOOP_OFF must bypass stoop, which then prints nothing:\n{}",
        text(&output)
    );
}

#[test]
fn a_non_utf8_stoop_off_forces_the_planner_to_run_every_job() {
    let dir = Dir::new("plan-off");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = plan_with(dir.path(), &[("STOOP_OFF", raw(b"\xff"))]);
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["skip"], serde_json::json!([]), "{plan}");
    assert_eq!(
        plan["jobs"][0]["detail"], "STOOP_FULL or STOOP_OFF enabled",
        "{plan}"
    );
}

#[test]
fn a_non_utf8_stoop_full_marks_the_plan_full() {
    let dir = Dir::new("plan-full");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = plan_with(dir.path(), &[("STOOP_FULL", raw(b"\xff"))]);
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["full"], true, "{plan}");
}

#[test]
fn a_non_utf8_shadow_marks_the_plan_full() {
    let dir = Dir::new("plan-shadow");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = plan_with(dir.path(), &[("STOOP_SHADOW", raw(b"\xff"))]);
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["full"], true, "{plan}");
    assert_eq!(plan["skip"], serde_json::json!([]), "{plan}");
    assert_eq!(plan["jobs"][0]["detail"], "STOOP_SHADOW enabled", "{plan}");
}

#[test]
fn a_non_utf8_github_actions_keeps_the_planner_guards() {
    let dir = Dir::new("plan-actions");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = stoop(
        dir.path(),
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--plan-job",
            "stoop-plan",
            "--format",
            "json",
        ],
    )
    .env("GITHUB_ACTIONS", raw(b"\xff"))
    .env("GITHUB_JOB", "other")
    .output()
    .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["jobs"][0]["decision"], "run", "{plan}");
    assert_eq!(plan["jobs"][0]["code"], "error", "{plan}");
    assert!(
        plan["jobs"][0]["detail"]
            .as_str()
            .is_some_and(|detail| detail.contains("differs from GITHUB_")),
        "{plan}"
    );
}

#[test]
fn a_non_utf8_github_actions_refuses_allow_uses_in_github_format() {
    let dir = Dir::new("plan-allow");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = stoop(
        dir.path(),
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--format",
            "github",
            "--allow-uses",
            "actions/checkout@v4",
        ],
    )
    .env("GITHUB_JOB", "stoop-plan")
    .env("GITHUB_ACTIONS", raw(b"\xff"))
    .output()
    .unwrap();
    assert_no_panic(&output);
    assert!(!output.status.success(), "{}", text(&output));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("only available for local dry runs"),
        "{}",
        text(&output)
    );
}

#[test]
fn a_non_utf8_variable_name_does_not_stop_plan_run_or_sh() {
    let dir = Dir::new("name");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let name = raw(b"\xffNAME");
    let plan = stoop(
        dir.path(),
        &[
            "plan",
            "--workflow",
            ".github/workflows/ci.yml",
            "--format",
            "json",
        ],
    )
    .env("GITHUB_JOB", "stoop-plan")
    .env(&name, "1")
    .output()
    .unwrap();
    assert_no_panic(&plan);
    assert!(plan.status.success(), "{}", text(&plan));
    let run = stoop(dir.path(), &["run", "--", "true"])
        .env(&name, "1")
        .output()
        .unwrap();
    assert_no_panic(&run);
    assert!(run.status.success(), "{}", text(&run));
    fs::write(dir.path().join("step.sh"), "echo ok\n").unwrap();
    let sh = stoop(dir.path(), &["sh", "step.sh"])
        .env(&name, "1")
        .output()
        .unwrap();
    assert_no_panic(&sh);
    assert!(sh.status.success(), "{}", text(&sh));
}

#[cfg(target_os = "linux")]
#[test]
fn a_changed_non_utf8_variable_name_invalidates_a_proof() {
    let dir = Dir::new("name-changed");
    repo(dir.path(), &[("in.txt", "one\n")]);
    let name = raw(b"\xffNAME");
    let first = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env(&name, raw(b"a"))
        .output()
        .unwrap();
    assert_no_panic(&first);
    assert!(first.status.success(), "{}", text(&first));
    let second = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env(&name, raw(b"b"))
        .output()
        .unwrap();
    assert_no_panic(&second);
    assert!(second.status.success(), "{}", text(&second));
    assert!(
        !String::from_utf8_lossy(&second.stderr).contains("stoop: skip"),
        "a changed non-UTF-8 variable name must not skip:\n{}",
        text(&second)
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_non_utf8_salt_keys_every_recorded_environment_hash() {
    let dir = Dir::new("salt");
    repo(dir.path(), &[("in.txt", "NONUTF8_TEST\n")]);
    let output = stoop(dir.path(), &["run", "--", "cat", "in.txt"])
        .env("STOOP_ENV_SALT", raw(b"\xff"))
        .env("NONUTF8_TEST", "one")
        .env("IRRELEVANT_TEST", "unused")
        .output()
        .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let proof = fs::read_dir(dir.path().join(".stoop/proofs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let file: serde_json::Value = serde_json::from_slice(&fs::read(proof.path()).unwrap()).unwrap();
    let env = file["proofs"][0]["env"].as_object().unwrap();
    assert!(env["NONUTF8_TEST"].as_str().unwrap().starts_with("s:"));
    assert_eq!(env["IRRELEVANT_TEST"], "~");
    for (name, hash) in env {
        if hash != "-" && hash != "~" && hash != "!" {
            assert!(
                hash.as_str().unwrap().starts_with("s:"),
                "{name} was recorded unsalted: {hash}"
            );
        }
    }
}

const WORKFLOW_REF: &str = "owner/repo/.github/workflows/ci.yml@refs/heads/main";

fn head_sha(dir: &Path) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

#[test]
fn a_non_utf8_github_actions_keeps_the_planned_revision_guard() {
    let dir = Dir::new("guard-sha");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let output = plan_with(
        dir.path(),
        &[
            ("GITHUB_ACTIONS", raw(b"\xff")),
            ("GITHUB_REPOSITORY", OsString::from("owner/repo")),
            ("GITHUB_WORKFLOW_REF", OsString::from(WORKFLOW_REF)),
            ("STOOP_JOB_WORKFLOW_REF", OsString::from(WORKFLOW_REF)),
            ("GITHUB_SHA", OsString::from("1".repeat(40))),
        ],
    );
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["jobs"][0]["decision"], "run", "{plan}");
    assert_eq!(plan["jobs"][0]["code"], "error", "{plan}");
    assert_eq!(
        plan["jobs"][0]["detail"], "planned revision differs from GITHUB_SHA",
        "{plan}"
    );
}

#[test]
fn a_non_utf8_github_actions_keeps_the_workflow_ref_guard() {
    let dir = Dir::new("guard-ref");
    repo(
        dir.path(),
        &[(".github/workflows/ci.yml", WORKFLOW), ("a.txt", "a\n")],
    );
    let sha = head_sha(dir.path());
    let output = plan_with(
        dir.path(),
        &[
            ("GITHUB_ACTIONS", raw(b"\xff")),
            ("GITHUB_REPOSITORY", OsString::from("owner/repo")),
            ("GITHUB_WORKFLOW_REF", OsString::from(WORKFLOW_REF)),
            ("GITHUB_SHA", OsString::from(sha)),
        ],
    );
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["jobs"][0]["code"], "error", "{plan}");
    assert_eq!(
        plan["jobs"][0]["detail"], "STOOP_JOB_WORKFLOW_REF must equal GITHUB_WORKFLOW_REF",
        "{plan}"
    );
}

#[test]
fn a_non_utf8_github_actions_opens_the_journal_and_blocks_it_on_failure() {
    let dir = Dir::new("journal-open");
    repo(dir.path(), &[("a.txt", "a\n")]);
    let runner = dir.path().join("runner");
    fs::create_dir_all(&runner).unwrap();
    fs::write(dir.path().join("step.sh"), "echo ok\n").unwrap();
    let output = stoop(dir.path(), &["sh", "step.sh"])
        .env("GITHUB_ACTIONS", raw(b"\xff"))
        .env("STOOP_SYNC", "git")
        .env("STOOP_SYNC_WRITE", "1")
        .env("RUNNER_TEMP", &runner)
        .output()
        .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    assert!(
        runner.join("stoop/journal.blocked").exists(),
        "an unreadable GITHUB_ACTIONS must open the journal; without GITHUB_REPOSITORY the open fails and blocks it:\n{}",
        text(&output)
    );
}

#[test]
fn a_non_utf8_github_actions_writes_the_oidc_block_marker() {
    let dir = Dir::new("oidc-marker");
    repo(dir.path(), &[("a.txt", "a\n")]);
    let runner = dir.path().join("runner");
    fs::create_dir_all(&runner).unwrap();
    fs::write(dir.path().join("step.sh"), "echo ok\n").unwrap();
    let output = stoop(dir.path(), &["sh", "--allow-id-token", "step.sh"])
        .env("GITHUB_ACTIONS", raw(b"\xff"))
        .env("STOOP_SYNC", "git")
        .env("STOOP_SYNC_WRITE", "1")
        .env("RUNNER_TEMP", &runner)
        .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_URL")
        .output()
        .unwrap();
    assert_no_panic(&output);
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        fs::read(runner.join("stoop/journal.blocked")).unwrap(),
        b"OIDC request credentials passed".to_vec(),
        "{}",
        text(&output)
    );
}

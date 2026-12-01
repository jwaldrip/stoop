mod support;

use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-ledger-e2e-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn cmd(&self) -> Command {
        let mut cmd = support::stoop();
        cmd.current_dir(&self.0)
            .env("RUNNER_TEMP", &self.0)
            .env("GITHUB_ACTIONS", "true")
            .env("STOOP_STORE", self.0.join("store"))
            .env_remove("STOOP_NO_RECORD")
            .env_remove("STOOP_SHADOW")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_PASS_ENV")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_URL")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env_remove("STOOP_TEST_PANIC")
            .env_remove("STOOP_TEST_BLOCK_FAIL");
        cmd
    }
    #[cfg(unix)]
    fn ledger(&self) -> Vec<Value> {
        fs::read_to_string(self.0.join("stoop/ledger-v1.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(cmd: &mut Command) -> Output {
    cmd.output().unwrap()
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
#[cfg(unix)]
fn shell() -> &'static str {
    "/bin/sh"
}

#[cfg(unix)]
#[test]
fn ledger_one_row_for_run_sh_and_default_no_rows_for_explain_or_non_actions() {
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    fs::write(&script, "printf shell\n").unwrap();
    success(&run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "printf run"])
        .env("STOOP_NO_RECORD", "1")));
    success(&run(fixture
        .cmd()
        .args([shell(), "-c", "printf default"])
        .env("STOOP_OFF", "1")));
    success(&run(fixture
        .cmd()
        .arg("sh")
        .arg(&script)
        .env("STOOP_NO_RECORD", "1")));
    let _ = run(fixture
        .cmd()
        .args(["explain", "--", shell(), "-c", "exit 0"]));
    let rows = fixture.ledger();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["decision"], "ran");
    assert_eq!(rows[1]["decision"], "off");
    assert_eq!(rows[2]["decision"], "ran");
    assert!(rows
        .iter()
        .all(|row| row["v"] == 1 && row["status"] == 0 && row["dir"] == "."));
    assert!(!fixture.0.join("stoop/journal.json").exists());
    let other = Fixture::new();
    success(&run(other
        .cmd()
        .args(["run", "--", shell(), "-c", "exit 0"])
        .env_remove("GITHUB_ACTIONS")
        .env("STOOP_OFF", "1")));
    assert!(!other.0.join("stoop/ledger-v1.jsonl").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn ledger_records_real_record_skip_shadow_and_shadow_failure() {
    let fixture = Fixture::new();
    let root = fixture.0.join("root");
    let store = fixture.0.join("store");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("input"), "first").unwrap();
    let command = |shadow: bool, check: bool, control: &str| {
        let mut cmd = support::stoop();
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &fixture.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("CONTROL", control)
            .current_dir(&root)
            .args(["run", "--key", "ledger-role", "--ignore-env", "CONTROL"]);
        if check {
            cmd.arg("--no-record");
        }
        if shadow {
            cmd.env("STOOP_SHADOW", "1");
        }
        cmd.args([
            "--",
            "sh",
            "-c",
            "cat input >/dev/null; [ \"$CONTROL\" != fail ] || exit 17",
        ]);
        cmd.output().unwrap()
    };
    success(&command(false, false, "pass"));
    success(&command(false, true, "pass"));
    success(&command(true, true, "pass"));
    let failed = command(true, true, "fail");
    assert_eq!(failed.status.code(), Some(17), "{}", text(&failed));
    let rows = fixture.ledger();
    assert_eq!(rows.len(), 4);
    let decisions: Vec<_> = rows
        .iter()
        .map(|row| row["decision"].as_str().unwrap())
        .collect();
    assert_eq!(
        decisions,
        ["recorded", "skipped", "would-skip", "would-skip-failed"]
    );
    assert_eq!(rows[3]["status"], 17);
    assert_eq!(rows[3]["record"], false);
    assert_eq!(rows[3]["shadow"], true);
}

#[cfg(unix)]
#[test]
fn ledger_sixteen_concurrent_processes_append_valid_rows() {
    let fixture = Fixture::new();
    let mut children = Vec::new();
    for n in 0..16 {
        children.push(
            fixture
                .cmd()
                .args(["run", "--", shell(), "-c", &format!("printf {n}")])
                .env("STOOP_OFF", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
    }
    for child in children {
        success(&child.wait_with_output().unwrap());
    }
    let rows = fixture.ledger();
    assert_eq!(rows.len(), 16);
    assert!(rows
        .iter()
        .all(|row| row["decision"] == "off" && row["status"] == 0));
}

#[cfg(unix)]
#[test]
fn ledger_writers_wait_for_the_shared_lock() {
    let fixture = Fixture::new();
    let dir = fixture.0.join("stoop");
    fs::create_dir_all(&dir).unwrap();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(dir.join("ledger-v1.lock"))
        .unwrap();
    lock.lock().unwrap();
    let mut child = fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "printf done > marker"])
        .env("STOOP_OFF", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while !fixture.0.join("marker").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(
        fixture.0.join("marker").exists(),
        "the command did not start"
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        child.try_wait().unwrap().is_none(),
        "writer ignored ledger lock"
    );
    assert!(
        !dir.join("ledger-v1.jsonl").exists(),
        "row written without ledger lock"
    );
    drop(lock);
    assert!(child.wait().unwrap().success());
    assert_eq!(fixture.ledger().len(), 1);
}

#[cfg(unix)]
#[test]
fn shell_check_role_never_creates_a_publishing_journal() {
    for switch in ["argument", "environment", "off"] {
        let fixture = Fixture::new();
        let script = fixture.0.join("script.sh");
        fs::write(&script, "exit 0\n").unwrap();
        let mut command = fixture.cmd();
        command.arg("sh");
        if switch == "argument" {
            command.arg("--no-record");
        } else if switch == "environment" {
            command.env("STOOP_NO_RECORD", "1");
        } else {
            command.env("STOOP_OFF", "1");
        }
        let out = run(command
            .arg(script)
            .env("STOOP_SYNC", "git")
            .env("STOOP_SYNC_WRITE", "1"));
        success(&out);
        assert!(!fixture.0.join("stoop/journal.json").exists(), "{switch}");
        assert!(
            !fixture.0.join("stoop/journal.blocked").exists(),
            "{switch}"
        );
        assert!(!text(&out).contains("job record not written"), "{switch}");
    }
}

fn row(decision: &str, n: usize) -> Value {
    json!({"v":1,"decision":decision,"status":0,"key":format!("key-{n}"),"record":true,"shadow":false,"full":false,"lookup_ms":2,"command_ms":3,"dropped":n,"reason":"no proof yet","dir":".","command":format!("echo row {n}")})
}
fn write_rows(fixture: &Fixture, rows: &[Value]) {
    let path = fixture.0.join("stoop");
    fs::create_dir_all(&path).unwrap();
    let body = rows
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(path.join("ledger-v1.jsonl"), body).unwrap();
}

#[test]
fn summary_counts_every_decision_and_sums_timings() {
    let fixture = Fixture::new();
    let decisions = [
        "skipped",
        "would-skip",
        "would-skip-failed",
        "ran",
        "recorded",
        "unrecorded",
        "failed",
        "untraced",
        "plain",
        "off",
    ];
    write_rows(
        &fixture,
        &decisions
            .iter()
            .enumerate()
            .map(|(n, d)| row(d, n))
            .collect::<Vec<_>>(),
    );
    let summary = fixture.0.join("summary.md");
    let out = run(fixture
        .cmd()
        .arg("summary")
        .env("GITHUB_JOB", "lint")
        .env("GITHUB_RUN_ATTEMPT", "2")
        .env("STOOP_STORE_STATE", "verified")
        .env("STOOP_SHADOW", "1")
        .env("GITHUB_STEP_SUMMARY", &summary));
    success(&out);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let totals: Value =
        serde_json::from_str(stdout.strip_prefix("stoop: totals ").unwrap()).unwrap();
    assert_eq!(totals["commands"], 10);
    for name in [
        "skipped",
        "would_skip",
        "would_skip_failed",
        "ran",
        "recorded",
        "unrecorded",
        "failed",
        "untraced",
        "plain",
        "off",
    ] {
        assert_eq!(totals[name], 1, "{name}");
    }
    assert_eq!(totals["lookup_ms"], 20);
    assert_eq!(totals["command_ms"], 30);
    assert_eq!(totals["dropped"], 45);
    assert_eq!(totals["mode"], "shadow");
    assert_eq!(totals["attempt"], 2);
    assert_eq!(totals["store"], "verified");
    let body = fs::read_to_string(summary).unwrap();
    assert!(body.contains("Misses by reason:"));
    assert!(body.contains("echo row 9"));
}

#[test]
fn summary_caps_table_and_escapes_markup() {
    let fixture = Fixture::new();
    let mut rows = Vec::new();
    for n in 0..5000 {
        let mut item = row("ran", n);
        item["command"] = Value::String(format!("<script>|{}", "x".repeat(180)));
        rows.push(item);
    }
    write_rows(&fixture, &rows);
    let summary = fixture.0.join("summary.md");
    success(&run(fixture
        .cmd()
        .arg("summary")
        .env("GITHUB_STEP_SUMMARY", &summary)));
    let body = fs::read_to_string(summary).unwrap();
    assert!(body.len() <= 512 * 1024);
    assert!(body.contains(" more\n"));
    assert!(body.contains("&lt;script&gt;&#124;"));
    assert!(!body.contains("<script>"));
}

#[cfg(unix)]
#[test]
fn actions_usage_fallback_preserves_command_status_and_invalidates_only_recorders() {
    let fixture = Fixture::new();
    let proofs = fixture.0.join("store/proofs");
    fs::create_dir_all(&proofs).unwrap();
    fs::write(proofs.join("old.json"), "old proof").unwrap();
    let success_out = run(fixture
        .cmd()
        .args(["run", "--unknown", "--", shell(), "-c", "exit 0"]));
    success(&success_out);
    assert!(text(&success_out).contains("running the command plainly"));
    assert!(proofs.exists());
    let child_two = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "exit 2"])
        .env("STOOP_NO_RECORD", "1"));
    assert_eq!(child_two.status.code(), Some(2));
    assert!(!text(&child_two).contains("running the command plainly"));
    let checked = run(fixture.cmd().args([
        "run",
        "--no-record",
        "--unknown",
        "--",
        shell(),
        "-c",
        "exit 9",
    ]));
    assert_eq!(checked.status.code(), Some(9));
    assert!(proofs.exists());
    let failed = run(fixture
        .cmd()
        .args(["run", "--unknown", "--", shell(), "-c", "exit 7"]));
    assert_eq!(failed.status.code(), Some(7));
    assert!(text(&failed).contains("dropped every proof"));
    assert!(!proofs.exists());
    let ordinary = run(fixture
        .cmd()
        .args(["run", "--unknown", "--", shell(), "-c", "exit 0"])
        .env_remove("GITHUB_ACTIONS"));
    assert_eq!(ordinary.status.code(), Some(2));
    assert!(!text(&ordinary).contains("running the command plainly"));
}

#[cfg(unix)]
#[test]
fn actions_invalid_restore_declaration_runs_the_original_command() {
    let fixture = Fixture::new();
    let out = run(fixture.cmd().args([
        "run",
        "--restore",
        "../outside",
        "--",
        shell(),
        "-c",
        "printf ran > marker",
    ]));
    success(&out);
    assert!(text(&out).contains("running the command plainly"));
    assert_eq!(fs::read_to_string(fixture.0.join("marker")).unwrap(), "ran");
}

#[cfg(unix)]
#[test]
fn usage_fallback_preserves_explicit_oidc_opt_in_without_dropping_proofs() {
    let fixture = Fixture::new();
    let proofs = fixture.0.join("store/proofs");
    fs::create_dir_all(&proofs).unwrap();
    fs::write(proofs.join("old.json"), "old proof").unwrap();
    let out = run(fixture
        .cmd()
        .args([
            "run",
            "--allow-id-token",
            "--unknown",
            "--",
            shell(),
            "-c",
            "[ \"$ACTIONS_ID_TOKEN_REQUEST_TOKEN\" = fixture-token ] || exit 99; exit 7",
        ])
        .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-token"));
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert!(
        proofs.join("old.json").exists(),
        "OIDC-passing run dropped proofs"
    );
}

#[cfg(unix)]
#[test]
fn usage_errors_cannot_issue_workflow_commands() {
    let fixture = Fixture::new();
    let out = run(fixture.cmd().args([
        "run",
        "--bad\n::error::x\n##[error]x",
        "--",
        shell(),
        "-c",
        "exit 0",
    ]));
    success(&out);
    let output = text(&out);
    assert!(
        output
            .lines()
            .all(|line| !line.starts_with("::error::") && !line.starts_with("##[error]")),
        "{output}"
    );
}

#[cfg(unix)]
#[test]
fn mcp_child_usage_fallback_writes_no_ledger() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["run", "--status-fd", "1", "--", shell(), "-c", "exit 0"]));
    success(&out);
    assert!(!fixture.0.join("stoop/ledger-v1.jsonl").exists());
}

#[cfg(unix)]
#[test]
fn actions_shell_usage_fallback_runs_the_readable_script() {
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    fs::write(&script, "exit 3\n").unwrap();
    let out = run(fixture.cmd().args(["sh", "--bad"]).arg(script));
    assert_eq!(out.status.code(), Some(3));
    assert!(text(&out).contains("running the command plainly"));
}

#[cfg(unix)]
#[test]
fn publishing_shell_fallback_blocks_journal_before_launch() {
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    fs::write(
        &script,
        "test -f \"$RUNNER_TEMP/stoop/journal.blocked\" || exit 98\nprintf ran > ran\n",
    )
    .unwrap();
    let out = run(fixture
        .cmd()
        .args(["sh", "--sync", "git", "--sync-write", "--bad"])
        .arg(&script));
    assert!(
        out.status.success(),
        "publishing fallback ran before the journal was blocked: {}",
        text(&out)
    );
    assert!(fixture.0.join("stoop/journal.blocked").is_file());
    assert_eq!(fs::read_to_string(fixture.0.join("ran")).unwrap(), "ran");
    let later = run(fixture
        .cmd()
        .arg("sh")
        .arg(&script)
        .env("STOOP_SYNC", "git")
        .env("STOOP_SYNC_WRITE", "1"));
    success(&later);
    assert!(!fixture.0.join("stoop/journal.json").exists());
}

#[cfg(unix)]
#[test]
fn publishing_shell_fallback_refuses_when_marker_cannot_be_written() {
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    let bad_temp = fixture.0.join("not-a-directory");
    fs::write(&script, "printf ran > must-not-run\n").unwrap();
    fs::write(&bad_temp, "file").unwrap();
    let out = run(fixture
        .cmd()
        .args(["sh", "--sync", "git", "--sync-write", "--bad"])
        .arg(&script)
        .env("RUNNER_TEMP", &bad_temp));
    assert_ne!(out.status.code(), Some(0), "{}", text(&out));
    assert!(
        !fixture.0.join("must-not-run").exists(),
        "unsafe fallback ran"
    );
    let message = text(&out);
    assert!(message.contains("journal.blocked"), "{message}");
    assert!(message.contains("refusing to run"), "{message}");
}

#[cfg(unix)]
#[test]
fn publishing_shell_fallback_refuses_a_symlinked_journal_marker() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    let target = fixture.0.join("sentinel");
    fs::write(&script, "printf ran > must-not-run\n").unwrap();
    fs::write(&target, "keep").unwrap();
    fs::create_dir_all(fixture.0.join("stoop")).unwrap();
    symlink(&target, fixture.0.join("stoop/journal.blocked")).unwrap();
    let out = run(fixture
        .cmd()
        .args(["sh", "--sync", "git", "--sync-write", "--bad"])
        .arg(&script));
    assert_ne!(
        out.status.code(),
        Some(0),
        "symlinked journal marker was accepted"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    assert!(!fixture.0.join("must-not-run").exists());
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn oidc_marker_failure_cannot_fall_back_even_if_retry_would_succeed() {
    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    fs::write(&script, "printf ran > must-not-run\n").unwrap();
    let out = run(fixture
        .cmd()
        .args(["sh", "--allow-id-token"])
        .arg(&script)
        .env("STOOP_SYNC", "git")
        .env("STOOP_SYNC_WRITE", "1")
        .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-token")
        .env("STOOP_TEST_BLOCK_FAIL", "1"));
    assert_eq!(
        out.status.code(),
        Some(2),
        "OIDC safety refusal fell back: {}",
        text(&out)
    );
    assert!(
        !fixture.0.join("must-not-run").exists(),
        "OIDC safety refusal ran the command"
    );
}

#[test]
fn store_commands_require_scope_and_neutralize_untrusted_reasons() {
    let fixture = Fixture::new();
    for action in ["verify", "attest"] {
        let no_scope = run(fixture
            .cmd()
            .args(["store", action, "--store"])
            .arg(fixture.0.join("store")));
        assert_eq!(no_scope.status.code(), Some(2), "{}", text(&no_scope));
        assert!(text(&no_scope).contains("--scope is required"));
    }
    let path = fixture.0.join("missing\n::error::x\n##[error]x");
    let output = run(fixture
        .cmd()
        .args(["store", "attest", "--scope", "example", "--store"])
        .arg(path));
    success(&output);
    let printed = text(&output);
    assert!(printed.contains("store not attested"));
    assert!(
        printed
            .lines()
            .all(|line| !line.starts_with("::error::") && !line.starts_with("##[error]")),
        "{printed}"
    );
}

#[cfg(unix)]
#[test]
fn store_attestation_refuses_a_symlinked_store_root() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new();
    let real = fixture.0.join("real");
    let link = fixture.0.join("link");
    fs::create_dir(&real).unwrap();
    symlink(&real, &link).unwrap();
    let out = run(fixture
        .cmd()
        .args(["store", "attest", "--scope", "example", "--store"])
        .arg(&link));
    success(&out);
    assert!(
        text(&out).contains("store not attested: store is not a directory"),
        "{}",
        text(&out)
    );
    assert!(!real.join("attest-v1.json").exists());
}

fn proof_file(dir: &Path, key: &str, timestamps: &[u64]) {
    fs::create_dir_all(dir.join("proofs")).unwrap();
    fs::create_dir_all(dir.join("stats")).unwrap();
    let proofs: Vec<Value> = timestamps
        .iter()
        .map(|created| json!({"created": created, "argv":[], "env":{}, "inputs":[]}))
        .collect();
    fs::write(
        dir.join("proofs").join(format!("{key}.json")),
        json!({"v":4,"key":key,"proofs":proofs}).to_string(),
    )
    .unwrap();
    fs::write(dir.join("stats").join(format!("{key}.json")), "{}").unwrap();
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn prune_by_age_removes_expired_proofs_and_their_stats() {
    let fixture = Fixture::new();
    let store = fixture.0.join("store");
    proof_file(&store, "expired", &[1]);
    proof_file(&store, "mixed", &[1, now()]);
    let out = run(fixture.cmd().args(["prune", "--local", "--max-age", "1h"]));
    success(&out);
    assert!(text(&out).contains("pruned 2 proofs"));
    assert!(!store.join("proofs/expired.json").exists());
    assert!(!store.join("stats/expired.json").exists());
    let mixed: Value =
        serde_json::from_slice(&fs::read(store.join("proofs/mixed.json")).unwrap()).unwrap();
    assert_eq!(mixed["proofs"].as_array().unwrap().len(), 1);
    assert!(store.join("stats/mixed.json").exists());
}

#[test]
fn prune_by_size_removes_oldest_keys_and_stats() {
    let fixture = Fixture::new();
    let store = fixture.0.join("store");
    proof_file(&store, "old", &[1]);
    proof_file(&store, "new", &[now()]);
    let size: u64 = [
        "proofs/old.json",
        "proofs/new.json",
        "stats/old.json",
        "stats/new.json",
    ]
    .iter()
    .map(|path| fs::metadata(store.join(path)).unwrap().len())
    .sum();
    let capped = run(fixture.cmd().args([
        "prune",
        "--local",
        "--max-age",
        "0",
        "--max-size",
        &(size - 1).to_string(),
    ]));
    success(&capped);
    assert!(
        !store.join("proofs/old.json").exists(),
        "oldest proof survived"
    );
    assert!(
        !store.join("stats/old.json").exists(),
        "oldest sidecar survived"
    );
    assert!(
        store.join("proofs/new.json").exists(),
        "newest proof was removed first"
    );
    assert!(
        store.join("stats/new.json").exists(),
        "newest sidecar was removed first"
    );
    fs::write(store.join("extra-cache-data"), vec![0_u8; 2048]).unwrap();
    let out = run(fixture
        .cmd()
        .args(["prune", "--local", "--max-age", "0", "--max-size", "0"]));
    success(&out);
    assert!(text(&out).contains("pruned 1 proofs"));
    assert!(!store.join("proofs/old.json").exists());
    assert!(!store.join("stats/old.json").exists());
    assert!(!store.join("proofs/new.json").exists());
    assert!(!store.join("stats/new.json").exists());
    assert!(
        !store.join("extra-cache-data").exists(),
        "oversized store was not emptied"
    );
    let invalid = run(fixture
        .cmd()
        .args(["prune", "--local", "--max-size", "fish"]));
    assert_eq!(invalid.status.code(), Some(2));
}

#[test]
fn prune_refuses_repository_root_and_ancestors() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("sentinel"), "keep").unwrap();
    let out = run(fixture
        .cmd()
        .args(["prune", "--local", "--store", ".", "--max-size", "0"]));
    success(&out);
    assert!(text(&out).contains("store is the repository root or an ancestor"));
    assert!(
        fixture.0.join("sentinel").exists(),
        "prune removed the repository"
    );
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_before_runs_resolved_command_and_preserves_status() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "exit 7"])
        .env("STOOP_TEST_PANIC", "before"));
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert!(text(&out).contains("internal error before the command started"));
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_idle_refuses_to_guess_a_command() {
    let fixture = Fixture::new();
    let marker = fixture.0.join("marker");
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c"])
        .arg(format!("touch {}", marker.display()))
        .env("STOOP_TEST_PANIC", "idle"));
    assert_eq!(out.status.code(), Some(125));
    assert!(text(&out).contains("refusing to guess"));
    assert!(!marker.exists());
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_after_keeps_both_command_statuses_without_relaunch() {
    let fixture = Fixture::new();
    for status in [0, 7] {
        let out = run(fixture
            .cmd()
            .args(["run", "--", shell(), "-c", &format!("exit {status}")])
            .env("STOOP_NO_RECORD", "1")
            .env("STOOP_TEST_PANIC", "after"));
        assert_eq!(out.status.code(), Some(status), "{}", text(&out));
        assert!(text(&out).contains("internal error after the command finished"));
    }
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_during_untraced_fails_closed_and_names_the_surviving_command() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "sleep 1"])
        .env("STOOP_NO_RECORD", "1")
        .env("STOOP_TEST_PANIC", "during-untraced"));
    assert_eq!(out.status.code(), Some(125), "{}", text(&out));
    assert!(text(&out).contains("was running untraced: injected during panic; the command was not stopped and may still be running"));
    assert!(text(&out).contains("::error title=stoop::"));
}

#[cfg(all(feature = "fault-injection", target_os = "linux"))]
#[test]
fn panic_during_attached_trace_reports_stopped_and_fails_closed() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "sleep 1"])
        .env("STOOP_TEST_PANIC", "during-traced"));
    assert_eq!(out.status.code(), Some(125), "{}", text(&out));
    assert!(text(&out).contains("internal error while tracing"));
    assert!(text(&out).contains("injected during panic; the command was stopped"));
    assert!(text(&out).contains("::error title=stoop::"));
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_before_trace_promotion_never_claims_a_child_was_stopped() {
    let fixture = Fixture::new();
    let marker = fixture.0.join("marker");
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c"])
        .arg(format!("touch {}", marker.display()))
        .env("STOOP_TEST_PANIC", "before-tracer-promotion"));
    assert_eq!(out.status.code(), Some(125), "{}", text(&out));
    assert!(text(&out).contains("was running untraced: injected before tracer promotion; the command was not stopped and may still be running"));
    assert!(!marker.exists());
}

#[test]
fn cli_rejects_unexpected_summary_arguments() {
    let fixture = Fixture::new();
    assert_eq!(
        run(fixture.cmd().args(["summary", "extra"])).status.code(),
        Some(2)
    );
}

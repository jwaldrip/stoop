mod support;
#[cfg(target_os = "linux")]
use support::ClearStoopEnv;

#[cfg(unix)]
use serde_json::{json, Value};
use std::fs;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!(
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
fn record_failure_annotation_names_key_and_preserves_exit() {
    let fixture = Fixture::new();
    for shadow in ["", "1"] {
        let out = run(fixture
            .cmd()
            .args([
                "run",
                "--quiet",
                "--key",
                "phoneware-ci",
                "--",
                shell(),
                "-c",
                "printf 'child stdout\\n'; printf 'child stderr\\n' >&2; exit 23",
            ])
            .env("STOOP_SHADOW", shadow));
        assert_eq!(out.status.code(), Some(23), "{}", text(&out));
        assert_eq!(out.stdout, b"child stdout\n");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("child stderr\n"), "{stderr}");
        assert_eq!(
            stderr
                .lines()
                .filter(|line| *line
                    == "::error title=stoop::phoneware-ci: command failed with exit status 23")
                .count(),
            1,
            "{stderr}"
        );
    }
    let rows = fixture.ledger();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .all(|row| row["status"] == 23 && row["key"] == "phoneware-ci"));
}

#[cfg(unix)]
#[test]
fn record_failure_annotation_names_shell_key() {
    let fixture = Fixture::new();
    let script = fixture.0.join("step.sh");
    fs::write(&script, "exit 17\n").unwrap();
    let out = run(fixture.cmd().args(["sh", "--quiet"]).arg(&script));
    assert_eq!(out.status.code(), Some(17), "{}", text(&out));
    let rows = fixture.ledger();
    let key = rows[0]["key"].as_str().unwrap();
    assert!(key.starts_with("sh-"), "{key}");
    assert!(
        text(&out).contains(&format!(
            "::error title=stoop::{key}: command failed with exit status 17"
        )),
        "{}",
        text(&out)
    );
}

#[cfg(unix)]
#[test]
fn record_failure_annotation_is_scoped_and_safe() {
    let fixture = Fixture::new();
    for (github, setting, status) in [
        (Some("true"), Some(("STOOP_NO_RECORD", "1")), 9),
        (Some("true"), Some(("STOOP_OFF", "1")), 9),
        (Some("false"), None, 9),
        (None, None, 9),
        (Some("true"), None, 0),
    ] {
        let mut cmd = fixture.cmd();
        if let Some(value) = github {
            cmd.env("GITHUB_ACTIONS", value);
        } else {
            cmd.env_remove("GITHUB_ACTIONS");
        }
        if let Some((name, value)) = setting {
            cmd.env(name, value);
        }
        let out = run(cmd.args([
            "run",
            "--key",
            "case",
            "--",
            shell(),
            "-c",
            &format!("exit {status}"),
        ]));
        assert_eq!(out.status.code(), Some(status), "{}", text(&out));
        assert!(
            !text(&out).contains("::error title=stoop::"),
            "{}",
            text(&out)
        );
    }

    let out = run(fixture.cmd().args([
        "run",
        "--key",
        "ci\n::error::forged",
        "--",
        shell(),
        "-c",
        "exit 11",
    ]));
    assert_eq!(out.status.code(), Some(11), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "::error title=stoop::ci___error__forged: command failed with exit status 11"
        ),
        "{stderr}"
    );
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.starts_with("::error"))
            .count(),
        1,
        "{stderr}"
    );

    let out = run(fixture.cmd().args(["run", "--key", "no-command"]));
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        !text(&out).contains("::error title=stoop::"),
        "{}",
        text(&out)
    );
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
        cmd.clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &fixture.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("CONTROL", control)
            .current_dir(&root)
            .args([
                "run",
                "--key",
                "ledger-role",
                "--ignore-env",
                "CONTROL",
                "--ignore-env",
                "STOOP_SHADOW",
            ]);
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

#[cfg(target_os = "linux")]
#[test]
fn git_overrides_are_not_inputs_and_skips_report_saved_time() {
    let fixture = Fixture::new();
    let root = fixture.0.join("root");
    let store = fixture.0.join("store");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("input"), "input").unwrap();
    // This fixture has no repository, so Git's discovery of .git cannot affect the result.
    fs::write(root.join(".stoopignore"), ".git\n").unwrap();
    let command = |stale: &str, caller_value: &str, check: bool| {
        let mut cmd = support::stoop();
        cmd.clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &fixture.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_COUNT", "1")
            .env(
                "GIT_CONFIG_PARAMETERS",
                "'maintenance.auto=true' 'fixture.flag=enabled'",
            )
            .env("GIT_CONFIG_KEY_0", "fixture.value")
            .env("GIT_CONFIG_VALUE_0", caller_value)
            .env("GIT_CONFIG_KEY_1", stale)
            .env("GIT_CONFIG_VALUE_1", stale)
            .env("GIT_CONFIG_KEY_2", stale)
            .env("GIT_CONFIG_VALUE_2", stale)
            .current_dir(&root)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "git",
                "--env",
                "GIT_CONFIG_KEY_1",
                "--env",
                "GIT_CONFIG_VALUE_2",
            ]);
        if check {
            cmd.arg("--no-record");
        }
        cmd.args([
            "--",
            "sh",
            "-c",
            "cat input >/dev/null; git config --get maintenance.auto; git config --get gc.auto; git config --get fixture.value; sleep 1",
        ]);
        cmd.output().unwrap()
    };

    let recorded = command("stale-first", "preserved", false);
    success(&recorded);
    assert_eq!(recorded.stdout, b"false\n0\npreserved\n");
    assert!(
        text(&recorded).contains("stoop: recorded"),
        "{}",
        text(&recorded)
    );

    let proof_path = store.join("proofs/git.json");
    let mut proof: Value = serde_json::from_slice(&fs::read(&proof_path).unwrap()).unwrap();
    let env = proof["proofs"][0]["env"].as_object().unwrap();
    for (name, value) in [
        ("GIT_CONFIG_KEY_1", "maintenance.auto"),
        ("GIT_CONFIG_VALUE_2", "0"),
    ] {
        assert_eq!(
            env[name],
            blake3::hash(value.as_bytes()).to_hex().to_string()
        );
    }
    for name in ["GIT_CONFIG_VALUE_1", "GIT_CONFIG_KEY_2"] {
        assert!(!env.contains_key(name), "{name} was counted as an input");
    }
    for name in [
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_KEY_0",
        "GIT_CONFIG_VALUE_0",
    ] {
        assert!(env.contains_key(name), "{name} was not counted");
    }

    let skipped = command("stale-second", "preserved", true);
    success(&skipped);
    assert!(skipped.stdout.is_empty(), "{}", text(&skipped));
    assert!(text(&skipped).contains("stoop: skip"), "{}", text(&skipped));
    let rows = fixture.ledger();
    assert_eq!(rows[0]["saved_ms"], 0);
    assert_eq!(rows[1]["decision"], "skipped");
    assert!(rows[1]["saved_ms"].as_u64().unwrap() > 0);

    let changed_caller = command("stale-second", "changed", true);
    success(&changed_caller);
    assert_eq!(changed_caller.stdout, b"false\n0\nchanged\n");
    assert!(
        text(&changed_caller).contains("env `GIT_CONFIG_VALUE_0` changed"),
        "{}",
        text(&changed_caller)
    );

    // A proof of the caller's overwritten value cannot match the supplied value.
    proof["proofs"][0]["env"]["GIT_CONFIG_KEY_1"] =
        json!(blake3::hash(b"stale-second").to_hex().to_string());
    fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let negative = command("stale-second", "preserved", true);
    success(&negative);
    assert!(
        text(&negative).contains("env `GIT_CONFIG_KEY_1` changed"),
        "{}",
        text(&negative)
    );
    assert_eq!(fixture.ledger()[3]["decision"], "ran");

    // A stored unset sentinel cannot match a slot supplied by stoop either.
    proof["proofs"][0]["env"]["GIT_CONFIG_KEY_1"] = json!("u");
    fs::write(&proof_path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let negative_unset = command("stale-second", "preserved", true);
    success(&negative_unset);
    assert!(
        text(&negative_unset).contains("env `GIT_CONFIG_KEY_1` changed (added)"),
        "{}",
        text(&negative_unset)
    );

    let output = run(fixture
        .cmd()
        .arg("summary")
        .env("STOOP_SCOPE", "quality")
        .env("GITHUB_EVENT_NAME", "pull_request"));
    success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let totals: Value =
        serde_json::from_str(stdout.strip_prefix("stoop: totals ").unwrap()).unwrap();
    assert_eq!(totals["saved_ms"], rows[1]["saved_ms"]);
    assert_eq!(totals["scope"], "quality");
    assert_eq!(totals["event"], "pull_request");
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum SlotCase {
    Forced,
    ForcedIgnored,
    Command,
    File,
    ForcedDynamic,
    Dump,
    Unmentioned,
    IgnoredNamed,
}

#[cfg(target_os = "linux")]
fn appended_git_slot_tracks_supplied_value(case: SlotCase) {
    let fixture = Fixture::new();
    let root = fixture.0.join("root");
    let store = fixture.0.join("store");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("input"), "input").unwrap();
    fs::write(root.join(".stoopignore"), ".git\n").unwrap();
    let named_script = "cat input >/dev/null; printf '%s\\n' \"$GIT_CONFIG_KEY_1\"";
    if matches!(case, SlotCase::File) {
        fs::write(root.join("read.sh"), named_script).unwrap();
    }
    let script = match case {
        SlotCase::Forced | SlotCase::ForcedIgnored | SlotCase::Command | SlotCase::IgnoredNamed => {
            named_script
        }
        SlotCase::File => "sh read.sh",
        SlotCase::ForcedDynamic => {
            r#"cat input >/dev/null; prefix=GIT_CONFIG_KEY_; slot=1; eval "printf '%s\n' \"\${$prefix$slot}\"""#
        }
        SlotCase::Dump => "cat input >/dev/null; env",
        SlotCase::Unmentioned => "cat input >/dev/null",
    };
    let command = |with_count: bool, check: bool| {
        let mut cmd = support::stoop();
        cmd.clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &fixture.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .current_dir(&root)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "slot",
                "--ignore-env",
                "GIT_CONFIG_COUNT",
                "--ignore-env",
                "GIT_CONFIG_KEY_0",
                "--ignore-env",
                "GIT_CONFIG_VALUE_0",
            ]);
        if matches!(
            case,
            SlotCase::Forced | SlotCase::ForcedIgnored | SlotCase::ForcedDynamic
        ) {
            cmd.args(["--env", "GIT_CONFIG_KEY_1"]);
        }
        if matches!(case, SlotCase::ForcedIgnored | SlotCase::IgnoredNamed) {
            cmd.args(["--ignore-env", "GIT_CONFIG_KEY_1"]);
        }
        if with_count {
            cmd.env("GIT_CONFIG_COUNT", "1")
                .env("GIT_CONFIG_KEY_0", "fixture.value")
                .env("GIT_CONFIG_VALUE_0", "caller");
        }
        if check {
            cmd.arg("--no-record");
        }
        cmd.args(["--", "sh", "-c", script]);
        cmd.output().unwrap()
    };
    let first = command(false, false);
    success(&first);
    if matches!(case, SlotCase::Unmentioned) {
        assert!(first.stdout.is_empty(), "{}", text(&first));
    } else if matches!(case, SlotCase::Dump) {
        assert!(String::from_utf8_lossy(&first.stdout).contains("GIT_CONFIG_KEY_1=gc.auto"));
    } else {
        assert_eq!(first.stdout, b"gc.auto\n", "{}", text(&first));
    }
    assert!(text(&first).contains("stoop: recorded"), "{}", text(&first));
    let same = command(false, true);
    success(&same);
    assert!(same.stdout.is_empty(), "{}", text(&same));
    assert!(text(&same).contains("stoop: skip"), "{}", text(&same));
    let changed = command(true, true);
    success(&changed);
    if matches!(case, SlotCase::Unmentioned | SlotCase::IgnoredNamed) {
        assert!(text(&changed).contains("stoop: skip"), "{}", text(&changed));
        let proof: Value =
            serde_json::from_slice(&fs::read(store.join("proofs/slot.json")).unwrap()).unwrap();
        let saved = proof["proofs"][0]["env"].as_object().unwrap();
        for name in [
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_1",
            "GIT_CONFIG_VALUE_1",
        ] {
            assert!(!saved.contains_key(name), "{name} should not count");
        }
        return;
    }
    if matches!(case, SlotCase::Dump) {
        assert!(
            String::from_utf8_lossy(&changed.stdout).contains("GIT_CONFIG_KEY_1=maintenance.auto"),
            "{}",
            text(&changed)
        );
    } else {
        assert_eq!(changed.stdout, b"maintenance.auto\n", "{}", text(&changed));
    }
    assert!(
        text(&changed).contains("env `GIT_CONFIG_KEY_1` changed"),
        "{}",
        text(&changed)
    );
    let proof: Value =
        serde_json::from_slice(&fs::read(store.join("proofs/slot.json")).unwrap()).unwrap();
    assert_eq!(
        proof["proofs"][0]["env"]["GIT_CONFIG_KEY_1"],
        blake3::hash(b"gc.auto").to_hex().to_string()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn forced_appended_git_slot_tracks_the_supplied_value() {
    appended_git_slot_tracks_supplied_value(SlotCase::Forced);
}

#[cfg(target_os = "linux")]
#[test]
fn named_appended_git_slot_tracks_the_supplied_value() {
    appended_git_slot_tracks_supplied_value(SlotCase::Command);
}

#[cfg(target_os = "linux")]
#[test]
fn file_named_appended_git_slot_tracks_the_supplied_value() {
    appended_git_slot_tracks_supplied_value(SlotCase::File);
}

#[cfg(target_os = "linux")]
#[test]
fn forced_dynamic_appended_git_slot_tracks_the_supplied_value() {
    appended_git_slot_tracks_supplied_value(SlotCase::ForcedDynamic);
}

#[cfg(target_os = "linux")]
#[test]
fn forced_appended_git_slot_overrides_explicit_ignore() {
    appended_git_slot_tracks_supplied_value(SlotCase::ForcedIgnored);
}

#[cfg(target_os = "linux")]
#[test]
fn environment_dump_binds_generated_git_slots() {
    appended_git_slot_tracks_supplied_value(SlotCase::Dump);
}

#[cfg(target_os = "linux")]
#[test]
fn unmentioned_generated_git_slots_remain_skippable() {
    appended_git_slot_tracks_supplied_value(SlotCase::Unmentioned);
}

#[cfg(target_os = "linux")]
#[test]
fn explicitly_ignored_generated_git_slot_remains_exempt() {
    appended_git_slot_tracks_supplied_value(SlotCase::IgnoredNamed);
}

#[cfg(target_os = "linux")]
#[test]
fn a_changed_package_filename_produces_input_reason_code() {
    let fixture = Fixture::new();
    let root = fixture.0.join("root");
    let store = fixture.0.join("store");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("package.json"), "first").unwrap();
    let command = |check: bool| {
        let mut cmd = support::stoop();
        cmd.clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &root)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &fixture.0)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .current_dir(&root)
            .args(["run", "--key", "package"]);
        if check {
            cmd.arg("--no-record");
        }
        cmd.args(["--", "sh", "-c", "cat package.json >/dev/null"]);
        cmd.output().unwrap()
    };
    success(&command(false));
    fs::write(root.join("package.json"), "second").unwrap();
    success(&command(true));
    let rows = fixture.ledger();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1]["reason_code"], "input", "{:?}", rows[1]);
    assert!(rows[1]["reason"].as_str().unwrap().contains("package.json"));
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

#[cfg(unix)]
fn row(decision: &str, n: usize) -> Value {
    json!({"v":1,"decision":decision,"status":0,"key":format!("key-{n}"),"record":true,"shadow":false,"full":false,"lookup_ms":2,"command_ms":3,"dropped":n,"reason":"no proof yet","dir":".","command":format!("echo row {n}")})
}
#[cfg(unix)]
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

#[cfg(unix)]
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
            .map(|(n, d)| {
                let mut value = row(d, n);
                if *d == "failed" {
                    value["status"] = json!(1);
                }
                if *d == "skipped" {
                    value["saved_ms"] = json!(47);
                }
                value
            })
            .collect::<Vec<_>>(),
    );
    let summary = fixture.0.join("summary.md");
    let out = run(fixture
        .cmd()
        .arg("summary")
        .env("GITHUB_JOB", "lint")
        .env("STOOP_SCOPE", "quality")
        .env("GITHUB_EVENT_NAME", "pull_request")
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
    assert_eq!(totals["saved_ms"], 47);
    assert_eq!(totals["scope"], "quality");
    assert_eq!(totals["event"], "pull_request");
    assert_eq!(totals["dropped"], 45);
    assert_eq!(totals["mode"], "shadow");
    assert_eq!(totals["attempt"], 2);
    assert_eq!(totals["store"], "verified");
    let body = fs::read_to_string(summary).unwrap();
    assert!(body.contains("Misses by reason:"));
    assert!(body.contains("Lookup: 20 ms. Command: 30 ms. Estimated saved: 47 ms."));
    assert!(body.contains("| Lookup ms | Command ms | Estimated saved ms |"));
    assert!(body.contains("| 2 | 3 | 47 |"));
    assert!(body.contains("echo row 9"));
}

#[cfg(unix)]
#[test]
fn summary_accepts_legacy_rows_and_saturates_saved_time() {
    let fixture = Fixture::new();
    let mut first = row("skipped", 0);
    first["saved_ms"] = json!(u64::MAX);
    let mut second = row("skipped", 1);
    second["saved_ms"] = json!(1);
    write_rows(&fixture, &[first, second, row("ran", 2)]);
    let output = run(fixture
        .cmd()
        .arg("summary")
        .env_remove("STOOP_SCOPE")
        .env_remove("GITHUB_EVENT_NAME"));
    success(&output);
    let stdout = String::from_utf8(output.stdout).unwrap();
    let totals: Value =
        serde_json::from_str(stdout.strip_prefix("stoop: totals ").unwrap()).unwrap();
    assert_eq!(totals["commands"], 3);
    assert_eq!(totals["saved_ms"], u64::MAX);
    assert_eq!(totals["scope"], "");
    assert_eq!(totals["event"], "");
}

#[cfg(unix)]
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
fn actions_usage_errors_never_launch_or_remove_proofs() {
    let fixture = Fixture::new();
    let proofs = fixture.0.join("store/proofs");
    fs::create_dir_all(&proofs).unwrap();
    fs::write(proofs.join("old.json"), "old proof").unwrap();
    for action in [true, false] {
        let mut command = fixture.cmd();
        if !action {
            command.env_remove("GITHUB_ACTIONS");
        }
        let out = run(command.args([
            "run",
            "--unknown",
            "--",
            shell(),
            "-c",
            "printf ran > marker",
        ]));
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(
            !fixture.0.join("marker").exists(),
            "usage error launched a child"
        );
        assert_eq!(fs::read(proofs.join("old.json")).unwrap(), b"old proof");
    }
    let child = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "printf x >> count; exit 2"])
        .env("STOOP_NO_RECORD", "1"));
    assert_eq!(child.status.code(), Some(2));
    assert_eq!(
        fs::read(fixture.0.join("count")).unwrap(),
        b"x",
        "child was relaunched"
    );
}

#[cfg(unix)]
#[test]
fn actions_invalid_restore_and_descriptor_refuse_before_launch() {
    let fixture = Fixture::new();
    for options in [&["--restore", "../outside"][..], &["--status-fd", "1"][..]] {
        let out = run(fixture.cmd().arg("run").args(options).args([
            "--",
            shell(),
            "-c",
            "printf ran > marker",
        ]));
        assert_eq!(out.status.code(), Some(2), "{}", text(&out));
        assert!(
            !fixture.0.join("marker").exists(),
            "a refusal launched the child"
        );
        assert!(!fixture.0.join("stoop/journal.json").exists());
    }
}

#[cfg(unix)]
#[test]
fn option_operand_cannot_authorize_oidc_or_launch_a_child() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args([
            "run",
            "--key",
            "--allow-id-token",
            "--",
            shell(),
            "-c",
            "printf ran > marker",
        ])
        .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-token"));
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        !fixture.0.join("marker").exists(),
        "an option operand authorized a child"
    );
    assert!(!text(&out).contains("fixture-token"));
}

#[cfg(unix)]
#[test]
fn shell_usage_error_does_not_guess_the_trailing_script() {
    let fixture = Fixture::new();
    let intended = fixture.0.join("intended.sh");
    let trailing = fixture.0.join("trailing.sh");
    fs::write(&intended, "printf intended > intended-ran\n").unwrap();
    fs::write(&trailing, "printf trailing > trailing-ran\n").unwrap();
    let out = run(fixture
        .cmd()
        .args(["sh", "--bad"])
        .arg(&intended)
        .arg(&trailing));
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(!fixture.0.join("intended-ran").exists());
    assert!(
        !fixture.0.join("trailing-ran").exists(),
        "trailing script was guessed"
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
        "printf ran > marker",
    ]));
    assert_eq!(out.status.code(), Some(2));
    assert!(!fixture.0.join("marker").exists());
    let output = text(&out);
    assert!(
        output
            .lines()
            .all(|line| !line.starts_with("::error::") && !line.starts_with("##[error]")),
        "{output}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn failed_probe_output_neutralizes_workflow_commands() {
    let fixture = Fixture::new();
    let probe = "# ::error::payload ##[error]payload\nexit 1";
    let out = run(fixture.cmd().env_remove("GITHUB_ACTIONS").args([
        "run",
        "--probe",
        probe,
        "--",
        shell(),
        "-c",
        "exit 0",
    ]));
    success(&out);
    let output = text(&out);
    assert!(output.contains("stoop: probe"), "{output}");
    assert!(!output.contains("::error::"), "{output}");
    assert!(!output.contains("##["), "{output}");
}

#[cfg(target_os = "linux")]
#[test]
fn stale_stat_warning_neutralizes_workflow_commands_in_the_path() {
    let fixture = Fixture::new();
    let path = "input\n::error::payload##[error]x";
    let full_path = fixture.0.join(path);
    fs::write(&full_path, "pass").unwrap();
    let original_time = fs::metadata(&full_path).unwrap().modified().unwrap();
    fs::write(fixture.0.join(".stoopignore"), ".cache/\n").unwrap();
    let script = format!(
        "if [ -f .cache/out ]; then stat -c '%s %Y' '{path}' >/dev/null; else mkdir -p .cache; cat '{path}' > .cache/out; fi"
    );
    let invoke = || {
        run(fixture.cmd().env_remove("GITHUB_ACTIONS").args([
            "run",
            "--root",
            ".",
            "--key",
            "stale",
            "--",
            shell(),
            "-c",
            &script,
        ]))
    };
    let first = invoke();
    success(&first);
    assert!(text(&first).contains("stoop: recorded"), "{}", text(&first));
    fs::write(&full_path, "fail").unwrap();
    fs::OpenOptions::new()
        .write(true)
        .open(&full_path)
        .unwrap()
        .set_modified(original_time)
        .unwrap();
    let second = invoke();
    success(&second);
    let output = text(&second);
    assert!(output.contains("stoop: not recorded:"), "{output}");
    assert!(!output.contains("::error::"), "{output}");
    assert!(!output.contains("##["), "{output}");
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn oidc_marker_failure_refuses_the_command() {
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
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(!fixture.0.join("must-not-run").exists());
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn publishing_shell_panic_refuses_if_marker_is_replaced_by_a_symlink() {
    use std::os::unix::fs::symlink;
    use std::time::{Duration, Instant};

    let fixture = Fixture::new();
    let script = fixture.0.join("script.sh");
    let handshake = fixture.0.join("panic");
    let marker = fixture.0.join("stoop/journal.blocked");
    let target = fixture.0.join("outside");
    fs::write(&script, "printf ran > must-not-run\n").unwrap();
    let mut command = fixture.cmd();
    command
        .arg("sh")
        .arg(&script)
        .env("STOOP_SYNC", "git")
        .env("STOOP_SYNC_WRITE", "1")
        .env("STOOP_TEST_PANIC", "before")
        .env("STOOP_TEST_PANIC_WAIT", &handshake)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while !handshake.with_extension("ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    if !handshake.with_extension("ready").exists() {
        let _ = child.kill();
        let output = child.wait_with_output().unwrap();
        panic!("panic handshake did not start: {}", text(&output));
    }
    if marker.exists() {
        fs::remove_file(&marker).unwrap();
    }
    symlink(&target, &marker).unwrap();
    fs::write(handshake.with_extension("go"), b"go").unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(125), "{}", text(&output));
    assert!(!fixture.0.join("must-not-run").exists());
    assert!(!target.exists());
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
    for route in [
        link.clone(),
        PathBuf::from(format!("{}/", link.display())),
        link.join("."),
    ] {
        let out = run(fixture
            .cmd()
            .args(["store", "attest", "--scope", "example", "--store"])
            .arg(&route));
        success(&out);
        assert!(
            text(&out).contains("store not attested: store is not a directory"),
            "route {}: {}",
            route.display(),
            text(&out)
        );
    }
    assert!(!real.join("attest-v1.json").exists());
}

#[cfg(unix)]
fn proof_file(dir: &Path, key: &str, timestamps: &[u64]) {
    #[allow(dead_code)]
    #[path = "../src/trace/version.rs"]
    mod version;
    fs::create_dir_all(dir.join("proofs")).unwrap();
    fs::create_dir_all(dir.join("stats")).unwrap();
    let proofs: Vec<Value> = timestamps
        .iter()
        .map(|created| json!({"created": created, "argv":[], "env":{}, "inputs":[]}))
        .collect();
    fs::write(
        dir.join("proofs").join(format!("{key}.json")),
        json!({"v":version::PROOF_VERSION,"key":key,"proofs":proofs}).to_string(),
    )
    .unwrap();
    fs::write(
        dir.join("stats").join(format!("{key}.json")),
        json!({"v": 1, "key": key, "files": {}}).to_string(),
    )
    .unwrap();
}
#[cfg(unix)]
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[cfg(unix)]
#[test]
fn prune_store_operand_named_local_does_not_enable_local_prune() {
    let fixture = Fixture::new();
    let store = fixture.0.join("--local");
    proof_file(&store, "old", &[1]);
    let out = run(fixture
        .cmd()
        .args(["prune", "--store", "--local", "--max-age", "1s"]));
    assert_eq!(out.status.code(), Some(2), "{}", text(&out));
    assert!(
        text(&out).contains("no remote configured"),
        "{}",
        text(&out)
    );
    assert!(
        store.join("proofs/old.json").exists(),
        "operand triggered local deletion"
    );
}

#[cfg(unix)]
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

#[cfg(unix)]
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
        store.join("extra-cache-data").exists(),
        "unknown data was removed"
    );
    assert!(text(&out).contains("stoop: store is still 2 KiB over the 0 KiB limit (kept: unrecognized files, locked keys)"), "{}", text(&out));
    let invalid = run(fixture
        .cmd()
        .args(["prune", "--local", "--max-size", "fish"]));
    assert_eq!(invalid.status.code(), Some(2));
}

#[cfg(unix)]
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
        .args([
            "run",
            "--",
            shell(),
            "-c",
            "git config --get maintenance.auto; exit 7",
        ])
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "maintenance.auto")
        .env("GIT_CONFIG_VALUE_0", "true")
        .env("STOOP_TEST_PANIC", "before"));
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert_eq!(out.stdout, b"false\n");
    assert!(text(&out).contains("internal error before the command started"));
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_after_launch_claim_recovers_on_the_owner() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["run", "--", shell(), "-c", "printf x >> count; exit 7"])
        .env("STOOP_NO_RECORD", "1")
        .env("STOOP_TEST_PANIC", "after-launch-claim"));
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert_eq!(fs::read(fixture.0.join("count")).unwrap(), b"x");
    assert!(text(&out).contains("injected after launch claim; running it plainly"));
}

#[cfg(all(feature = "fault-injection", target_os = "linux"))]
#[test]
fn panic_abandoned_lookup_does_not_relaunch_a_claimed_command() {
    let fixture = Fixture::new();
    let mut command = fixture.cmd();
    command
        .args([
            "run",
            "--",
            shell(),
            "-c",
            "printf x >> count; while [ ! -f release ]; do sleep 0.02; done; exit 7",
        ])
        .env("STOOP_NO_RECORD", "1")
        .env("STOOP_LOOKUP_TIMEOUT", "1")
        .env("STOOP_TEST_PANIC", "abandoned-lookup-claim")
        .env("STOOP_TEST_PANIC_WAIT", &fixture.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let count = fixture.0.join("count");
    let parked = fixture.0.join("panic-parked");
    let mut reached_race = false;
    while std::time::Instant::now() < deadline {
        let launches = fs::read(&count).unwrap_or_default().len();
        if launches >= 2 || (launches == 1 && parked.exists()) {
            reached_race = true;
            break;
        }
        if child.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    fs::write(fixture.0.join("release"), b"").unwrap();
    if !reached_race {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        reached_race,
        "race did not reach the launch: {}",
        text(&out)
    );
    assert_eq!(out.status.code(), Some(7), "{}", text(&out));
    assert_eq!(
        fs::read(&count).unwrap_or_default(),
        b"x",
        "abandoned lookup launched the command a second time"
    );
    assert!(parked.exists(), "the competing panic was not parked");
}

#[cfg(all(feature = "fault-injection", unix))]
#[test]
fn panic_before_explain_never_launches_the_command() {
    let fixture = Fixture::new();
    let out = run(fixture
        .cmd()
        .args(["explain", "--", shell(), "-c", "printf x >> count"])
        .env("STOOP_TEST_PANIC", "before"));
    assert_eq!(out.status.code(), Some(125), "{}", text(&out));
    assert!(
        !fixture.0.join("count").exists(),
        "explain launched a command"
    );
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
            .args([
                "run",
                "--",
                shell(),
                "-c",
                &format!("printf x >> count; exit {status}"),
            ])
            .env("STOOP_NO_RECORD", "1")
            .env("STOOP_TEST_PANIC", "after"));
        assert_eq!(out.status.code(), Some(status), "{}", text(&out));
        assert!(text(&out).contains("internal error after the command finished"));
        assert_eq!(
            fs::read(fixture.0.join("count")).unwrap().len(),
            if status == 0 { 1 } else { 2 },
            "finished command relaunched"
        );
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

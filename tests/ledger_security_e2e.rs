#![cfg(unix)]

mod support;
use support::ClearStoopEnv;

use serde_json::{json, Value};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-ledger-security-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.0)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &self.0)
            .env("STOOP_STORE", self.0.join("store"))
            .current_dir(&self.0);
        command
    }

    fn dir(&self) -> PathBuf {
        self.0.join("stoop")
    }

    fn make_dir(&self) {
        fs::create_dir(self.dir()).unwrap();
        fs::set_permissions(self.dir(), fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn put_rows(&self, rows: &[Value]) {
        self.make_dir();
        let body = rows
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(self.dir().join("ledger-v1.jsonl"), body).unwrap();
    }

    fn summary(&self, summary: &Path) -> Output {
        bounded(
            self.command()
                .arg("summary")
                .env("GITHUB_STEP_SUMMARY", summary),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn bounded(command: &mut Command) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("stoop did not finish while handling a ledger path");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn output_text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn row(decision: &str, status: i32, reason: &str) -> Value {
    json!({
        "v": 1, "decision": decision, "status": status, "key": "key",
        "record": false, "shadow": false, "full": false, "lookup_ms": 1,
        "command_ms": 2, "dropped": 0, "reason": reason,
        "dir": ".", "command": "true"
    })
}

fn totals(output: &Output) -> Value {
    assert!(output.status.success(), "{}", output_text(output));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout
        .lines()
        .find_map(|line| line.strip_prefix("stoop: totals "))
        .expect("totals line");
    serde_json::from_str(line).unwrap()
}

fn refuse_in_writer_and_reader(fixture: &Fixture) {
    let run = bounded(
        fixture
            .command()
            .env("STOOP_OFF", "1")
            .args(["run", "--", "/bin/sh", "-c", "exit 0"]),
    );
    assert!(run.status.success(), "{}", output_text(&run));
    assert!(output_text(&run).contains("stoop: ledger:"));
    let summary = bounded(fixture.command().arg("summary"));
    assert_eq!(totals(&summary)["commands"], 0);
    assert!(output_text(&summary).contains("stoop: ledger:"));
}

fn fifo(path: &Path) {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: name is NUL-terminated and names a fresh path inside this fixture.
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
}

#[test]
fn symlinked_directory_and_files_are_refused_without_writing_targets() {
    let fixture = Fixture::new();
    let outside = fixture.0.join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("ledger-v1.jsonl"), "sentinel\n").unwrap();
    symlink(&outside, fixture.dir()).unwrap();
    refuse_in_writer_and_reader(&fixture);
    assert_eq!(
        fs::read_to_string(outside.join("ledger-v1.jsonl")).unwrap(),
        "sentinel\n"
    );
    assert!(!outside.join("ledger-v1.lock").exists());

    for name in ["ledger-v1.lock", "ledger-v1.jsonl"] {
        let fixture = Fixture::new();
        fixture.make_dir();
        let target = fixture.0.join("outside");
        fs::write(&target, "sentinel\n").unwrap();
        symlink(&target, fixture.dir().join(name)).unwrap();
        refuse_in_writer_and_reader(&fixture);
        assert_eq!(fs::read_to_string(target).unwrap(), "sentinel\n");
    }
}

#[test]
fn runner_temp_symlink_is_refused_with_trailing_components() {
    for suffix in ["", "."] {
        let fixture = Fixture::new();
        let outside = fixture.0.join("outside");
        fs::create_dir(&outside).unwrap();
        let alias = fixture.0.join("temp-link");
        symlink(&outside, &alias).unwrap();
        let temp = alias.join(suffix);
        let run = bounded(
            fixture
                .command()
                .env("RUNNER_TEMP", &temp)
                .env("STOOP_OFF", "1")
                .args(["run", "--", "/bin/sh", "-c", "exit 0"]),
        );
        assert!(run.status.success(), "{}", output_text(&run));
        assert!(output_text(&run).contains("stoop: ledger:"));
        let summary = bounded(fixture.command().env("RUNNER_TEMP", &temp).arg("summary"));
        assert_eq!(totals(&summary)["commands"], 0);
        assert!(output_text(&summary).contains("stoop: ledger:"));
        assert!(!outside.join("stoop").exists());
    }
}

#[test]
fn fifo_lock_and_ledger_are_refused_without_hanging() {
    for name in ["ledger-v1.lock", "ledger-v1.jsonl"] {
        let fixture = Fixture::new();
        fixture.make_dir();
        fifo(&fixture.dir().join(name));
        refuse_in_writer_and_reader(&fixture);
    }
}

#[test]
fn hard_link_to_an_outside_file_is_refused() {
    for name in ["ledger-v1.lock", "ledger-v1.jsonl"] {
        let fixture = Fixture::new();
        fixture.make_dir();
        let target = fixture.0.join("outside");
        fs::write(&target, "sentinel\n").unwrap();
        fs::hard_link(&target, fixture.dir().join(name)).unwrap();
        refuse_in_writer_and_reader(&fixture);
        assert_eq!(fs::read_to_string(target).unwrap(), "sentinel\n");
    }
}

fn chown_foreign(path: &Path) -> bool {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: geteuid reads the effective user; name points to a fixture-owned path.
    let foreign = if unsafe { libc::geteuid() } == 0 {
        1
    } else {
        0
    };
    // SAFETY: name is NUL-terminated, and the group is left unchanged.
    if unsafe { libc::chown(name.as_ptr(), foreign, libc::gid_t::MAX) } == 0 {
        assert_eq!(fs::metadata(path).unwrap().uid(), foreign);
        return true;
    }
    let error = std::io::Error::last_os_error();
    if matches!(error.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
        eprintln!("skipping foreign-owner ledger checks: chown is not permitted ({error})");
        return false;
    }
    panic!("could not create a foreign-owned fixture: {error}");
}

#[test]
fn foreign_owned_ledger_objects_are_refused_when_chown_is_available() {
    for name in ["ledger-v1.lock", "ledger-v1.jsonl"] {
        let fixture = Fixture::new();
        fixture.make_dir();
        let path = fixture.dir().join(name);
        fs::write(&path, "sentinel\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        if !chown_foreign(&path) {
            return;
        }
        refuse_in_writer_and_reader(&fixture);
        assert_eq!(fs::read_to_string(path).unwrap(), "sentinel\n");
    }
    let fixture = Fixture::new();
    fixture.make_dir();
    if !chown_foreign(&fixture.dir()) {
        return;
    }
    refuse_in_writer_and_reader(&fixture);
    fs::remove_dir(fixture.dir()).unwrap();
}

#[test]
fn new_ledger_and_lock_are_private_and_rows_have_validated_codes() {
    let fixture = Fixture::new();
    let output = bounded(
        fixture
            .command()
            .env("STOOP_OFF", "1")
            .args(["run", "--", "/bin/sh", "-c", "exit 0"]),
    );
    assert!(output.status.success(), "{}", output_text(&output));
    let dir = fixture.dir();
    assert_eq!(
        fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
        0o700
    );
    for name in ["ledger-v1.lock", "ledger-v1.jsonl"] {
        assert_eq!(
            fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o7777,
            0o600
        );
    }
    let value: Value = serde_json::from_str(
        fs::read_to_string(dir.join("ledger-v1.jsonl"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    assert!(matches!(
        value["reason_code"].as_str(),
        Some(
            "no-proof"
                | "input"
                | "environment"
                | "expired"
                | "output"
                | "probe"
                | "options"
                | "other"
                | "unknown"
        )
    ));
}

#[test]
fn summary_counts_status_and_uses_only_validated_reason_codes() {
    let fixture = Fixture::new();
    let mut input = row("ran", 1, "package.json changed");
    input["reason_code"] = json!("input");
    let mut failed = row("failed", 1, "a failed command");
    failed["reason_code"] = json!("other");
    let mut unrecognized = row("ran", 0, "probe expired input changed");
    unrecognized["reason_code"] = json!("input-something-else");
    let legacy = row("ran", 0, "package.json changed");
    let mut empty = row("ran", 0, "expired");
    empty["reason_code"] = json!("");
    let zero_status_failed = row("failed", 0, "inconsistent old row");
    fixture.put_rows(&[
        input,
        failed,
        unrecognized,
        legacy,
        empty,
        zero_status_failed,
    ]);
    let path = fixture.0.join("summary.md");
    let output = fixture.summary(&path);
    let totals = totals(&output);
    assert_eq!(totals["commands"], 6);
    assert_eq!(totals["ran"], 4);
    assert_eq!(totals["failed"], 2);
    let body = fs::read_to_string(path).unwrap();
    assert!(body.contains("Failed: 2."), "{body}");
    assert!(body.contains("- input: 1\n"), "{body}");
    assert!(body.contains("- unknown: 3\n"), "{body}");
    assert!(!body.contains("- expired:"), "{body}");
    assert!(!body.contains("- probe:"), "{body}");
}

#[test]
fn actual_failed_check_role_is_reported_even_when_its_decision_is_ran() {
    let fixture = Fixture::new();
    let run = bounded(fixture.command().env("STOOP_NO_RECORD", "1").args([
        "run",
        "--key",
        "failed-check",
        "--",
        "/bin/sh",
        "-c",
        "exit 1",
    ]));
    assert_eq!(run.status.code(), Some(1), "{}", output_text(&run));
    let ledger = fs::read_to_string(fixture.dir().join("ledger-v1.jsonl")).unwrap();
    let row: Value = serde_json::from_str(ledger.trim()).unwrap();
    assert_eq!(row["decision"], "ran");
    assert_eq!(row["status"], 1);
    assert_eq!(row["record"], false);
    let path = fixture.0.join("summary.md");
    let counts = totals(&fixture.summary(&path));
    assert_eq!(counts["ran"], 1);
    assert_eq!(counts["failed"], 1);
    assert!(fs::read_to_string(path).unwrap().contains("Failed: 1."));
}

#[test]
fn summary_renders_untrusted_text_literally_and_sanitizes_workflow_logs() {
    let fixture = Fixture::new();
    let mut item = row("ran", 0, "package.json changed");
    item["reason_code"] = json!("input");
    let hostile = "# heading [label](https://host.invalid/a) ![image](https://host.invalid/i) *strong* _em_ ~~strike~~ `code` | <tag> & &#35; \\ \n\u{1} \u{202e}flip\u{2066} https://example.invalid";
    item["dir"] = json!(hostile);
    item["command"] = json!(hostile);
    item["reason"] = json!(hostile);
    fixture.put_rows(&[item]);
    let path = fixture.0.join("summary.md");
    let output = bounded(
        fixture
            .command()
            .arg("summary")
            .env("GITHUB_JOB", "::warning::forged\n##[error]\u{202e}flip")
            .env("GITHUB_STEP_SUMMARY", &path),
    );
    let counts = totals(&output);
    assert_eq!(counts["commands"], 1);
    let log = output_text(&output);
    assert!(!log.contains("::warning::"), "{log}");
    assert!(!log.contains("##["), "{log}");
    assert!(!log.contains('\u{202e}'), "{log}");
    let body = fs::read_to_string(path).unwrap();
    for literal in [
        "&#35; heading",
        "&#91;label&#93;&#40;https&#58;&#47;&#47;",
        "&#33;&#91;image&#93;&#40;",
        "&#42;strong&#42;",
        "&#95;em&#95;",
        "&#126;&#126;strike&#126;&#126;",
        "&#96;code&#96;",
        "&#124;",
        "&lt;tag&gt;",
        "&amp; &amp;&#35;35&#59;",
        "&#92;",
        "\\n",
        "\\u{1}",
        "\\u{202e}",
        "\\u{2066}",
        "https&#58;&#47;&#47;example&#46;invalid",
    ] {
        assert!(body.contains(literal), "missing {literal:?} in {body}");
    }
    for markup in [
        "[label](",
        "![image](",
        "*strong*",
        "_em_",
        "~~strike~~",
        "`code`",
        "<tag>",
        "https://example.invalid",
    ] {
        assert!(!body.contains(markup), "active markup {markup:?} in {body}");
    }
    assert!(!body.contains('\u{202e}'));
    assert!(!body.contains('\u{2066}'));
}

#[test]
fn summary_refuses_a_fifo_or_link_as_its_output() {
    for is_link in [false, true] {
        let fixture = Fixture::new();
        let path = fixture.0.join("summary.md");
        let target = fixture.0.join("outside");
        fs::write(&target, "sentinel\n").unwrap();
        if is_link {
            symlink(&target, &path).unwrap();
        } else {
            fifo(&path);
        }
        let output = fixture.summary(&path);
        assert_eq!(totals(&output)["commands"], 0);
        assert!(output_text(&output).contains("stoop: summary:"));
        assert_eq!(fs::read_to_string(target).unwrap(), "sentinel\n");
    }
}

#[test]
fn summary_reads_under_the_same_lock_as_appenders() {
    let fixture = Fixture::new();
    fixture.put_rows(&[row("ran", 0, "old")]);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(fixture.dir().join("ledger-v1.lock"))
        .unwrap();
    lock.lock().unwrap();
    let mut child = fixture
        .command()
        .arg("summary")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        child.try_wait().unwrap().is_none(),
        "summary ignored the shared lock"
    );
    let changed = row("ran", 1, "new");
    fs::write(
        fixture.dir().join("ledger-v1.jsonl"),
        changed.to_string() + "\n",
    )
    .unwrap();
    drop(lock);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("summary did not resume after the lock was released");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(totals(&child.wait_with_output().unwrap())["failed"], 1);
}

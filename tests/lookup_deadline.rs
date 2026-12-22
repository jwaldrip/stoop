//! Lookup deadlines through the real recorder and Git transport.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod support;

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SCRIPT: &str =
    "if test -f fail; then printf ran; exit 37; fi; cat input >/dev/null; printf ran";
const RESTORE_SCRIPT: &str = "if test -f fail; then printf ran; exit 37; fi; cat input >/dev/null; mkdir -p out; printf data > out/result";
const CONTROL_ENV_OPTIONS: &[&str] = &[
    "--ignore-env",
    "STOOP_STORE",
    "--ignore-env",
    "STOOP_LOOKUP_TIMEOUT",
    "--ignore-env",
    "STOOP_DROP_ON_FAILURE",
    "--ignore-env",
    "STOOP_FULL",
];

struct Work {
    base: PathBuf,
    root: PathBuf,
    store: PathBuf,
}
impl Work {
    fn new(name: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "stoop-deadline-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let root = base.join("root");
        let store = base.join("store");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("input"), "one\n").unwrap();
        Self { base, root, store }
    }
    fn command(&self) -> Command {
        let mut cmd = support::stoop();
        cmd.current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("STOOP_STORE", &self.store)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_DROP_ON_FAILURE", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        support::preserve_observer(&mut cmd);
        cmd
    }
    fn invoke(&self, options: &[&str], script: &str, timeout: Option<&str>) -> Output {
        let mut cmd = self.command();
        cmd.args(["run", "--root", ".", "--key", "deadline"])
            .args(CONTROL_ENV_OPTIONS)
            .args(options)
            .args(["--", "sh", "-c", script]);
        if let Some(timeout) = timeout {
            cmd.env("STOOP_LOOKUP_TIMEOUT", timeout);
        }
        bounded_output(cmd)
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}
fn err(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}
fn fifo(path: &Path) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

fn bounded_output(mut command: Command) -> Output {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("stoop blocked on an unsafe store file");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn recorded(out: &Output) {
    assert!(out.status.success(), "{}", err(out));
    assert!(
        err(out).contains("stoop: recorded "),
        "proof not recorded: {}",
        err(out)
    );
}
fn timed_out(out: &Output, elapsed: Duration) {
    assert_eq!(
        out.status.code(),
        Some(37),
        "command status lost: {}",
        err(out)
    );
    assert_eq!(out.stdout, b"ran");
    assert!(
        err(out).contains("passed STOOP_LOOKUP_TIMEOUT (1s); running it plainly"),
        "deadline did not cause plain run: {}",
        err(out)
    );
    assert!(
        elapsed < Duration::from_secs(8),
        "lookup did not return after deadline: {elapsed:?}"
    );
    assert!(
        !err(out)
            .lines()
            .any(|line| line.starts_with("stoop: recorded ")
                || line.starts_with("stoop: proof recorded ")),
        "timeout recorded a proof: {}",
        err(out)
    );
}

#[test]
fn fifo_proof_failure_runs_plainly_and_keeps_fifo() {
    for restore in [false, true] {
        let work = Work::new(if restore { "restore" } else { "plain" });
        let options: &[&str] = if restore { &["--restore", "out"] } else { &[] };
        let script = if restore { RESTORE_SCRIPT } else { SCRIPT };
        recorded(&work.invoke(options, script, None));
        let control = work.invoke(options, script, None);
        assert!(
            err(&control).contains("stoop: skip"),
            "default deadline did not skip: {}",
            err(&control)
        );
        let proof = work.store.join("proofs/deadline.json");
        fs::remove_file(&proof).unwrap();
        fifo(&proof);
        fs::write(work.root.join("fail"), b"yes").unwrap();
        let out = work.invoke(options, script, Some("0"));
        assert_eq!(
            out.status.code(),
            Some(37),
            "command status lost: {}",
            err(&out)
        );
        assert_eq!(out.stdout, b"ran");
        assert!(
            err(&out).contains("proof file cannot be read safely"),
            "unsafe proof was not reported: {}",
            err(&out)
        );
        assert!(
            !err(&out).contains("stoop: dropped"),
            "failure dropped the FIFO proof: {}",
            err(&out)
        );
        assert!(
            !err(&out)
                .lines()
                .any(|line| line.starts_with("stoop: recorded ")
                    || line.starts_with("stoop: proof recorded ")),
            "{}",
            err(&out)
        );
        assert!(
            fs::symlink_metadata(&proof).unwrap().file_type().is_fifo(),
            "failure replaced the proof FIFO"
        );
        assert_eq!(
            fs::read_dir(work.store.join("proofs")).unwrap().count(),
            2,
            "unsafe proof did not create a refusal marker"
        );
        assert!(work.store.join("proofs/deadline.refused").exists());
    }
}

#[test]
fn fifo_input_is_an_immediate_miss_instead_of_a_hang() {
    let work = Work::new("input-fifo");
    let script = "if test -p input; then printf ran; exit 37; else cat input >/dev/null; fi";
    recorded(&work.invoke(&[], script, None));
    fs::remove_file(work.root.join("input")).unwrap();
    fifo(&work.root.join("input"));
    let started = Instant::now();
    let out = work.invoke(&["--no-record"], script, None);
    assert_eq!(out.status.code(), Some(37), "{}", err(&out));
    assert!(
        !err(&out).contains("stoop: skip"),
        "FIFO input was treated as a hit"
    );
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "FIFO input blocked lookup"
    );
}

#[test]
fn zero_deadline_allows_a_delayed_lookup_to_skip() {
    let work = Work::new("unlimited");
    let options = ["--probe", "sleep 1.5; printf ok"];
    recorded(&work.invoke(&options, SCRIPT, None));
    let limited = work.invoke(&options, SCRIPT, Some("1s"));
    assert!(
        err(&limited).contains("passed STOOP_LOOKUP_TIMEOUT (1s); running it plainly"),
        "one-second deadline did not expire: {}",
        err(&limited)
    );
    assert!(limited.status.success(), "{}", err(&limited));
    let out = work.invoke(&options, SCRIPT, Some("0"));
    assert!(
        err(&out).contains("stoop: skip") && out.stdout == b"ran",
        "zero deadline did not wait for the lookup: {}",
        err(&out)
    );
    // The skip replays what the recorded run printed.
    assert!(
        err(&out).contains("stoop: replaying the log recorded"),
        "{}",
        err(&out)
    );
}

fn check_deadline_clocks(out: &Output, row: &serde_json::Value) {
    let log = err(out);
    assert!(!log.lines().any(|l| l.starts_with("stoop: run ")), "{log}");
    let mut lines = log.lines().filter(|l| l.starts_with("stoop: ci-time-"));
    let legacy: serde_json::Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: ci-time-v1 ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(legacy["key"], row["key"]);
    assert_eq!(legacy["ms"], row["command_ms"]);
    let pair: serde_json::Value = serde_json::from_str(
        lines
            .next()
            .unwrap()
            .strip_prefix("stoop: ci-time-v3 ")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(pair.as_object().unwrap().len(), 4);
    assert_eq!(pair["key"], row["key"]);
    assert_eq!(pair["decision"], "run");
    assert!(pair["full_ms"].is_u64());
    assert_eq!(pair["work_ms"], pair["full_ms"]);
    assert!(lines.next().is_none(), "{log}");
}

#[test]
fn timed_out_lookup_records_the_plain_failure_in_the_job_ledger() {
    let work = Work::new("timeout-ledger");
    let probe = "if test -e probe-hang; then exec sleep 60; else printf ok; fi";
    let invoke = |verb: &str, quiet: bool| {
        let mut command = work.command();
        command
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &work.base)
            .env("STOOP_REPORT", "end")
            .env("STOOP_LOOKUP_TIMEOUT", "1s")
            .args([verb, "--root", ".", "--key", "deadline"])
            .args(CONTROL_ENV_OPTIONS);
        if quiet {
            command.arg("--quiet");
        }
        command.args([
            "--ignore", "fail", "--probe", probe, "--", "sh", "-c", SCRIPT,
        ]);
        bounded_output(command)
    };
    let last_row = || -> serde_json::Value {
        let ledger = fs::read_to_string(work.base.join("stoop/ledger-v1.jsonl")).unwrap();
        serde_json::from_str(ledger.lines().last().unwrap()).unwrap()
    };
    recorded(&invoke("run", false));
    // Keep the recording but start a fresh job's counters. The only
    // executions this job sees are fallbacks after a lookup deadline.
    let state = work.base.join("stoop/metrics-job-v1.json");
    let timing = work.base.join("stoop/metrics-job-v1-timing.json");
    fs::remove_file(&state).unwrap();
    fs::remove_file(&timing).unwrap();
    let check_job = |expected: u64| {
        let job: serde_json::Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
        let counters = &job["counters"];
        assert_eq!(counters["checks"], expected);
        assert_eq!(counters["skipped"], 0);
        assert_eq!(counters["saved_ms"], 0);
        assert!(counters["overhead_ms"].as_u64().unwrap() > 0);
        let times: serde_json::Value = serde_json::from_slice(&fs::read(&timing).unwrap()).unwrap();
        assert_eq!(times["report"], job["report"]);
        assert_eq!(times["checks"], expected);
        assert!(times["work_ms"].is_u64());
        assert_eq!(times["work_ms"], times["baseline_ms"]);
    };
    fs::write(work.root.join("probe-hang"), b"yes").unwrap();

    let explain = invoke("explain", false);
    assert_eq!(explain.status.code(), Some(1), "{}", err(&explain));
    assert!(err(&explain).contains("would run it plainly"));
    assert!(explain.stdout.is_empty());
    assert!(!err(&explain).contains("stoop: ci-time-"));
    assert!(!state.exists());
    let quiet = invoke("run", true);
    assert_eq!(quiet.stdout, b"ran");
    assert_eq!(last_row()["reason"], "lookup timed out");
    assert!(!err(&quiet).contains("stoop: ci-time-"));
    assert!(!err(&quiet).contains("stoop: lookup for deadline"));
    check_job(1);

    let success = invoke("run", false);
    assert!(success.status.success(), "{}", err(&success));
    assert_eq!(success.stdout, b"ran");
    let row = last_row();
    assert_eq!(row["decision"], "untraced");
    assert_eq!(row["reason"], "lookup timed out");
    check_deadline_clocks(&success, &row);
    check_job(2);

    fs::write(work.root.join("fail"), b"yes").unwrap();
    let started = Instant::now();
    let output = invoke("run", false);
    timed_out(&output, started.elapsed());
    let row = last_row();
    check_deadline_clocks(&output, &row);
    check_job(3);
    assert_eq!(row["key"], "deadline");
    assert_eq!(row["decision"], "failed");
    assert_eq!(row["status"], 37);
    assert_eq!(row["reason"], "lookup timed out");
    assert_eq!(row["record"], true);
}

#[test]
fn hung_probe_is_killed_at_lookup_deadline() {
    let work = Work::new("probe");
    let probe =
        "if test -e probe-hang; then echo $$ > probe.pid; exec sleep 60; else printf ok; fi";
    let options = ["--ignore", "fail", "--probe", probe];
    // Keep the lookup-timeout variable present from the recorded run so the later
    // lookup tests the hung probe rather than rescanning inputs for a new name.
    recorded(&work.invoke(&options, SCRIPT, Some("1s")));
    let control = work.invoke(&options, SCRIPT, Some("1s"));
    assert!(
        err(&control).contains("stoop: skip"),
        "normal probe did not skip: {}",
        err(&control)
    );
    fs::write(work.root.join("probe-hang"), b"yes").unwrap();
    fs::write(work.root.join("fail"), b"yes").unwrap();
    let start = Instant::now();
    let out = work.invoke(&options, SCRIPT, Some("1s"));
    timed_out(&out, start.elapsed());
    assert!(!err(&out).contains("stoop: ci-time-"));
    let pid: i32 = fs::read_to_string(work.root.join("probe.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let end = Instant::now() + Duration::from_secs(2);
    while unsafe { libc::kill(pid, 0) } == 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        unsafe { libc::kill(pid, 0) } != 0,
        "hung probe child survived the deadline: {pid}"
    );
    assert!(
        !work.store.join("proofs/deadline.json").exists(),
        "timed-out failing fallback retained the previous proof"
    );
    fs::remove_file(work.root.join("probe-hang")).unwrap();
    let next = work.invoke(&options, SCRIPT, Some("0"));
    assert_eq!(next.status.code(), Some(37), "{}", err(&next));
    assert_eq!(
        next.stdout, b"ran",
        "responsive lookup skipped the still-failing command"
    );
    assert!(!err(&next).contains("stoop: skip"), "{}", err(&next));
}

#[test]
fn timed_out_failure_marks_refusal_when_key_lock_is_busy() {
    let work = Work::new("busy-key");
    let probe = "if test -e probe-hang; then exec sleep 60; else printf ok; fi";
    let options = ["--ignore", "fail", "--probe", probe];
    recorded(&work.invoke(&options, SCRIPT, None));
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(work.store.join("locks/deadline.lock"))
        .unwrap();
    lock.lock().unwrap();
    fs::write(work.root.join("probe-hang"), b"yes").unwrap();
    fs::write(work.root.join("fail"), b"yes").unwrap();
    let start = Instant::now();
    let out = work.invoke(&options, SCRIPT, Some("1s"));
    timed_out(&out, start.elapsed());
    assert!(
        work.store.join("proofs/deadline.json").exists(),
        "busy lock unexpectedly allowed proof deletion"
    );
    assert!(
        work.store.join("proofs/deadline.refused").exists(),
        "busy cleanup left no refusal marker"
    );
    drop(lock);
    fs::remove_file(work.root.join("probe-hang")).unwrap();
    let next = work.invoke(
        &["--no-record", "--ignore", "fail", "--probe", probe],
        SCRIPT,
        Some("0"),
    );
    assert_eq!(next.status.code(), Some(37), "{}", err(&next));
    assert!(
        err(&next).contains("proof refused after failed command"),
        "{}",
        err(&next)
    );
    assert!(
        !err(&next).contains("stoop: skip"),
        "refused proof was reused"
    );
    fs::remove_file(work.root.join("fail")).unwrap();
    recorded(&work.invoke(&options, SCRIPT, Some("0")));
    assert!(
        !work.store.join("proofs/deadline.refused").exists(),
        "successful recording did not clear refusal"
    );
    let hit = work.invoke(&options, SCRIPT, Some("0"));
    assert!(
        err(&hit).contains("stoop: skip"),
        "fresh proof did not become usable: {}",
        err(&hit)
    );
}

#[test]
fn recorded_proof_reports_when_foreign_refusal_remains() {
    let work = Work::new("foreign-refusal");
    recorded(&work.invoke(&[], SCRIPT, None));
    let refusal = work.store.join("proofs/deadline.refused");
    fs::create_dir(&refusal).unwrap();
    fs::write(refusal.join("foreign"), b"keep").unwrap();
    let out = work.invoke(&[], SCRIPT, Some("0"));
    assert!(out.status.success(), "{}", err(&out));
    assert!(
        err(&out).contains("stoop: proof recorded for deadline, but the key is still refused; run stoop forget deadline with the same store to clear it"),
        "save did not report the remaining refusal: {}",
        err(&out)
    );
    assert!(
        !err(&out).contains("stoop: recorded "),
        "save printed the ordinary recorded line"
    );
    assert!(
        refusal.join("foreign").exists(),
        "save removed the foreign entry"
    );
    let next = work.invoke(&["--no-record"], SCRIPT, Some("0"));
    assert_eq!(next.stdout, b"ran", "a remaining refusal allowed a skip");
}

#[test]
fn timed_out_forced_failure_invalidates_prior_proof() {
    let work = Work::new("forced-timeout");
    let probe = "if test -e probe-hang; then exec sleep 60; else printf ok; fi";
    let options = ["--ignore", "fail", "--probe", probe];
    recorded(&work.invoke(&options, SCRIPT, None));
    fs::write(work.root.join("probe-hang"), b"yes").unwrap();
    fs::write(work.root.join("fail"), b"yes").unwrap();
    let mut command = work.command();
    command
        .env("STOOP_DROP_ON_FAILURE", "0")
        .env("STOOP_FULL", "1")
        .env("STOOP_LOOKUP_TIMEOUT", "1s")
        .args(["run", "--root", ".", "--key", "deadline"])
        .args(CONTROL_ENV_OPTIONS)
        .args(options)
        .args(["--", "sh", "-c", SCRIPT]);
    let start = Instant::now();
    let out = bounded_output(command);
    timed_out(&out, start.elapsed());
    assert!(
        !work.store.join("proofs/deadline.json").exists()
            || work.store.join("proofs/deadline.refused").exists(),
        "forced failure left a reusable proof"
    );
    fs::remove_file(work.root.join("probe-hang")).unwrap();
    let next = work.invoke(&options, SCRIPT, Some("0"));
    assert_eq!(next.status.code(), Some(37), "{}", err(&next));
    assert!(!err(&next).contains("stoop: skip"), "{}", err(&next));
}

#[test]
fn record_probe_before_command_times_out_and_runs_plainly() {
    let work = Work::new("record-probe-before");
    let probe = "echo $$ > probe.pid; exec sleep 60";
    let started = Instant::now();
    let out = work.invoke(&["--probe", probe], "printf ran", Some("1s"));
    assert!(out.status.success(), "{}", err(&out));
    assert_eq!(out.stdout, b"ran");
    assert!(started.elapsed() < Duration::from_secs(8));
    assert!(
        err(&out).contains("running plainly without a proof"),
        "pre-run probe timeout did not run plainly: {}",
        err(&out)
    );
    assert!(
        !work.store.join("proofs/deadline.json").exists(),
        "timed-out pre-run probe recorded a proof"
    );
}

#[test]
fn record_probe_after_command_times_out_without_changing_status() {
    let work = Work::new("record-probe-after");
    let probe = "if test -e ran; then echo $$ > probe.pid; exec sleep 60; else printf ok; fi";
    let started = Instant::now();
    let out = work.invoke(&["--probe", probe], "touch ran; printf ran", Some("1s"));
    assert!(out.status.success(), "{}", err(&out));
    assert_eq!(out.stdout, b"ran");
    assert!(started.elapsed() < Duration::from_secs(8));
    assert!(
        err(&out).contains("not recorded: a probe timed out after the command"),
        "post-run probe timeout did not refuse recording: {}",
        err(&out)
    );
    assert!(
        !work.store.join("proofs/deadline.json").exists(),
        "timed-out post-run probe recorded a proof"
    );
}

#[test]
fn zero_timeout_leaves_record_probes_unlimited() {
    let work = Work::new("record-probe-unlimited");
    let out = work.invoke(
        &["--probe", "sleep 1.2; printf ok"],
        "printf ran",
        Some("0"),
    );
    assert!(out.status.success(), "{}", err(&out));
    assert_eq!(out.stdout, b"ran");
    assert!(
        work.store.join("proofs/deadline.json").exists(),
        "zero timeout stopped recording: {}",
        err(&out)
    );
}

#[test]
fn timed_out_lookup_probe_never_starts_sync_fetch() {
    let work = Work::new("no-fetch-after-probe");
    git(&work.root, &["init", "-q"]);
    git(&work.root, &["add", "--", "input"]);
    git(
        &work.root,
        &["remote", "add", "origin", "ssh://example.invalid/repo"],
    );
    let probe = "if test -e probe-hang; then exec sleep 60; else printf ok; fi";
    let options = ["--ignore", "fail", "--probe", probe];
    let ssh = work.base.join("ssh");
    fs::write(&ssh, "#!/bin/sh\necho invoked > \"$SSH_CALLED\"\nexit 1\n").unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
    let mut original = work.command();
    original
        .env("GIT_SSH_COMMAND", &ssh)
        .env("GIT_SSH_VARIANT", "ssh")
        .env("SSH_CALLED", work.base.join("ssh.called"))
        .args(["run", "--root", ".", "--key", "deadline"])
        .args(CONTROL_ENV_OPTIONS)
        .args(options)
        .args(["--", "sh", "-c", SCRIPT]);
    let original = bounded_output(original);
    recorded(&original);
    fs::write(work.root.join("probe-hang"), "yes").unwrap();
    fs::write(work.root.join("fail"), "yes").unwrap();
    let started = Instant::now();
    let mut command = work.command();
    command
        .env("STOOP_LOOKUP_TIMEOUT", "1s")
        .env("GIT_SSH_COMMAND", &ssh)
        .env("GIT_SSH_VARIANT", "ssh")
        .env("SSH_CALLED", work.base.join("ssh.called"))
        .args(["run", "--root", ".", "--key", "deadline", "--sync", "git"])
        .args(CONTROL_ENV_OPTIONS)
        .args(options)
        .args(["--", "sh", "-c", SCRIPT]);
    let out = bounded_output(command);
    timed_out(&out, started.elapsed());
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        !work.base.join("ssh.called").exists(),
        "sync fetch started after expiry"
    );
    assert!(
        !work.root.join(".git/FETCH_HEAD").exists(),
        "fetch wrote FETCH_HEAD after expiry"
    );
}

#[test]
fn fifo_hook_catalog_runs_plainly_without_a_proof() {
    let work = Work::new("hook-catalog-fifo");
    fs::create_dir_all(&work.store).unwrap();
    let catalog = work.store.join("hooks-v1.json");
    fifo(&catalog);
    let mut command = work.command();
    command.args([
        "run",
        "--root",
        ".",
        "--key",
        "deadline",
        "--",
        "sh",
        "-c",
        "printf ran",
    ]);
    let out = bounded_output(command);
    assert!(out.status.success(), "{}", err(&out));
    assert_eq!(out.stdout, b"ran");
    assert!(
        !work.store.join("proofs/deadline.json").exists(),
        "unsafe hook catalog recorded a proof"
    );
    assert!(fs::symlink_metadata(catalog).unwrap().file_type().is_fifo());
}

#[test]
fn fifo_proof_on_restore_usage_error_refuses_without_launch() {
    use std::os::unix::fs::symlink;
    let work = Work::new("restore-usage-fifo");
    fs::create_dir_all(work.store.join("proofs")).unwrap();
    let proof = work.store.join("proofs/deadline.json");
    fifo(&proof);
    symlink("missing", work.root.join("out")).unwrap();
    let mut command = work.command();
    command.args([
        "run",
        "--root",
        ".",
        "--key",
        "deadline",
        "--restore",
        "out",
        "--",
        "sh",
        "-c",
        "printf ran",
    ]);
    let out = bounded_output(command);
    assert_eq!(
        out.status.code(),
        Some(2),
        "unreadable proof waived the restore usage error: {}",
        err(&out)
    );
    assert!(
        out.stdout.is_empty(),
        "refused restore launched the command"
    );
    assert!(
        err(&out).contains("--restore out: out is a link"),
        "{}",
        err(&out)
    );
    assert!(fs::symlink_metadata(proof).unwrap().file_type().is_fifo());
}

#[test]
fn fifo_hook_catalog_with_restore_usage_error_refuses_without_launch() {
    use std::os::unix::fs::symlink;
    let work = Work::new("restore-unsafe-hook-catalog");
    fs::create_dir_all(&work.store).unwrap();
    let catalog = work.store.join("hooks-v1.json");
    fifo(&catalog);
    symlink("missing", work.root.join("out")).unwrap();
    let mut command = work.command();
    command.args([
        "run",
        "--root",
        ".",
        "--key",
        "deadline",
        "--restore",
        "out",
        "--",
        "sh",
        "-c",
        "printf ran",
    ]);
    let out = bounded_output(command);
    assert_eq!(
        out.status.code(),
        Some(2),
        "unsafe hook catalog bypassed the restore usage error: {}",
        err(&out)
    );
    assert!(
        out.stdout.is_empty(),
        "refused restore launched the command"
    );
    assert!(
        err(&out).contains("--restore out: out is a link"),
        "{}",
        err(&out)
    );
    assert!(fs::symlink_metadata(catalog).unwrap().file_type().is_fifo());
    assert!(!work.store.join("proofs/deadline.json").exists());
}

#[test]
fn fifo_swapped_into_store_during_run_is_not_recorded() {
    for folder in ["proofs", "stats"] {
        let work = Work::new(folder);
        let store = work.root.join(".stoop");
        let mut initial = work.command();
        initial.env("STOOP_STORE", &store).args([
            "run", "--root", ".", "--key", "deadline", "--", "sh", "-c", SCRIPT,
        ]);
        recorded(&bounded_output(initial));
        let proof = store.join("proofs/deadline.json");
        let proof_before = fs::read(&proof).unwrap();
        fs::write(work.root.join("input"), "changed\n").unwrap();
        let script = format!(
            "cat input; rm -f .stoop/{folder}/deadline.json; mkdir -p .stoop/{folder}; mkfifo .stoop/{folder}/deadline.json; printf ran"
        );
        let mut command = work.command();
        command.env("STOOP_STORE", &store).args([
            "run", "--root", ".", "--key", "deadline", "--", "sh", "-c", &script,
        ]);
        let out = bounded_output(command);
        assert!(out.status.success(), "command status lost: {}", err(&out));
        assert!(out.stdout.ends_with(b"ran"), "{}", err(&out));
        if support::observer() == support::Observer::Overlay {
            assert!(
                err(&out).contains("Permission denied"),
                "{folder}: {}",
                err(&out)
            );
            assert!(
                err(&out).contains("stoop: recorded "),
                "{folder}: {}",
                err(&out)
            );
            assert!(
                !fs::symlink_metadata(store.join(folder).join("deadline.json"))
                    .is_ok_and(|metadata| metadata.file_type().is_fifo())
            );
            assert_ne!(fs::read(&proof).unwrap(), proof_before);
        } else {
            assert!(
                err(&out).contains("not recorded: proof store cannot be read safely"),
                "{folder}: recorded over an unsafe proof store: {}",
                err(&out)
            );
            assert!(
                fs::symlink_metadata(store.join(folder).join("deadline.json"))
                    .unwrap()
                    .file_type()
                    .is_fifo(),
                "{folder}: replaced the FIFO"
            );
            if folder == "stats" {
                assert_eq!(fs::read(&proof).unwrap(), proof_before);
            }
        }
    }
}

#[test]
fn fifo_stats_on_a_miss_runs_plainly_without_recording() {
    let work = Work::new("stats-fifo");
    recorded(&work.invoke(&[], SCRIPT, None));
    let proof = work.store.join("proofs/deadline.json");
    let before = fs::read(&proof).unwrap();
    let stats = work.store.join("stats/deadline.json");
    if stats.exists() {
        fs::remove_file(&stats).unwrap();
    } else {
        fs::create_dir_all(stats.parent().unwrap()).unwrap();
    }
    fifo(&stats);
    fs::write(work.root.join("input"), "changed\n").unwrap();
    let mut command = work.command();
    command
        .args(["run", "--root", ".", "--key", "deadline"])
        .args(CONTROL_ENV_OPTIONS)
        .args(["--", "sh", "-c", SCRIPT]);
    let out = bounded_output(command);
    assert!(out.status.success(), "{}", err(&out));
    assert_eq!(out.stdout, b"ran");
    assert!(
        err(&out).contains("stats file cannot be read safely"),
        "{}",
        err(&out)
    );
    assert_eq!(
        fs::read(proof).unwrap(),
        before,
        "unsafe stats file rewrote the proof"
    );
    assert!(fs::symlink_metadata(stats).unwrap().file_type().is_fifo());
}

#[test]
fn fifo_stats_on_failure_drops_the_proof_but_keeps_the_fifo() {
    for when in ["before", "during"] {
        let script = if when == "before" {
            SCRIPT
        } else {
            "cat input >/dev/null; if test -f fail; then rm -f .stoop/stats/deadline.json; mkdir -p .stoop/stats; mkfifo .stoop/stats/deadline.json; printf ran; exit 37; fi; printf ran"
        };
        let work = Work::new(when);
        let store = work.root.join(".stoop");
        let mut initial = work.command();
        initial.env("STOOP_STORE", &store).args([
            "run", "--root", ".", "--key", "deadline", "--ignore", "fail", "--", "sh", "-c", script,
        ]);
        recorded(&bounded_output(initial));
        let proof = store.join("proofs/deadline.json");
        let stats = store.join("stats/deadline.json");
        if when == "before" {
            if stats.exists() {
                fs::remove_file(&stats).unwrap();
            } else {
                fs::create_dir_all(stats.parent().unwrap()).unwrap();
            }
            fifo(&stats);
        }
        fs::write(work.root.join("fail"), b"yes").unwrap();
        let mut command = work.command();
        command
            .env("STOOP_STORE", &store)
            .env("STOOP_FULL", "1")
            .env("STOOP_LOOKUP_TIMEOUT", "0")
            .args([
                "run", "--root", ".", "--key", "deadline", "--ignore", "fail", "--", "sh", "-c",
                script,
            ]);
        let out = bounded_output(command);
        assert_eq!(out.status.code(), Some(37), "{when}: {}", err(&out));
        assert_eq!(out.stdout, b"ran");
        assert!(
            !proof.exists(),
            "{when}: refuted proof survived unsafe stats: {}",
            err(&out)
        );
        if when == "during" && support::observer() == support::Observer::Overlay {
            assert!(
                err(&out).contains("Permission denied"),
                "{when}: {}",
                err(&out)
            );
            assert!(!stats.exists(), "{when}: command created hidden stats");
        } else {
            assert!(
                fs::symlink_metadata(&stats).unwrap().file_type().is_fifo(),
                "{when}: stats FIFO was removed"
            );
        }
        let mut next = work.command();
        next.env("STOOP_STORE", &store).args([
            "run", "--root", ".", "--key", "deadline", "--ignore", "fail", "--", "sh", "-c", script,
        ]);
        let next = bounded_output(next);
        assert_eq!(next.status.code(), Some(37), "{when}: {}", err(&next));
        assert_eq!(
            next.stdout, b"ran",
            "{when}: next lookup skipped the failing command"
        );
        assert!(
            !err(&next).contains("stoop: skip"),
            "{when}: {}",
            err(&next)
        );
        if when == "during" && support::observer() == support::Observer::Overlay {
            assert!(!stats.exists(), "{when}: command created hidden stats");
        } else {
            assert!(fs::symlink_metadata(&stats).unwrap().file_type().is_fifo());
        }
    }
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn stalled_remote_times_out_without_importing_a_proof() {
    for restore in [false, true] {
        let work = Work::new("slow-remote");
        git(&work.root, &["init", "-q"]);
        git(&work.root, &["add", "--", "input"]);
        git(
            &work.root,
            &["remote", "add", "origin", "ssh://example.invalid/repo"],
        );
        let ssh = work.base.join("ssh");
        fs::write(
            &ssh,
            "#!/bin/sh\necho $$ > \"$SSH_PID\"\necho $PPID > \"$GIT_PID\"\nexec sleep 60\n",
        )
        .unwrap();
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(work.root.join("fail"), b"yes").unwrap();
        let script = if restore { RESTORE_SCRIPT } else { SCRIPT };
        let mut cmd = work.command();
        cmd.env("STOOP_LOOKUP_TIMEOUT", "1s")
            .env("STOOP_DROP_ON_FAILURE", "1")
            .env("GIT_SSH_COMMAND", &ssh)
            .env("GIT_SSH_VARIANT", "ssh")
            .env("SSH_PID", work.base.join("ssh.pid"))
            .env("GIT_PID", work.base.join("git.pid"))
            .args(["run", "--root", ".", "--key", "deadline", "--sync", "git"]);
        if restore {
            cmd.args(["--restore", "out"]);
        }
        let started = Instant::now();
        cmd.args(["--", "sh", "-c", script]);
        let out = bounded_output(cmd);
        timed_out(&out, started.elapsed());
        assert!(
            !work.store.join("proofs/deadline.json").exists(),
            "timed-out pull imported a proof"
        );
        let pid: i32 = fs::read_to_string(work.base.join("git.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while unsafe { libc::kill(pid, 0) } == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(
            unsafe { libc::kill(pid, 0) },
            0,
            "stalled git survived the deadline: {pid}"
        );
    }
}

#[test]
fn completed_remote_lookup_imports_and_skips() {
    let work = Work::new("remote");
    let remote = work.base.join("remote.git");
    fs::create_dir_all(&remote).unwrap();
    git(&remote, &["init", "--bare", "-q"]);
    git(&work.root, &["init", "-q"]);
    git(&work.root, &["add", "--", "input"]);
    git(
        &work.root,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    let first = work.invoke(&["--sync", "git", "--sync-write"], SCRIPT, None);
    recorded(&first);
    assert!(err(&first).contains("published"), "{}", err(&first));
    let second_store = work.base.join("store-2");
    let mut command = work.command();
    command
        .env("STOOP_STORE", &second_store)
        // Git sync carries proofs, not logs, so a run that keeps logs would not take the proof.
        .env("STOOP_NO_OUTPUTS", "1")
        .args(["run", "--root", ".", "--key", "deadline", "--sync", "git"])
        .args(CONTROL_ENV_OPTIONS)
        .args(["--", "sh", "-c", SCRIPT]);
    let out = bounded_output(command);
    assert!(
        err(&out).contains("stoop: skip"),
        "remote proof did not skip: {}",
        err(&out)
    );
    assert!(
        second_store.join("proofs/deadline.json").exists(),
        "completed pull failed to cache the proof"
    );

    let blocked_store = work.base.join("blocked-store");
    fs::create_dir_all(&blocked_store).unwrap();
    fs::write(blocked_store.join("locks"), "not a directory").unwrap();
    let mut command = work.command();
    command
        .env("STOOP_STORE", &blocked_store)
        .args(["run", "--root", ".", "--key", "deadline", "--sync", "git"])
        .args(CONTROL_ENV_OPTIONS)
        .args(["--", "sh", "-c", SCRIPT]);
    let out = bounded_output(command);
    assert!(out.status.success(), "{}", err(&out));
    assert!(
        !err(&out).contains("stoop: skip"),
        "failed import incorrectly skipped: {}",
        err(&out)
    );
    assert_eq!(out.stdout, b"ran", "failed import did not run the command");
}

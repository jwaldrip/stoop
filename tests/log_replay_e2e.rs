//! What a command printed is kept with its proof and printed again on a skip, as if the command
//! had run. A proof with no log, or one whose log cannot be read, is not skipped.
#![cfg(unix)]

mod support;

use serde_json::Value;
use std::fs;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Workspace {
    root: PathBuf,
    counter: PathBuf,
}

impl Workspace {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("stoop-log-e2e-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("work");
        fs::create_dir_all(&root).unwrap();
        // Outside the root, so counting the runs is not itself an output of the run.
        let counter = base.join("runs");
        Self { root, counter }
    }

    fn base(&self) -> &std::path::Path {
        self.root.parent().unwrap()
    }

    fn command(&self, verb: &str, key: &str, opts: &[&str], script: &str) -> Command {
        self.command_plain(
            verb,
            key,
            opts,
            &format!("{script}\nprintf x >> '{}'", self.counter.display()),
        )
    }

    /// The command exactly as given, with no counting of runs added to it.
    fn command_plain(&self, verb: &str, key: &str, opts: &[&str], script: &str) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env("STOOP_LEARN_VOLATILE", "0")
            .env("STOOP_REPORT", "off")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("CI")
            .env_remove("CIRCLECI")
            .env_remove("BUILDKITE")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_RESTORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_OUTPUTS_RELAY")
            .env_remove("STOOP_NO_OUTPUTS")
            .env_remove("STOOP_QUIET")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .args([verb, "--key", key, "--ignore-env", "STOOP_FULL"])
            .args(opts)
            .args(["--", "sh", "-c"])
            .arg(script);
        command
    }

    fn run(&self, opts: &[&str], script: &str) -> Output {
        self.command("run", "log", opts, script).output().unwrap()
    }

    fn run_keyed(&self, key: &str, script: &str) -> Output {
        self.command("run", key, &[], script).output().unwrap()
    }

    fn explain(&self, script: &str) -> Output {
        self.command("explain", "log", &[], script)
            .output()
            .unwrap()
    }

    fn runs(&self) -> usize {
        fs::read(&self.counter).map_or(0, |bytes| bytes.len())
    }

    fn proof_of(&self, key: &str) -> Value {
        let bytes = fs::read(self.root.join(format!(".stoop/proofs/{key}.json"))).unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["proofs"][0].clone()
    }

    fn proof(&self) -> Value {
        self.proof_of("log")
    }

    /// The stored log object a proof names.
    fn object(&self, proof: &Value) -> PathBuf {
        let object = proof["log"]["object"]
            .as_str()
            .expect("the proof has a log");
        self.root
            .join(".stoop/outputs/v1/objects")
            .join(&object[..2])
            .join(&object[2..])
    }

    fn cli(&self, args: &[&str]) -> Output {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env_remove("GITHUB_ACTIONS")
            .env_remove("STOOP_STORE")
            .env_remove("STOOP_OUTPUTS_STORE")
            .env_remove("STOOP_OUTPUTS_RELAY")
            .args(args);
        command.output().unwrap()
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(self.base());
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn passed(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
}

const PRINTS: &str = "echo 'tests passed: 3'; echo 'warning: slow test' >&2; echo 'done'";

fn position(text: &str, needle: &str) -> usize {
    text.find(needle)
        .unwrap_or_else(|| panic!("no {needle:?} in {text}"))
}

#[test]
fn a_missing_log_runs_the_command_and_the_next_run_skips_and_replays_it() {
    let work = Workspace::new();
    // A proof recorded without a log, as by an older stoop or a run that opted out.
    let old = work.run(&["--no-outputs"], PRINTS);
    passed(&old);
    assert!(work.proof().get("log").is_none());
    assert_eq!(work.runs(), 1);

    let recorded = work.run(&[], PRINTS);
    passed(&recorded);
    let text = stderr(&recorded);
    assert!(text.contains("stoop: run log: log not recorded"), "{text}");
    assert!(text.contains("stoop: stored the log ("), "{text}");
    assert_eq!(work.runs(), 2, "{text}");
    // The command ran, so what it printed reached the real streams once.
    assert_eq!(stdout(&recorded), "tests passed: 3\ndone\n", "{text}");
    let proof = work.proof();
    assert!(proof["log"]["object"].is_string(), "{proof}");
    assert!(work.object(&proof).is_file());

    let skipped = work.run(&[], PRINTS);
    passed(&skipped);
    let text = stderr(&skipped);
    assert_eq!(work.runs(), 2, "the command must not run: {text}");
    // The skip line, then the notice, then what the command printed on each stream.
    let skip = position(&text, "stoop: skip log:");
    let notice = position(&text, "stoop: replaying the log recorded");
    let warning = position(&text, "warning: slow test");
    let savings = position(&text, "stoop: saved ");
    assert!(
        skip < notice && notice < warning && warning < savings,
        "{text}"
    );
    assert_eq!(text.matches("stoop: saved ").count(), 1);
    assert_eq!(stdout(&skipped), "tests passed: 3\ndone\n", "{text}");
    assert!(!stdout(&skipped).contains("warning"), "{text}");
    assert!(
        !text.contains("tests passed"),
        "stdout leaked to stderr: {text}"
    );

    // `stoop ls` says a log is kept.
    let listed = work.cli(&["ls"]);
    passed(&listed);
    assert!(stdout(&listed).contains("\tlog "), "{}", stdout(&listed));
}

#[test]
fn quiet_keeps_the_replay_and_drops_stoops_own_lines() {
    let work = Workspace::new();
    passed(&work.run(&[], PRINTS));
    let quiet = work.run(&["--quiet"], PRINTS);
    passed(&quiet);
    assert_eq!(work.runs(), 1);
    let text = stderr(&quiet);
    assert_eq!(text, "warning: slow test\n", "{text}");
    assert_eq!(stdout(&quiet), "tests passed: 3\ndone\n");
}

#[test]
fn explain_says_a_log_would_be_replayed_and_prints_none() {
    let work = Workspace::new();
    passed(&work.run(&[], PRINTS));
    let explained = work.explain(PRINTS);
    let text = stderr(&explained);
    assert!(text.contains("would replay a log of "), "{text}");
    assert!(!text.contains("stoop: saved "), "{text}");
    assert!(text.contains("  log: "), "{text}");
    assert_eq!(stdout(&explained), "", "{text}");
    assert!(!text.contains("warning: slow test"), "{text}");
    assert_eq!(work.runs(), 1);
}

#[test]
fn runner_commands_in_a_replayed_log_are_made_inert() {
    let work = Workspace::new();
    let script = "echo '::error::boom'; echo 'ok ##[warning]x'; echo '::set-output name=a::b' >&2";
    let recorded = work.run(&[], script);
    passed(&recorded);
    // The real run passes its output through as it is; the runner acts on it, as it always has.
    assert!(stdout(&recorded).contains("::error::boom"));

    let replayed = work.run(&[], script);
    passed(&replayed);
    assert_eq!(work.runs(), 1, "{}", stderr(&replayed));
    let out = stdout(&replayed);
    assert!(!out.contains("::error::boom"), "{out}");
    assert!(out.contains(": :error::boom"), "{out}");
    assert!(!out.contains("##["), "{out}");
    assert!(out.contains("ok # #[warning]x"), "{out}");
    // The same holds on stderr, apart from stoop's own lines.
    let text = stderr(&replayed);
    let after_notice = &text[position(&text, "stoop: replaying the log recorded")..];
    assert!(!after_notice.contains("::set-output"), "{text}");
    assert!(after_notice.contains(": :set-output name=a::b"), "{text}");
    for line in text.lines().chain(out.lines()) {
        assert!(
            !line.trim_start().starts_with("::"),
            "a replayed line is a runner command: {line}"
        );
    }
}

#[test]
fn a_log_that_holds_a_secret_is_not_stored_and_the_command_runs_every_time() {
    let work = Workspace::new();
    let secret = "s3cr3t-value-0123456789";
    let script = "echo \"token is $E2E_API_TOKEN\"";
    let run = |work: &Workspace| {
        work.command("run", "log", &[], script)
            .env("E2E_API_TOKEN", secret)
            .output()
            .unwrap()
    };
    let first = run(&work);
    passed(&first);
    let text = stderr(&first);
    assert!(text.contains("stoop: log not stored: "), "{text}");
    assert!(!text.contains(secret), "the reason must not show the value");
    assert!(work.proof().get("log").is_none());
    assert!(
        !fs::read_dir(work.root.join(".stoop"))
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name() == "outputs"),
        "no byte of it may enter a store"
    );
    let second = run(&work);
    passed(&second);
    assert_eq!(work.runs(), 2, "{}", stderr(&second));

    // The documented way out: the user allows the log by its path, and it is kept as a file would be.
    let allowed = Workspace::new();
    let allow = |work: &Workspace| {
        work.command("run", "log", &[], script)
            .env("E2E_API_TOKEN", secret)
            .env("STOOP_CAPTURE_ALLOW", "stoop:log")
            .output()
            .unwrap()
    };
    let kept = allow(&allowed);
    passed(&kept);
    assert!(
        stderr(&kept).contains("stoop: stored the log ("),
        "{}",
        stderr(&kept)
    );
    passed(&allow(&allowed));
    assert_eq!(allowed.runs(), 1);

    // The control: the same command without the secret is kept and skipped.
    let clean = Workspace::new();
    let script = "echo \"token is $E2E_PLAIN\"";
    let kept = |work: &Workspace| {
        work.command("run", "log", &[], script)
            .env("E2E_PLAIN", "visible-value-0123456789")
            .output()
            .unwrap()
    };
    passed(&kept(&clean));
    passed(&kept(&clean));
    assert_eq!(clean.runs(), 1);
}

#[test]
fn a_log_that_registers_a_mask_is_not_stored() {
    let work = Workspace::new();
    let first = work.run(&[], "echo '::add-mask::hunter2'; echo 'value hunter2'");
    passed(&first);
    assert!(
        stderr(&first).contains("stoop: log not stored: "),
        "{}",
        stderr(&first)
    );
    assert!(work.proof().get("log").is_none());
    passed(&work.run(&[], "echo '::add-mask::hunter2'; echo 'value hunter2'"));
    assert_eq!(work.runs(), 2);
}

#[test]
fn binary_output_is_data_and_not_a_log() {
    let work = Workspace::new();
    let first = work.run(&[], "printf 'a\\0b\\n'");
    passed(&first);
    assert!(
        stderr(&first).contains("stoop: log not stored: "),
        "{}",
        stderr(&first)
    );
    assert!(work.proof().get("log").is_none());
}

#[test]
fn a_command_that_printed_nothing_needs_no_log_and_skips() {
    let work = Workspace::new();
    passed(&work.run(&[], "true"));
    let proof = work.proof();
    // The log is recorded as empty: nothing to fetch, nothing to replay, no object.
    assert!(proof["log"].is_object(), "{proof}");
    assert!(proof["log"].get("object").is_none(), "{proof}");
    let skipped = work.run(&[], "true");
    passed(&skipped);
    assert_eq!(work.runs(), 1, "{}", stderr(&skipped));
    assert!(
        !stderr(&skipped).contains("replaying"),
        "{}",
        stderr(&skipped)
    );
    // An empty log does not make the step unplannable.
    let unplannable = proof["unplannable"].to_string();
    assert!(
        !unplannable.contains("its log is replayed"),
        "{unplannable}"
    );
}

#[test]
fn a_deleted_or_altered_log_object_runs_the_command_and_records_again() {
    for damage in ["deleted", "altered"] {
        let work = Workspace::new();
        passed(&work.run(&[], PRINTS));
        let object = work.object(&work.proof());
        match damage {
            "deleted" => fs::remove_file(&object).unwrap(),
            _ => fs::write(&object, b"not the log").unwrap(),
        }
        let rerun = work.run(&[], PRINTS);
        passed(&rerun);
        let text = stderr(&rerun);
        assert!(text.contains("stoop: run log: "), "{damage}: {text}");
        assert!(!text.contains("stoop: skip log"), "{damage}: {text}");
        assert!(!text.contains("replaying"), "{damage}: {text}");
        let reason = if damage == "deleted" {
            "the log is not in the outputs store"
        } else {
            "does not match its digest"
        };
        assert!(text.contains(reason), "{damage}: {text}");
        assert_eq!(work.runs(), 2, "{damage}: {text}");
        // The command ran for real and kept its log again, so the next run skips.
        assert_eq!(stdout(&rerun), "tests passed: 3\ndone\n", "{damage}");
        let again = work.run(&[], PRINTS);
        passed(&again);
        assert_eq!(work.runs(), 2, "{damage}: {}", stderr(&again));
        assert_eq!(stdout(&again), "tests passed: 3\ndone\n", "{damage}");
    }
}

#[test]
fn the_opt_out_neither_keeps_nor_replays_a_log() {
    let work = Workspace::new();
    passed(&work.run(&["--no-outputs"], PRINTS));
    assert!(work.proof().get("log").is_none());
    let skipped = work.run(&["--no-outputs"], PRINTS);
    passed(&skipped);
    assert_eq!(work.runs(), 1, "{}", stderr(&skipped));
    assert_eq!(
        stdout(&skipped),
        "",
        "nothing is replayed under the opt-out"
    );
    assert!(
        !stderr(&skipped).contains("replaying"),
        "{}",
        stderr(&skipped)
    );

    // The control: without the opt-out the same proof is not enough, and a recorded one replays.
    let control = Workspace::new();
    passed(&control.run(&[], PRINTS));
    let replayed = control.run(&[], PRINTS);
    assert_eq!(control.runs(), 1);
    assert_eq!(stdout(&replayed), "tests passed: 3\ndone\n");
}

#[test]
fn a_run_in_a_terminal_keeps_no_log_and_a_later_run_does_not_skip_on_it() {
    let work = Workspace::new();
    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty fills in two descriptors this test then owns.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: both descriptors were just created and nothing else owns them.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let mut command = work.command("run", "log", &[], PRINTS);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    let status = command.status().unwrap();
    drop(master);
    assert!(status.success());
    assert_eq!(work.runs(), 1);
    let proof = work.proof();
    assert!(
        proof.get("log").is_none(),
        "a terminal is not recorded: {proof}"
    );

    // The proof is there, but a run that keeps logs cannot skip on one that has none.
    let piped = work.run(&[], PRINTS);
    passed(&piped);
    assert_eq!(work.runs(), 2, "{}", stderr(&piped));
    assert!(
        stderr(&piped).contains("log not recorded"),
        "{}",
        stderr(&piped)
    );
}

/// CircleCI runs a job under a pseudo-terminal and names its `BASH_ENV` file after the job.
#[test]
fn a_later_circleci_job_skips_and_replays_what_an_earlier_one_recorded() {
    let work = Workspace::new();
    let job = |id: &str| {
        let mut command = work.command("run", "log", &[], PRINTS);
        command
            .env("CIRCLECI", "true")
            .env("CIRCLE_WORKFLOW_JOB_ID", id)
            .env("BASH_ENV", format!("/tmp/.bash_env-{id}-0-build"))
            .env("STOOP_PASS_MODE", "off");
        command
    };
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty fills in two descriptors this test then owns.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: both descriptors were just created and nothing else owns them.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    let status = job("11111111-aaaa")
        .stdin(Stdio::null())
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave))
        .status()
        .unwrap();
    drop(master);
    assert!(status.success());

    let later = job("22222222-bbbb").output().unwrap();
    passed(&later);
    assert_eq!(work.runs(), 1, "{}", stderr(&later));
    assert!(
        stdout(&later).contains("tests passed: 3"),
        "{}",
        stderr(&later)
    );
}

/// CircleCI's machine images and Ubuntu desktops run jobs with umask 0002. Stoop refuses a store
/// other users can write, so the store it makes itself must not be one.
#[test]
fn a_umask_that_lets_the_group_write_still_stores_and_replays_the_log() {
    let work = Workspace::new();
    let run = || {
        let mut command = work.command("run", "log", &[], PRINTS);
        // SAFETY: umask is async-signal-safe and changes only the child.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o002);
                Ok(())
            })
        };
        command.output().unwrap()
    };
    let recorded = run();
    passed(&recorded);
    let text = stderr(&recorded);
    assert!(text.contains("stoop: stored the log ("), "{text}");

    let skipped = run();
    passed(&skipped);
    assert_eq!(work.runs(), 1, "{}", stderr(&skipped));
    assert_eq!(stdout(&skipped), "tests passed: 3\ndone\n");

    let mut pending = vec![work.root.join(".stoop")];
    while let Some(path) = pending.pop() {
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o022, 0, "{}", path.display());
        if metadata.is_dir() {
            pending.extend(
                fs::read_dir(&path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
        }
    }
}

#[test]
fn the_same_outputs_with_different_logs_are_one_bundle_and_two_log_entries() {
    let work = Workspace::new();
    let make = "mkdir -p out; printf same > out/a";
    passed(&work.run_keyed("first", &format!("{make}; echo one")));
    // A run keeps what it created, so the second one has to create it too.
    fs::remove_dir_all(work.root.join("out")).unwrap();
    passed(&work.run_keyed("second", &format!("{make}; echo two")));
    let first = work.proof_of("first");
    let second = work.proof_of("second");
    assert_eq!(first["restore"]["content"], second["restore"]["content"]);
    assert_ne!(first["log"]["object"], second["log"]["object"]);

    let listed = work.cli(&["outputs", "list"]);
    passed(&listed);
    let rows: Vec<Vec<String>> = stdout(&listed)
        .lines()
        .map(|line| line.split('\t').map(str::to_owned).collect())
        .collect();
    assert_eq!(rows.len(), 3, "{rows:?}");
    let outputs = first["restore"]["content"].as_str().unwrap();
    let outputs = outputs.strip_prefix("o-").unwrap();
    assert_eq!(
        rows.iter().filter(|row| row[0] == outputs).count(),
        1,
        "one bundle for both outputs: {rows:?}"
    );
    // The two logs are listed as bundles of one object, under names of their own.
    let logs: Vec<_> = rows.iter().filter(|row| row[0] != outputs).collect();
    assert_eq!(logs.len(), 2, "{rows:?}");
    assert!(logs.iter().all(|row| row[1] == "1"), "{rows:?}");
    assert_ne!(logs[0][0], logs[1][0]);
}

#[test]
fn restored_outputs_and_the_replay_come_together_on_a_skip() {
    let work = Workspace::new();
    let script = "mkdir -p out; printf built > out/a; echo 'compiled 1 crate'";
    passed(&work.run(&[], script));
    let proof = work.proof();
    // The restore manifest still binds the proof now that it carries a reason for the log.
    assert!(proof["restore"]["manifest"].is_string(), "{proof}");
    assert!(proof["unplannable"]
        .to_string()
        .contains("its log is replayed"));
    fs::remove_dir_all(work.root.join("out")).unwrap();

    let skipped = work.run(&[], script);
    passed(&skipped);
    let text = stderr(&skipped);
    assert_eq!(work.runs(), 1, "{text}");
    assert!(text.contains("; restored 2 outputs (5 bytes)"), "{text}");
    assert_eq!(fs::read(work.root.join("out/a")).unwrap(), b"built");
    assert_eq!(stdout(&skipped), "compiled 1 crate\n", "{text}");
    assert!(
        position(&text, "stoop: skip log:") < position(&text, "stoop: replaying"),
        "{text}"
    );
}

#[test]
fn the_log_is_not_part_of_what_a_proof_is() {
    // A new recording that matches an old proof replaces it, log included, rather than adding a
    // second proof that differs only in what the command printed.
    let work = Workspace::new();
    // The counter other tests append to would make the two recordings differ in what they wrote.
    let script = "echo \"started $(date +%N)\"";
    let run = || {
        let output = work
            .command_plain("run", "log", &[], script)
            .output()
            .unwrap();
        passed(&output);
    };
    run();
    let first = work.proof();
    fs::remove_file(work.object(&first)).unwrap();
    run();
    let proofs = fs::read(work.root.join(".stoop/proofs/log.json")).unwrap();
    let proofs: Value = serde_json::from_slice(&proofs).unwrap();
    // On macOS the overlay looks up names that are absent (`.hidden`, `._*`) differently from run
    // to run, so two recordings can differ in inputs and the old proof stays beside the new one.
    if !cfg!(target_os = "macos") {
        assert_eq!(proofs["proofs"].as_array().unwrap().len(), 1, "{proofs}");
    }
    assert_ne!(
        proofs["proofs"][0]["log"]["object"], first["log"]["object"],
        "the new recording's log replaced the old one"
    );
}

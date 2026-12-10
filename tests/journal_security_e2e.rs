#![cfg(unix)]

mod support;
use support::ClearStoopEnv;

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    base: PathBuf,
    runner: PathBuf,
    script: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!(
            "stoop-journal-cli-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&base).unwrap();
        let runner = base.join("runner");
        fs::create_dir(&runner).unwrap();
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700)).unwrap();
        let script = base.join("step.sh");
        fs::write(
            &script,
            "printf ran > child-ran\ntest -f \"$RUNNER_TEMP/stoop/journal.blocked\"\n",
        )
        .unwrap();
        Self {
            base,
            runner,
            script,
        }
    }

    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.base)
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &self.runner)
            .env("STOOP_SYNC", "git")
            .env("STOOP_SYNC_WRITE", "1")
            .env("STOOP_STORE", self.base.join("store"))
            .env("STOOP_PASS_ENV", "ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "fixture-secret")
            .current_dir(&self.base)
            .args(["sh", "--allow-id-token"])
            .arg(&self.script);
        command
    }

    fn dir(&self) -> PathBuf {
        self.runner.join("stoop")
    }
}

#[cfg(target_os = "linux")]
fn seed_journal(fixture: &Fixture, script: &[u8]) {
    use std::io::Write;

    let mut hash = blake3::Hasher::new();
    hash.update(b"stoop-sh-key-v2\0");
    let body_hash = blake3::hash(script);
    for field in [body_hash.as_bytes().as_slice(), b"", b"", b""] {
        hash.update(&(field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    let key = format!("sh-{}", &hash.finalize().to_hex()[..20]);
    fs::create_dir(fixture.dir()).unwrap();
    fs::set_permissions(fixture.dir(), fs::Permissions::from_mode(0o700)).unwrap();
    let journal = serde_json::json!({
        "path": fixture.dir().join("journal.json"),
        "key": "job-test",
        "expected": [key],
        "record": {"created": 0, "status": "running", "steps": []},
        "blocked": false,
        "claim": null
    });
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(fixture.dir().join("journal.json"))
        .unwrap();
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .unwrap();
    file.write_all(journal.to_string().as_bytes()).unwrap();
}

#[cfg(target_os = "linux")]
fn git_output(home: &Path, cwd: &Path, args: &[&str]) -> std::process::Output {
    let output = support::command("git")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(target_os = "linux")]
struct JournaledShell {
    fixture: Fixture,
    remote: PathBuf,
    child: Option<std::process::Child>,
}

#[cfg(target_os = "linux")]
impl JournaledShell {
    fn start() -> Self {
        use std::os::unix::process::CommandExt;
        use std::time::Instant;

        let fixture = Fixture::new();
        let work = fixture.base.join("work");
        let remote = fixture.base.join("remote.git");
        fs::create_dir(&work).unwrap();
        git_output(
            &fixture.base,
            &fixture.base,
            &["init", "--bare", "-q", remote.to_str().unwrap()],
        );
        git_output(&fixture.base, &work, &["init", "-q"]);
        git_output(
            &fixture.base,
            &work,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        fs::write(work.join("tracked"), b"fixture\n").unwrap();
        git_output(&fixture.base, &work, &["add", "tracked"]);
        git_output(
            &fixture.base,
            &work,
            &[
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.org",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-qm",
                "fixture",
            ],
        );

        let script = b"cat tracked >/dev/null\nprintf ready > \"$RUNNER_TEMP/first-ready\"\nIFS= read -r resume\n";
        fs::write(&fixture.script, script).unwrap();
        seed_journal(&fixture, script);
        let child = fixture
            .command()
            .current_dir(&work)
            .env_remove("STOOP_PASS_ENV")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("LC_ALL", "C")
            .env("STOOP_TEST_HOOK_DIR", &fixture.base)
            .env("STOOP_TEST_BIN", env!("CARGO_BIN_EXE_stoop"))
            .env("STOOP_TEST_NESTED", fixture.base.join("nested.sh"))
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut run = Self {
            fixture,
            remote,
            child: Some(child),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !run.fixture.runner.join("first-ready").exists() {
            if run.child.as_mut().unwrap().try_wait().unwrap().is_some() {
                let output = run.child.take().unwrap().wait_with_output().unwrap();
                panic!(
                    "journaled shell exited before admission: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            assert!(
                Instant::now() < deadline,
                "journaled shell did not reach the admission barrier"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let journal: serde_json::Value =
            serde_json::from_slice(&fs::read(run.journal_path()).unwrap()).unwrap();
        assert!(
            journal["claim"].is_string(),
            "the shell was not admitted with a claim"
        );
        assert!(
            !run.fixture.dir().join("journal.blocked").exists(),
            "shell ran outside the journal"
        );
        assert_eq!(run.remote_job_ref(), "");
        run
    }

    fn journal_path(&self) -> PathBuf {
        self.fixture.dir().join("journal.json")
    }

    fn remote_job_ref(&self) -> String {
        let output = git_output(
            &self.fixture.base,
            &self.fixture.base,
            &[
                "--git-dir",
                self.remote.to_str().unwrap(),
                "for-each-ref",
                "--format=%(refname)",
                "refs/stoop/job-test",
            ],
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn finish(&mut self) {
        use std::io::Write;
        use std::time::Instant;

        let mut child = self.child.take().unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(b"continue\n").unwrap();
        drop(input);
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() >= deadline {
                // SAFETY: this child was placed in its own process group at spawn.
                unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
                let output = child.wait_with_output().unwrap();
                panic!(
                    "journaled shell did not finish: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn assert_blocked_without_publication(&self, reason: &[u8]) {
        let marker = self.fixture.dir().join("journal.blocked");
        assert!(marker.is_file(), "finalization did not create a blocker");
        let metadata = fs::symlink_metadata(&marker).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(fs::read(marker).unwrap(), reason);
        assert_eq!(
            self.remote_job_ref(),
            "",
            "a job record was published to the fixture remote"
        );
    }
}

#[cfg(target_os = "linux")]
impl Drop for JournaledShell {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            // SAFETY: this child was placed in its own process group at spawn.
            unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn modified_claim_blocks_final_publication() {
    let mut run = JournaledShell::start();
    let mut journal: serde_json::Value =
        serde_json::from_slice(&fs::read(run.journal_path()).unwrap()).unwrap();
    journal["claim"] = "different-claim".into();
    fs::write(run.journal_path(), serde_json::to_vec(&journal).unwrap()).unwrap();
    run.finish();
    run.assert_blocked_without_publication(b"job command was not journaled");
}

#[cfg(target_os = "linux")]
#[test]
fn removed_journal_blocks_final_publication() {
    let mut run = JournaledShell::start();
    fs::remove_file(run.journal_path()).unwrap();
    run.finish();
    run.assert_blocked_without_publication(b"job journal disappeared");
}

#[cfg(target_os = "linux")]
#[test]
fn corrupt_journal_blocks_final_publication() {
    let mut run = JournaledShell::start();
    fs::write(run.journal_path(), b"{").unwrap();
    run.finish();
    run.assert_blocked_without_publication(b"cannot reload job journal");
}

#[cfg(target_os = "linux")]
#[test]
fn final_job_push_holds_the_journal_lock() {
    let mut run = JournaledShell::start();
    let hook = run.remote.join("hooks/update");
    fs::write(
        &hook,
        "#!/bin/sh\nif [ \"$1\" = refs/stoop/job-test ]; then\n  printf ran > \"$STOOP_TEST_HOOK_DIR/hook-ran\"\n  flock -n -E 76 \"$RUNNER_TEMP/stoop/journal.lock\" -c true\n  status=$?\n  case \"$status\" in\n    0) printf acquired > \"$STOOP_TEST_HOOK_DIR/hook-result\" ;;\n    76) printf blocked > \"$STOOP_TEST_HOOK_DIR/hook-result\" ;;\n    *) exit \"$status\" ;;\n  esac\nfi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    run.finish();
    assert!(
        run.fixture.base.join("hook-ran").is_file(),
        "job push did not run the update hook"
    );
    assert_eq!(
        fs::read(run.fixture.base.join("hook-result")).unwrap(),
        b"blocked"
    );
    assert_eq!(run.remote_job_ref(), "refs/stoop/job-test");
}

#[cfg(target_os = "linux")]
#[test]
fn a_nested_shell_in_pre_push_does_not_reenter_the_journal() {
    let mut run = JournaledShell::start();
    let nested = run.fixture.base.join("nested.sh");
    fs::write(
        &nested,
        "printf nested > \"$STOOP_TEST_HOOK_DIR/nested-ran\"\n",
    )
    .unwrap();
    let hook = run.fixture.base.join("work/.git/hooks/pre-push");
    fs::write(
        &hook,
        "#!/bin/sh\nprintf '%s' \"$STOOP_OFF\" > \"$STOOP_TEST_HOOK_DIR/hook-off\"\n\"$STOOP_TEST_BIN\" sh \"$STOOP_TEST_NESTED\"\n",
    )
    .unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    run.finish();
    assert_eq!(fs::read(run.fixture.base.join("hook-off")).unwrap(), b"1");
    assert_eq!(
        fs::read(run.fixture.base.join("nested-ran")).unwrap(),
        b"nested"
    );
    assert_eq!(run.remote_job_ref(), "refs/stoop/job-test");
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn fifo(path: &Path) {
    let path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: path is NUL-terminated and points inside the test fixture.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
}

fn lock(file: &File, operation: libc::c_int) {
    // SAFETY: the file owns a valid descriptor for the duration of the operation.
    assert_eq!(unsafe { libc::flock(file.as_raw_fd(), operation) }, 0);
}

#[test]
fn oidc_shell_publishes_private_marker_before_launch() {
    let fixture = Fixture::new();
    fs::set_permissions(&fixture.runner, fs::Permissions::from_mode(0o755)).unwrap();
    let output = fixture.command().output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(fixture.base.join("child-ran")).unwrap(), b"ran");
    let runner = fs::metadata(&fixture.runner).unwrap();
    let dir = fs::metadata(fixture.dir()).unwrap();
    let marker = fs::symlink_metadata(fixture.dir().join("journal.blocked")).unwrap();
    let journal_lock = fs::symlink_metadata(fixture.dir().join("journal.lock")).unwrap();
    assert_eq!(runner.mode() & 0o7777, 0o755);
    assert_eq!(dir.mode() & 0o7777, 0o700);
    assert!(marker.file_type().is_file());
    assert!(journal_lock.file_type().is_file());
    assert_eq!(marker.mode() & 0o7777, 0o600);
    assert_eq!(journal_lock.mode() & 0o7777, 0o600);
    // SAFETY: geteuid has no preconditions.
    assert_eq!(marker.uid(), unsafe { libc::geteuid() });
    assert!(!fixture.dir().join("journal.json").exists());
}

#[test]
fn unsafe_marker_inodes_refuse_launch_without_touching_target() {
    for kind in ["symlink", "fifo"] {
        let fixture = Fixture::new();
        fs::create_dir(fixture.dir()).unwrap();
        fs::set_permissions(fixture.dir(), fs::Permissions::from_mode(0o700)).unwrap();
        let marker = fixture.dir().join("journal.blocked");
        let victim = fixture.base.join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        if kind == "symlink" {
            symlink(&victim, &marker).unwrap();
        } else {
            fifo(&marker);
        }
        let mut child = fixture
            .command()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{kind} marker caused the shell to block");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert!(!status.success(), "{kind} marker permitted the launch");
        assert!(!fixture.base.join("child-ran").exists());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    }
}

#[test]
fn shell_waits_for_the_stable_journal_lock() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.dir()).unwrap();
    fs::set_permissions(fixture.dir(), fs::Permissions::from_mode(0o700)).unwrap();
    let guard = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(fixture.dir().join("journal.lock"))
        .unwrap();
    lock(&guard, libc::LOCK_EX);
    let mut child = fixture
        .command()
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(150));
    assert!(
        child.try_wait().unwrap().is_none(),
        "shell did not wait for the journal lock"
    );
    assert!(!fixture.dir().join("journal.blocked").exists());
    assert!(!fixture.base.join("child-ran").exists());
    lock(&guard, libc::LOCK_UN);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(fixture.base.join("child-ran")).unwrap(), b"ran");
    assert!(fixture.dir().join("journal.lock").is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn script_changed_while_waiting_for_admission_runs_plainly_without_a_witness() {
    use std::time::Instant;

    for (already_blocked, removed) in [(false, false), (true, false), (false, true)] {
        let fixture = Fixture::new();
        let original = b"printf original > child-ran\n";
        fs::write(&fixture.script, original).unwrap();
        seed_journal(&fixture, original);
        let remote = fixture.base.join("remote.git");
        git_output(
            &fixture.base,
            &fixture.base,
            &["init", "--bare", "-q", remote.to_str().unwrap()],
        );
        git_output(&fixture.base, &fixture.base, &["init", "-q"]);
        git_output(
            &fixture.base,
            &fixture.base,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        if already_blocked {
            let marker = fixture.dir().join("journal.blocked");
            fs::write(&marker, b"already blocked").unwrap();
            fs::set_permissions(marker, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let lock_path = fixture.dir().join("journal.lock");
        let guard = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&lock_path)
            .unwrap();
        lock(&guard, libc::LOCK_EX);
        let mut child = fixture
            .command()
            .env_remove("STOOP_PASS_ENV")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_ALLOW_PROTOCOL", "file")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let proc_fds = PathBuf::from(format!("/proc/{}/fd", child.id()));
        loop {
            let waiting = fs::read_dir(&proc_fds).ok().is_some_and(|entries| {
                entries.flatten().any(|entry| {
                    fs::read_link(entry.path()).is_ok_and(|target| target == lock_path)
                })
            });
            if waiting {
                break;
            }
            if child.try_wait().unwrap().is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "shell never opened journal lock: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if removed {
            fs::remove_file(&fixture.script).unwrap();
        } else {
            fs::write(&fixture.script, b"printf replacement > child-ran\n").unwrap();
        }
        lock(&guard, libc::LOCK_UN);
        let output = child.wait_with_output().unwrap();
        if removed {
            assert!(!output.status.success());
            assert!(!fixture.base.join("child-ran").exists());
        } else {
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                fs::read(fixture.base.join("child-ran")).unwrap(),
                b"replacement"
            );
        }
        let marker_path = fixture.dir().join("journal.blocked");
        assert!(
            marker_path.is_file(),
            "script changed without a durable blocker"
        );
        let marker = fs::read(marker_path).unwrap();
        assert_eq!(
            marker,
            if already_blocked {
                b"already blocked".as_slice()
            } else {
                b"job script changed before launch".as_slice()
            },
            "mismatched script did not durably record the block reason"
        );
        let rows = fs::read_to_string(fixture.dir().join("ledger-v1.jsonl")).unwrap();
        let row: serde_json::Value = serde_json::from_str(rows.lines().last().unwrap()).unwrap();
        assert_eq!(
            row["decision"], "plain",
            "mismatched script bypassed plain execution"
        );
        assert_eq!(row["record"], false);
        assert_eq!(row["reason_code"], "other");
        assert!(!fixture.base.join("store/proofs").exists());
        let refs = git_output(
            &fixture.base,
            &fixture.base,
            &[
                "--git-dir",
                remote.to_str().unwrap(),
                "for-each-ref",
                "--format=%(refname)",
                "refs/stoop/",
            ],
        );
        assert!(refs.stdout.is_empty(), "stale script published a witness");
    }
}

#[test]
fn dash_prefixed_shell_script_is_a_file_and_preserves_arguments() {
    let fixture = Fixture::new();
    fs::write(
        fixture.base.join("-c"),
        "printf '%s|%s' \"$1\" \"$2\" > shell-args\nexit 7\n",
    )
    .unwrap();
    for inject_panic in [false, true] {
        if inject_panic && !cfg!(feature = "fault-injection") {
            continue;
        }
        let mut command = support::stoop();
        command
            .current_dir(&fixture.base)
            .env("STOOP_OFF", "1")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("STOOP_TEST_PANIC")
            .args(["sh", "--", "-c", "first argument", "second argument"]);
        if inject_panic {
            command.env("STOOP_TEST_PANIC", "before");
        }
        let output = command.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(7),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if inject_panic {
            assert!(String::from_utf8_lossy(&output.stderr).contains("running it plainly"));
        }
        assert_eq!(
            fs::read(fixture.base.join("shell-args")).unwrap(),
            b"first argument|second argument"
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn overlapping_shell_blocks_the_active_publish_before_either_finishes() {
    use std::os::unix::process::CommandExt;
    use std::time::Instant;

    struct SignalDir(PathBuf);
    impl Drop for SignalDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct Process(std::process::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            if !matches!(self.0.try_wait(), Ok(Some(_))) {
                unsafe {
                    libc::kill(-(self.0.id() as i32), libc::SIGKILL);
                }
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn stop(child: &mut std::process::Child, log: &Path, reason: &str) -> ! {
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("{reason}: {}", fs::read_to_string(log).unwrap_or_default());
    }

    fn finish(child: &mut std::process::Child, log: &Path, name: &str) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            if Instant::now() >= deadline {
                stop(child, log, &format!("{name} did not exit after the signal"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    let fixture = Fixture::new();
    let signal_dir = SignalDir(fixture.base.with_extension("signal"));
    fs::create_dir(&signal_dir.0).unwrap();
    let go = signal_dir.0.join("first-go");
    let first_log = signal_dir.0.join("first-stderr");
    let second_log = signal_dir.0.join("second-stderr");
    let mut script = b"if [ \"${SECOND:-}\" = 1 ]; then\n  test -f \"$RUNNER_TEMP/stoop/journal.blocked\"\n  printf ran > second-ran\nelse\n  printf ready > first-ready\n  while [ ! -f '".to_vec();
    for &byte in go.as_os_str().as_bytes() {
        if byte == b'\'' {
            script.extend_from_slice(b"'\\''");
        } else {
            script.push(byte);
        }
    }
    script.extend_from_slice(b"' ]; do sleep 0.01; done\nfi\n");
    fs::write(&fixture.script, &script).unwrap();
    seed_journal(&fixture, &script);
    let mut first = Process(
        fixture
            .command()
            .env_remove("STOOP_PASS_ENV")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("STOOP_DEBUG", "1")
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(File::create(&first_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !fixture.base.join("first-ready").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if !fixture.base.join("first-ready").exists() {
        stop(&mut first.0, &first_log, "first shell did not start");
    }
    let mut second = Process(
        fixture
            .command()
            .env_remove("STOOP_PASS_ENV")
            .env_remove("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
            .env("SECOND", "1")
            .process_group(0)
            .stdout(Stdio::null())
            .stderr(File::create(&second_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let second_status = finish(&mut second.0, &second_log, "second shell");
    assert!(
        second_status.success(),
        "overlapping shell ran without a blocker: {}",
        fs::read_to_string(&second_log).unwrap_or_default()
    );
    assert!(fixture.dir().join("journal.blocked").is_file());
    assert!(fixture.base.join("second-ran").exists());
    fs::write(&go, b"go").unwrap();
    let first_status = finish(&mut first.0, &first_log, "first shell");
    let captured = fs::read_to_string(&first_log).unwrap();
    eprintln!("{captured}");
    let tier = std::env::var("STOOP_OVERLAY_TIERS").unwrap();
    assert!(
        captured.contains(&format!("tier={tier}")),
        "wrong observer tier: {captured}"
    );
    assert!(
        first_status.success(),
        "{}",
        fs::read_to_string(&first_log).unwrap_or_default()
    );
    let journal: serde_json::Value =
        serde_json::from_slice(&fs::read(fixture.dir().join("journal.json")).unwrap()).unwrap();
    assert!(
        journal["claim"].is_string(),
        "active claim was cleared after overlap"
    );
    assert!(
        !fixture.base.join("store/jobs").exists(),
        "overlap published a job record"
    );
}

#[test]
fn symlinked_runner_temp_refuses_untraced_launch() {
    let fixture = Fixture::new();
    let alias = fixture.base.join("runner-alias");
    symlink(&fixture.runner, &alias).unwrap();
    let output = fixture
        .command()
        .env("RUNNER_TEMP", &alias)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!fixture.base.join("child-ran").exists());
    assert!(!fixture.dir().join("journal.blocked").exists());
}

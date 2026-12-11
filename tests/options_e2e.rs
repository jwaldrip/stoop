//! Option identity and Git's environment in real stoop launches.
#![cfg(unix)]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Work {
    root: PathBuf,
    store: PathBuf,
}

impl Work {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "stoop-options-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("input"), "input\n").unwrap();
        let store = root.join("store");
        Self { root, store }
    }

    fn command(&self) -> Command {
        let mut command = support::stoop();
        command
            .current_dir(&self.root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.root)
            .env("STOOP_STORE", &self.store)
            .env("STOOP_LEARN_VOLATILE", "0")
            // About option identity, not about what a skip prints: the command's output is not
            // kept, so a skip prints none.
            .env("STOOP_NO_OUTPUTS", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null");
        support::preserve_observer(&mut command);
        command
    }

    #[cfg(target_os = "linux")]
    fn run(&self, options: &[&str]) -> Output {
        self.command()
            .args(["run", "--root", ".", "--key", "options"])
            .args(options)
            .args(["--", "sh", "-c", "cat input >/dev/null; printf ran"])
            .output()
            .unwrap()
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[cfg(target_os = "linux")]
fn assert_recorded(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
    assert!(
        stderr(output).contains("stoop: recorded "),
        "not recorded: {}",
        stderr(output)
    );
}

#[cfg(target_os = "linux")]
fn assert_skip(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
    assert!(
        stderr(output).contains("stoop: skip"),
        "identical options did not skip: {}",
        stderr(output)
    );
    assert!(output.stdout.is_empty());
}

#[cfg(target_os = "linux")]
fn assert_options_miss(output: &Output) {
    assert!(output.status.success(), "{}", stderr(output));
    assert!(
        stderr(output).contains("options changed"),
        "different options did not miss: {}",
        stderr(output)
    );
    assert_eq!(output.stdout, b"ran");
}

#[cfg(target_os = "linux")]
#[test]
fn network_option_follows_observer_in_both_directions() {
    for (first, second) in [
        (&["--allow-network"][..], &[][..]),
        (&[][..], &["--allow-network"][..]),
    ] {
        let work = Work::new("network");
        assert_recorded(&work.run(first));
        assert_skip(&work.run(first));
        if support::observer() == support::Observer::Overlay {
            assert_skip(&work.run(second));
        } else {
            assert_options_miss(&work.run(second));
        }
        assert_skip(&work.run(second));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ignore_option_changes_and_equivalent_sets_match() {
    for (first, second) in [
        (&["--ignore", "cache"][..], &[][..]),
        (&[][..], &["--ignore", "cache"][..]),
    ] {
        let work = Work::new("ignore");
        assert_recorded(&work.run(first));
        assert_skip(&work.run(first));
        assert_options_miss(&work.run(second));
        assert_skip(&work.run(second));
    }
    let work = Work::new("ignore-set");
    assert_recorded(&work.run(&["--ignore", "cache", "--ignore", "generated"]));
    assert_skip(&work.run(&[
        "--ignore",
        "generated",
        "--ignore",
        "cache",
        "--ignore",
        "cache",
    ]));
    fs::write(work.root.join(".stoopignore"), "new-rule\n").unwrap();
    assert_options_miss(&work.run(&["--ignore", "cache", "--ignore", "generated"]));
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_options_missing_follow_observer_contract() {
    for field in ["allow_network", "ignore"] {
        let work = Work::new("old");
        assert_recorded(&work.run(&[]));
        let path = work.store.join("proofs/options.json");
        let mut proof: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        proof["proofs"][0].as_object_mut().unwrap().remove(field);
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        if field == "allow_network" && support::observer() == support::Observer::Overlay {
            assert_skip(&work.run(&[]));
        } else {
            assert_options_miss(&work.run(&[]));
        }
        assert_skip(&work.run(&[]));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn ignore_fifo_runs_plainly_and_never_records() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let work = Work::new("ignore-fifo");
    let path = CString::new(work.root.join(".stoopignore").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "options",
            "--",
            "sh",
            "-c",
            "printf ran; exit 37",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(37), "{}", stderr(&output));
    assert_eq!(output.stdout, b"ran");
    assert!(
        stderr(&output).contains(".stoopignore") && stderr(&output).contains("running plainly"),
        "{}",
        stderr(&output)
    );
    assert!(
        !work.store.join("proofs/options.json").exists(),
        "unsafe ignore file produced a proof"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn ignore_changed_during_command_is_not_recorded() {
    let work = Work::new("ignore-changed-during-run");
    let output = work
        .command()
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "options",
            "--",
            "sh",
            "-c",
            "printf ignored > .stoopignore",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("not recorded: .stoopignore changed"),
        "changed ignore was recorded or not reported: {}",
        stderr(&output)
    );
    assert!(
        !work.store.join("proofs/options.json").exists(),
        "changed ignore file produced a proof"
    );
}

fn git_config(work: &Work, off: bool, no_record: bool) -> Output {
    let mut command = work.command();
    command
        .env("GIT_CONFIG_COUNT", "2")
        .env("GIT_CONFIG_KEY_0", "fixture.value")
        .env("GIT_CONFIG_VALUE_0", "preserved")
        .env("GIT_CONFIG_KEY_1", "maintenance.auto")
        .env("GIT_CONFIG_VALUE_1", "true")
        .env(
            "GIT_CONFIG_PARAMETERS",
            "'maintenance.auto=true' 'gc.auto=1' 'fixture.extra=kept'",
        );
    if off {
        command.env("STOOP_OFF", "1");
    }
    command.args(["run", "--root", ".", "--key", "git"]);
    if no_record {
        command.arg("--no-record");
    }
    command.args(["--", "sh", "-c", "git config --get maintenance.auto || printf 'missing\\n'; git config --get gc.auto || printf 'missing\\n'; git config --get fixture.value; git config --get fixture.extra"])
        .output().unwrap()
}

#[test]
fn git_maintenance_overrides_append_in_plain_and_off_modes() {
    let work = Work::new("git");
    let plain = git_config(&work, false, true);
    assert!(plain.status.success(), "{}", stderr(&plain));
    assert_eq!(
        plain.stdout, b"false\n0\npreserved\nkept\n",
        "maintenance settings absent or caller entry lost"
    );
    let off = git_config(&work, true, true);
    assert!(off.status.success(), "{}", stderr(&off));
    assert_eq!(
        off.stdout, b"false\n0\npreserved\nkept\n",
        "STOOP_OFF did not append Git maintenance settings"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn traced_git_command_receives_maintenance_settings() {
    let work = Work::new("traced-git");
    let output = git_config(&work, false, false);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        output.stdout, b"false\n0\npreserved\nkept\n",
        "traced command missed Git settings"
    );
}

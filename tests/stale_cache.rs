//! Whole-command proofs must not record a passing run over a stale stat-keyed cache.
#![cfg(target_os = "linux")]

use std::fs::{self, File, OpenOptions};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, SystemTime};

const RUNNER: &str = r#"
key=$(stat -c '%s %Y' src.txt)
if [ -f .cache/key ] && [ "$(cat .cache/key)" = "$key" ]; then
    r=$(cat .cache/out)
else
    r=$(cat src.txt)
    mkdir -p .cache
    printf %s "$key" > .cache/key
    printf %s "$r" > .cache/out
fi
[ "$r" = pass ]
"#;
const REFUSAL: &str = "stoop: not recorded: src.txt changed but kept its size and modification time, so a cache keyed on them may be stale; touch it to record";

struct Ws {
    root: PathBuf,
    store: PathBuf,
}

impl Ws {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("stoop-stale-{}-{name}", std::process::id()));
        let store = root.with_extension("store");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&store);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join(".stoopignore"), ".cache/\n").unwrap();
        Self { root, store }
    }

    fn write(&self, path: &str, bytes: &str) {
        fs::write(self.root.join(path), bytes).unwrap();
    }

    fn modified(&self, path: &str) -> SystemTime {
        fs::metadata(self.root.join(path))
            .unwrap()
            .modified()
            .unwrap()
    }

    fn set_modified(&self, path: &str, time: SystemTime) {
        OpenOptions::new()
            .write(true)
            .open(self.root.join(path))
            .unwrap()
            .set_modified(time)
            .unwrap();
    }

    fn stoop(&self, args: &[&str]) -> (i32, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_stoop"))
            .args(args)
            .current_dir(&self.root)
            .env("STOOP_STORE", &self.store)
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_MATRIX")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_ENV_SALT")
            .output()
            .unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    fn sh(&self, script: &str) -> (i32, String) {
        self.stoop(&["run", "--root", ".", "--key", "t", "--", "sh", "-c", script])
    }

    fn proof_count(&self) -> usize {
        let file = File::open(self.store.join("proofs/t.json")).unwrap();
        let value: serde_json::Value = serde_json::from_reader(file).unwrap();
        value["proofs"].as_array().unwrap().len()
    }
}

impl Drop for Ws {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
        let _ = fs::remove_dir_all(&self.store);
    }
}

#[test]
fn a_stat_only_input_changed_under_an_unchanged_stat_is_not_recorded() {
    let w = Ws::new("stale");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert_eq!(w.proof_count(), 1);

    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    for _ in 0..2 {
        let (status, stderr) = w.sh(RUNNER);
        assert_eq!(status, 0, "{stderr}");
        assert!(stderr.contains(REFUSAL), "{stderr}");
        assert_eq!(w.proof_count(), 1, "{stderr}");
    }

    w.set_modified("src.txt", original_time + Duration::from_secs(2));
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 1, "{stderr}");
    assert!(!stderr.contains("stoop: skip"), "{stderr}");
    let direct = Command::new("sh")
        .args(["-c", RUNNER])
        .current_dir(&w.root)
        .status()
        .unwrap();
    assert_eq!(direct.code(), Some(1));
}

#[test]
fn a_content_read_input_with_an_unchanged_stat_still_records() {
    let w = Ws::new("content");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh("cat src.txt >/dev/null");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh("cat src.txt >/dev/null");
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert!(!stderr.contains("not recorded"), "{stderr}");
    assert_eq!(w.proof_count(), 2);
}

#[test]
fn a_stat_only_input_never_read_by_content_still_records() {
    let w = Ws::new("stat-only");
    w.write("flag", "pass");
    let original_time = w.modified("flag");
    let (_, first) = w.sh("test -e flag");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("flag", "fail");
    w.set_modified("flag", original_time);
    let (status, stderr) = w.sh("test -e flag");
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert!(!stderr.contains("not recorded"), "{stderr}");
    assert_eq!(w.proof_count(), 2);
}

#[test]
fn an_mtime_only_touch_of_a_content_read_input_still_skips() {
    let w = Ws::new("touch");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh("cat src.txt >/dev/null");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.set_modified("src.txt", original_time + Duration::from_secs(2));
    let (status, stderr) = w.sh("cat src.txt >/dev/null");
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: skip"), "{stderr}");
}

#[test]
fn forget_removes_the_stat_record() {
    let w = Ws::new("forget");
    w.write("src.txt", "pass");
    let (_, first) = w.sh("cat src.txt >/dev/null");
    assert!(first.contains("stoop: recorded"), "{first}");
    let stat = w.store.join("stats/t.json");
    assert!(stat.exists(), "missing {}", stat.display());
    let (status, stderr) = w.stoop(&["forget", "t", "--root", "."]);
    assert_eq!(status, 0, "{stderr}");
    assert!(!stat.exists());
}

#[test]
fn a_corrupt_stat_record_does_not_refuse_a_passing_run() {
    let w = Ws::new("corrupt");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh(RUNNER);
    assert!(first.contains("stoop: recorded"), "{first}");
    fs::write(w.store.join("stats/t.json"), b"{not json").unwrap();
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert!(!stderr.contains("not recorded"), "{stderr}");
}

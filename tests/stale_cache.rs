//! Whole-command proofs must not record a passing run over a stale stat-keyed cache.
#![cfg(target_os = "linux")]

mod support;

use std::fs::{self, File, OpenOptions};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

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
        self.invoke(args, false)
    }

    fn invoke(&self, args: &[&str], forced: bool) -> (i32, String) {
        let mut command = support::stoop();
        command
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
            .env_remove("STOOP_ENV_SALT");
        if forced {
            command.env("STOOP_FULL", "1");
        }
        let output = command.output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    fn sh(&self, script: &str) -> (i32, String) {
        self.stoop(&["run", "--root", ".", "--key", "t", "--", "sh", "-c", script])
    }

    fn sh_forced(&self, script: &str) -> (i32, String) {
        self.invoke(
            &["run", "--root", ".", "--key", "t", "--", "sh", "-c", script],
            true,
        )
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
    if support::observer() == support::Observer::Overlay {
        assert!(stderr.contains(REFUSAL), "{stderr}");
        assert_eq!(w.proof_count(), 1, "{stderr}");
    } else {
        assert!(stderr.contains("stoop: recorded"), "{stderr}");
        assert!(!stderr.contains("not recorded"), "{stderr}");
        assert_eq!(w.proof_count(), 2);
    }
}

#[test]
fn an_unchecked_changed_input_refuses_even_if_read_and_keeps_status() {
    let w = Ws::new("unchecked-content");
    // The file name also collides with the text of an environment mismatch reason.
    w.write("env", "pass");
    let original_time = w.modified("env");
    let run = |changed: bool| {
        let mut command = support::stoop();
        command
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "t",
                "--env",
                "WITNESS_TEST_UNCHECKED",
                "--",
                "sh",
                "-c",
                "cat env >/dev/null",
            ])
            .current_dir(&w.root)
            .env("STOOP_STORE", &w.store)
            .env_remove("WITNESS_TEST_UNCHECKED")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_SYNC")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("CI");
        if changed {
            command.env("WITNESS_TEST_UNCHECKED", "changed");
        }
        let output = command.output().unwrap();
        (
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let (status, first) = run(false);
    assert_eq!(status, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("env", "fail");
    w.set_modified("env", original_time);
    let (status, second) = run(true);
    assert_eq!(status, 0, "{second}");
    assert!(
        second.contains("stoop: not recorded: env changed but kept its size and modification time"),
        "{second}"
    );
    assert_eq!(w.proof_count(), 1);
}

#[test]
fn an_unchecked_same_second_rewrite_refuses_until_its_mtime_changes() {
    let w = Ws::new("unchecked-second-input");
    w.write("a.txt", "same");
    w.write("z.txt", "pass");
    let original_time = w.modified("z.txt");
    let script = "cat a.txt z.txt >/dev/null";
    let (status, first) = w.sh(script);
    assert_eq!(status, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("a.txt", "different size");
    w.write("z.txt", "fail");
    w.set_modified("z.txt", original_time);
    for _ in 0..2 {
        let (status, stderr) = w.sh(script);
        assert_eq!(status, 0, "{stderr}");
        assert!(stderr.contains("a.txt changed"), "{stderr}");
        assert!(
            stderr.contains(
                "stoop: not recorded: z.txt changed but kept its size and modification time"
            ),
            "{stderr}"
        );
        assert_eq!(w.proof_count(), 1, "{stderr}");
    }
    w.set_modified("z.txt", original_time + Duration::from_secs(2));
    let (status, stderr) = w.sh(script);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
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
fn an_unchanged_stat_only_record_retains_the_content_witness() {
    let w = Ws::new("retain-content");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh(RUNNER);
    assert!(first.contains("stoop: recorded"), "{first}");
    let (_, second) = w.sh_forced(RUNNER);
    assert!(second.contains("stoop: recorded"), "{second}");
    let recorded = w.proof_count();
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains(REFUSAL), "{stderr}");
    assert_eq!(w.proof_count(), recorded);
}

#[test]
fn a_witness_without_its_proof_cannot_refuse_a_new_record() {
    let w = Ws::new("orphan-witness");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh(RUNNER);
    assert!(first.contains("stoop: recorded"), "{first}");
    fs::remove_file(w.store.join("proofs/t.json")).unwrap();
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert!(!stderr.contains(REFUSAL), "{stderr}");
}

#[test]
fn a_proof_with_a_different_hash_cannot_vouch_for_an_old_witness() {
    let w = Ws::new("orphan-hash");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh(RUNNER);
    assert!(first.contains("stoop: recorded"), "{first}");
    let proof_path = w.store.join("proofs/t.json");
    let mut document: serde_json::Value =
        serde_json::from_reader(File::open(&proof_path).unwrap()).unwrap();
    let inputs = document["proofs"][0]["inputs"].as_array_mut().unwrap();
    let source = inputs
        .iter_mut()
        .find(|input| input["path"] == "src.txt")
        .unwrap();
    source["id"] = "f:no-longer-the-witness".into();
    fs::write(&proof_path, serde_json::to_vec(&document).unwrap()).unwrap();
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(RUNNER);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains("stoop: recorded"), "{stderr}");
    assert!(!stderr.contains(REFUSAL), "{stderr}");
}

#[test]
fn witness_hash_belongs_to_the_proof_that_supplied_it() {
    let w = Ws::new("own-proof-hash");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let script = RUNNER.replace("[ \"$r\" = pass ]", "[ \"$r\" != fail ]");
    let (_, first) = w.sh(&script);
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "okay");
    let next_time = original_time + Duration::from_secs(2);
    w.set_modified("src.txt", next_time);
    fs::remove_file(w.root.join(".cache/key")).unwrap();
    let (_, second) = w.sh(&script);
    assert!(second.contains("stoop: recorded"), "{second}");
    w.write("src.txt", "pass");
    w.set_modified("src.txt", next_time);
    let (status, stale) = w.sh_forced(&script);
    assert_eq!(status, 0, "{stale}");
    assert!(stale.contains(REFUSAL), "{stale}");
}

#[test]
fn partial_content_read_does_not_exempt_a_stale_cache() {
    let w = Ws::new("partial-consumption");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let script = RUNNER.replace(
        "r=$(cat .cache/out)",
        "head -c 2 src.txt >/dev/null; r=$(cat .cache/out)",
    );
    let (_, first) = w.sh(&script);
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(&script);
    assert_eq!(status, 0, "{stderr}");
    assert!(stderr.contains(REFUSAL), "{stderr}");
}

fn deceptive_offset(operation: &str) {
    let w = Ws::new(operation);
    fs::create_dir_all(w.root.join(".cache")).unwrap();
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    w.write(
        ".cache/offset.c",
        r#"#include <fcntl.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int first = open("src.txt", O_RDONLY);
    if (first < 0 || lseek(first, 0, SEEK_END) < 0) return 3;
    if (!strcmp(argv[1], "replace")) {
        int second = open("src.txt", O_RDONLY);
        if (second < 0 || dup2(first, second) < 0 || close(second) < 0) return 4;
    }
    return close(first) != 0;
}
"#,
    );
    let compile = Command::new("cc")
        .current_dir(&w.root)
        .args(["-Wall", "-Werror", ".cache/offset.c", "-o", ".cache/offset"])
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let script = RUNNER.replace(
        "r=$(cat .cache/out)",
        &format!(".cache/offset {operation}; r=$(cat .cache/out)"),
    );
    let (_, first) = w.sh(&script);
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stale) = w.sh(&script);
    assert_eq!(status, 0, "{stale}");
    assert!(stale.contains(REFUSAL), "{stale}");
}

#[test]
fn seeking_to_the_end_does_not_count_as_reading() {
    deceptive_offset("seek");
}

#[test]
fn replacing_a_tracked_descriptor_does_not_count_as_reading() {
    deceptive_offset("replace");
}

#[test]
fn content_reads_through_aliases_are_ored_with_stat_only_touches() {
    let w = Ws::new("alias-content");
    w.write("src.txt", "pass");
    std::os::unix::fs::symlink("src.txt", w.root.join("alias")).unwrap();
    let original_time = w.modified("src.txt");
    let command = "test -e src.txt && cat alias >/dev/null";
    let (_, first) = w.sh(command);
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.sh(command);
    assert_eq!(status, 0, "{stderr}");
    if support::observer() == support::Observer::Overlay {
        assert!(stderr.contains(REFUSAL), "{stderr}");
        assert_eq!(w.proof_count(), 1, "{stderr}");
    } else {
        assert!(stderr.contains("stoop: recorded"), "{stderr}");
        assert!(!stderr.contains("not recorded"), "{stderr}");
    }
}

#[test]
fn quiet_refusal_keeps_the_passing_status_without_saving_a_proof() {
    let w = Ws::new("quiet");
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let (_, first) = w.sh(RUNNER);
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stderr) = w.stoop(&[
        "run", "--quiet", "--root", ".", "--key", "t", "--", "sh", "-c", RUNNER,
    ]);
    assert_eq!(status, 0, "{stderr}");
    assert!(!stderr.contains("not recorded"), "{stderr}");
    assert_eq!(w.proof_count(), 1);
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

fn stat_helper(w: &Ws, mode: &str) -> String {
    fs::create_dir_all(w.root.join(".cache")).unwrap();
    w.write(
        ".cache/stat.c",
        r#"#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>
int main(void) {
    int fd = open("src.txt", MODE);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) return 2;
    printf("%jd %jd\n", (intmax_t)st.st_size, (intmax_t)st.st_mtime);
    return close(fd) != 0;
}
"#,
    );
    let result = Command::new("cc")
        .current_dir(&w.root)
        .args([
            "-Wall",
            "-Werror",
            &format!("-DMODE={mode}"),
            ".cache/stat.c",
            "-o",
            ".cache/stat-helper",
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    RUNNER.replace("stat -c '%s %Y' src.txt", ".cache/stat-helper")
}

fn descriptor_only(mode: &str) {
    let w = Ws::new(mode);
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let script = stat_helper(&w, mode);
    let (status, first) = w.sh(&script);
    assert_eq!(status, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stale) = w.sh(&script);
    assert_eq!(status, 0, "{stale}");
    assert!(stale.contains(REFUSAL), "{stale}");
    w.set_modified("src.txt", original_time + Duration::from_secs(2));
    let (status, after) = w.sh(&script);
    assert_eq!(status, 1, "{after}");
    let direct = Command::new("sh")
        .args(["-c", &script])
        .current_dir(&w.root)
        .status()
        .unwrap();
    assert_eq!(direct.code(), Some(1));
}

#[test]
fn fstat_after_read_only_open_is_still_stat_only() {
    descriptor_only("O_RDONLY");
}

#[test]
fn fstat_after_path_open_stays_stat_only() {
    descriptor_only("O_PATH");
}

fn gated_recorder(w: &Ws, script: &str) -> std::process::Child {
    w.write(
        ".cache/gate.c",
        r#"#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int rename(const char *from, const char *to) {
    int (*real)(const char *, const char *) = dlsym(RTLD_NEXT, "rename");
    int rc = real(from, to);
    const char *dir = getenv("STOOP_TEST_GATE");
    if (rc || !dir || !strstr(to, "/proofs/t.json")) return rc;
    char arrival[4096], release[4096];
    snprintf(arrival, sizeof arrival, "%s/arrived", dir);
    snprintf(release, sizeof release, "%s/release", dir);
    int fd = open(arrival, O_WRONLY | O_CREAT, 0600);
    if (fd >= 0) close(fd);
    for (int i = 0; i < 2000 && access(release, F_OK); ++i) usleep(10000);
    return rc;
}
"#,
    );
    let compile = Command::new("cc")
        .current_dir(&w.root)
        .args([
            "-Wall",
            "-Werror",
            "-shared",
            "-fPIC",
            ".cache/gate.c",
            "-o",
            ".cache/gate.so",
            "-ldl",
        ])
        .output()
        .unwrap();
    assert!(
        compile.status.success(),
        "{}",
        String::from_utf8_lossy(&compile.stderr)
    );
    let mut first = support::stoop()
        .args(["run", "--root", ".", "--key", "t", "--", "sh", "-c", script])
        .current_dir(&w.root)
        .env("STOOP_STORE", &w.store)
        .env("STOOP_FULL", "1")
        .env("LD_PRELOAD", w.root.join(".cache/gate.so"))
        .env("STOOP_TEST_GATE", w.root.join(".cache"))
        .env_remove("GITHUB_ACTIONS")
        .env_remove("CI")
        .env_remove("STOOP_SYNC")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !w.root.join(".cache/arrived").exists() && Instant::now() < deadline {
        assert!(
            first.try_wait().unwrap().is_none(),
            "first recorder exited before gate"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        w.root.join(".cache/arrived").exists(),
        "first recorder did not reach gate"
    );
    first
}

#[test]
fn concurrent_full_record_does_not_erase_earlier_witness() {
    let w = Ws::new("concurrent-witness");
    fs::create_dir_all(w.root.join(".cache")).unwrap();
    w.write("src.txt", "pass");
    w.write("extra.txt", "extra");
    let original_time = w.modified("src.txt");
    let script =
        format!("if [ -e .cache/other ]; then cat extra.txt >/dev/null; exit 0; fi\n{RUNNER}");
    let first = gated_recorder(&w, &script);
    w.write(".cache/other", "switch");
    let mut second = support::stoop()
        .args([
            "run", "--root", ".", "--key", "t", "--", "sh", "-c", &script,
        ])
        .current_dir(&w.root)
        .env("STOOP_STORE", &w.store)
        .env("STOOP_FULL", "1")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("CI")
        .env_remove("STOOP_SYNC")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_millis(500);
    while second.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    w.write(".cache/release", "");
    let first = first.wait_with_output().unwrap();
    let second = second.wait_with_output().unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert_eq!(w.proof_count(), 2);
    fs::remove_file(w.root.join(".cache/other")).unwrap();
    w.write("extra.txt", "other bytes invalidate the second proof");
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let (status, stale) = w.sh(&script);
    assert_eq!(status, 0, "{stale}");
    assert!(stale.contains(REFUSAL), "{stale}");
    assert_eq!(w.proof_count(), 2);
    w.set_modified("src.txt", original_time + Duration::from_secs(2));
    let (status, after) = w.sh(&script);
    assert_eq!(status, 1, "{after}");
    let direct = Command::new("sh")
        .args(["-c", &script])
        .current_dir(&w.root)
        .status()
        .unwrap();
    assert_eq!(direct.code(), Some(1));
}

#[test]
fn concurrent_stale_run_waits_for_the_prior_witness() {
    let w = Ws::new("concurrent-stale");
    fs::create_dir_all(w.root.join(".cache")).unwrap();
    w.write("src.txt", "pass");
    let original_time = w.modified("src.txt");
    let script = format!(
        "{RUNNER}\nstatus=$?\nif [ -n \"${{STOOP_TEST_B:-}}\" ]; then : > .cache/b-finished; fi\nexit \"$status\""
    );
    let first = gated_recorder(&w, &script);
    w.write("src.txt", "fail");
    w.set_modified("src.txt", original_time);
    let mut second = support::stoop()
        .args([
            "run", "--root", ".", "--key", "t", "--", "sh", "-c", &script,
        ])
        .current_dir(&w.root)
        .env("STOOP_STORE", &w.store)
        .env("STOOP_FULL", "1")
        .env("STOOP_TEST_B", "1")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("CI")
        .env_remove("STOOP_SYNC")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !w.root.join(".cache/b-finished").exists() && Instant::now() < deadline {
        assert!(
            second.try_wait().unwrap().is_none(),
            "second recorder exited before the command"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        w.root.join(".cache/b-finished").exists(),
        "second command did not finish"
    );
    let deadline = Instant::now() + Duration::from_millis(500);
    while second.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    w.write(".cache/release", "");
    let first = first.wait_with_output().unwrap();
    let second = second.wait_with_output().unwrap();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains(REFUSAL), "{stderr}");
    assert_eq!(w.proof_count(), 1);
    w.set_modified("src.txt", original_time + Duration::from_secs(2));
    let (status, after) = w.sh(&script);
    assert_eq!(status, 1, "{after}");
}

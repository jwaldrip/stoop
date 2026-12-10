//! Recording on macOS through DTrace, end to end: the real binary, real processes, real DTrace.
//! It needs passwordless `sudo` and DTrace, which hosted macOS runners have. Where they are
//! missing each test says why it skipped, unless `STOOP_REQUIRE_DTRACE` is set, which makes a
//! missing tracer a failure.
#![cfg(target_os = "macos")]

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tracer_usable() -> bool {
    Command::new("sudo")
        .args(["-n", "/usr/sbin/dtrace", "-V"])
        .output()
        .is_ok_and(|out| out.status.success())
}

/// True when the test should be skipped. It never skips on a runner that has the tracer.
fn skip(test: &str) -> bool {
    if tracer_usable() {
        return false;
    }
    assert!(
        std::env::var_os("STOOP_REQUIRE_DTRACE").is_none(),
        "{test}: STOOP_REQUIRE_DTRACE is set but `sudo -n dtrace` does not work here"
    );
    eprintln!("{test}: skipped, `sudo -n dtrace` is not usable on this machine");
    true
}

/// One end-to-end test at a time: each starts DTrace, and two at once would only slow each other.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Work {
    dir: PathBuf,
    _serial: std::sync::MutexGuard<'static, ()>,
}

impl Work {
    fn new(name: &str) -> Self {
        let serial = SERIAL
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = std::env::temp_dir().join(format!("stoop-record-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        fs::write(dir.join("in.txt"), "in").unwrap();
        Self {
            dir,
            _serial: serial,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_stoop"));
        let (subcommand, rest) = args.split_first().expect("stoop needs a subcommand");
        command.arg(subcommand);
        if matches!(*subcommand, "run" | "explain") {
            support::add_tracer(&mut command, support::tracer_pinned());
        }
        command
            .args(rest)
            .current_dir(&self.dir)
            .env("STOOP_STORE", self.dir.join("store"))
            .env_remove("STOOP_OBSERVER")
            .env_remove("STOOP_MACOS_TRACE")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_DTRACE_DIAGNOSTIC")
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_ENV_SALT");
        command
    }

    /// `stoop run -- sh -c script`: the exit code and stderr.
    fn sh(&self, script: &str) -> (i32, String) {
        let out = self
            .command(&[
                "run", "--root", ".", "--key", "t", "--", "/bin/sh", "-c", script,
            ])
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Run the command under DTrace without recording, returning its status and report.
    fn diagnostic(&self, mode: &str, script: &str) -> (i32, String) {
        let out = self
            .command(&[
                "run", "--root", ".", "--key", "t", "--", "/bin/sh", "-c", script,
            ])
            .env("STOOP_DTRACE_DIAGNOSTIC", mode)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// Report every DTrace reason, including the probe behind an unreadable argument.
    fn diagnose(&self, script: &str) -> String {
        self.diagnostic("1", script).1
    }

    fn assert_recorded(&self, script: &str, stderr: &str) {
        assert!(
            recorded(stderr) && !skipped(stderr),
            "{stderr}\n--- DTrace diagnostic ---\n{}",
            self.diagnose(script)
        );
    }

    fn write(&self, name: &str, body: &str) {
        let path = self.dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
    }
    fn compile_c(&self, name: &str) {
        let source = format!("{name}.c");
        let out = Command::new("cc")
            .args(["-Wno-deprecated-declarations", "-o", name, &source])
            .current_dir(&self.dir)
            .output()
            .expect("C compiler is required for the DTrace fixture");
        assert!(
            out.status.success(),
            "compiling {source} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn recorded(stderr: &str) -> bool {
    stderr.contains("stoop: recorded")
}

fn skipped(stderr: &str) -> bool {
    stderr.contains("stoop: skip")
}

fn wrote(report: &str) -> Vec<&str> {
    report
        .lines()
        .filter_map(|line| line.strip_prefix("stoop: dtrace wrote "))
        .collect()
}

/// The file itself holds the pathname used to mutate it through a shared mapping.
fn mapped_path_fixture(w: &Work) {
    let mut file = vec![0; 64 * 1024];
    file[100..111].copy_from_slice(b"mapped.bin\0");
    fs::write(w.dir.join("mapped.bin"), file).unwrap();
    w.write(
        "mapped-path.c",
        r#"#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 2) return 1;
  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0 || page_size > 65536 / 2) return 2;
  int fd = open("mapped.bin", O_RDONLY);
  if (fd < 0) return 3;
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size != 65536) return 4;
  size_t length = (size_t)page_size * 2;
  const char *map = mmap(NULL, length, PROT_READ, MAP_SHARED, fd, 0);
  if (map == MAP_FAILED) return 5;
  if (strcmp(map + 100, "mapped.bin") != 0) return 6;

  const char *result;
  if (strcmp(argv[1], "truncate") == 0) {
    if (truncate(map + 100, 106) != 0) return 7;
    if (fstat(fd, &st) != 0 || st.st_size != 106) return 8;
    result = strcmp(map + 100, "mapped") == 0 ? "zeroed\n" : "intact\n";
  } else if (strcmp(argv[1], "open") == 0) {
    int out = open(map + 100, O_WRONLY | O_TRUNC);
    if (out < 0) return 9;
    if (fstat(out, &st) != 0 || st.st_size != 0) return 10;
    if (close(out) != 0) return 11;
    result = "emptied\n";
  } else {
    return 12;
  }
  /* The mapping may no longer be readable after O_TRUNC. */
  if (munmap((void *)map, length) != 0 || close(fd) != 0) return 13;
  size_t result_length = strlen(result);
  return write(STDOUT_FILENO, result, result_length) == (ssize_t)result_length ? 0 : 14;
}
"#,
    );
    w.compile_c("mapped-path");
}

#[test]
#[ignore = "removed in Z1"]
fn a_command_is_recorded_and_the_second_run_is_skipped() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_command_is_recorded_and_the_second_run_is_skipped") {
        return;
    }
    let w = Work::new("skip");
    let (code, first) = w.sh("cat in.txt > out.txt; /usr/bin/true; mkdir -p built/sub");
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first), "{first}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "in");
    let (code, second) = w.sh("cat in.txt > out.txt; /usr/bin/true; mkdir -p built/sub");
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
}

#[test]
#[ignore = "removed in Z1"]
fn a_proof_from_the_tracer_before_the_path_census_is_recorded_again() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_proof_from_the_tracer_before_the_path_census_is_recorded_again") {
        return;
    }
    let w = Work::new("old-tracer-proof");
    let script = "cat in.txt > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    w.assert_recorded(script, &first);

    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");

    let path = w.dir.join("store/proofs/t.json");
    let mut proof: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(proof["proofs"].as_array().unwrap().len(), 1, "{proof}");
    let provenance = &proof["proofs"][0]["provenance"];
    assert!(
        provenance["tracer"]
            .as_str()
            .is_some_and(|tracer| tracer.starts_with("dtrace-")),
        "{proof}"
    );
    let version = provenance["version"].as_u64().unwrap();
    assert!(
        version > 1,
        "expected a current macOS tracer, got {version}: {proof}"
    );
    proof["proofs"][0]["provenance"]["version"] = 1.into();
    fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();

    let (code, third) = w.sh(script);
    assert_eq!(code, 0, "{third}");
    w.assert_recorded(script, &third);
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "in");
}

#[test]
#[ignore = "removed in Z1"]
fn an_ignored_device_that_changes_during_the_run_does_not_stop_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("an_ignored_device_that_changes_during_the_run_does_not_stop_recording") {
        return;
    }
    let w = Work::new("ignored-device");
    // The shell reads /dev/null by name, then writes to inherited stdout.
    let script = ": < /dev/null; cat in.txt > out.txt; echo noise";
    let run = || {
        let out = w
            .command(&[
                "run", "--root", ".", "--key", "t", "--", "/bin/sh", "-c", script,
            ])
            .stdout(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, first) = run();
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first), "{first}");
    let (code, second) = run();
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
}

#[test]
#[ignore = "removed in Z1"]
fn changing_an_input_runs_the_command_again() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("changing_an_input_runs_the_command_again") {
        return;
    }
    let w = Work::new("input");
    let script = "cat in.txt > out.txt";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    w.write("in.txt", "changed");
    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(!skipped(&second), "{second}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "changed"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_missing_output_runs_the_command_again() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_missing_output_runs_the_command_again") {
        return;
    }
    let w = Work::new("output");
    let script = "cat in.txt > out.txt";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    fs::remove_file(w.dir.join("out.txt")).unwrap();
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
    assert!(w.dir.join("out.txt").exists());
}

#[test]
#[ignore = "removed in Z1"]
fn a_file_that_was_absent_and_appears_runs_the_command_again() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_file_that_was_absent_and_appears_runs_the_command_again") {
        return;
    }
    let w = Work::new("absent");
    let script = "if [ -e extra.txt ]; then cat extra.txt > out.txt; else echo none > out.txt; fi";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    w.write("extra.txt", "now");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "now");
}

#[test]
#[ignore = "removed in Z1"]
fn a_directory_that_was_listed_runs_the_command_again_when_its_entries_change() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_directory_that_was_listed_runs_the_command_again_when_its_entries_change") {
        return;
    }
    let w = Work::new("listing");
    w.write("dir/a.txt", "a");
    let script = "for f in dir/*; do echo $f; done > listing.txt";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    w.write("dir/b.txt", "b");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
    assert_eq!(
        fs::read_to_string(w.dir.join("listing.txt")).unwrap(),
        "dir/a.txt\ndir/b.txt\n"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_child_in_another_directory_is_followed() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_child_in_another_directory_is_followed") {
        return;
    }
    let w = Work::new("cd");
    w.write("sub/data.txt", "one");
    let script = "(cd sub && cat data.txt) > out.txt";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    w.write("sub/data.txt", "two");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "two");
}

#[test]
#[ignore = "removed in Z1"]
fn the_network_stops_the_recording_and_names_the_destination() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("the_network_stops_the_recording_and_names_the_destination") {
        return;
    }
    let w = Work::new("network");
    let (_, first) = w.sh("/usr/bin/curl -s -m 2 http://127.0.0.1:9/ > out.txt; true");
    assert!(!recorded(&first), "{first}");
    assert!(first.contains("network"), "{first}");
    assert!(first.contains("127.0.0.1:9"), "{first}");
}

#[test]
#[ignore = "removed in Z1"]
fn a_lookup_that_depends_on_permissions_stops_the_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_lookup_that_depends_on_permissions_stops_the_recording") {
        return;
    }
    let w = Work::new("permission");
    // /etc/sudoers is readable only by root, so access(2) fails with EACCES, not ENOENT.
    let (_, first) = w.sh("if [ -r /etc/sudoers ]; then echo yes; else echo no; fi > out.txt");
    assert!(!recorded(&first), "{first}");
    assert!(first.contains("error 13"), "{first}");
}

#[test]
#[ignore = "removed in Z1"]
fn an_input_that_changes_during_the_run_stops_the_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("an_input_that_changes_during_the_run_stops_the_recording") {
        return;
    }
    let w = Work::new("racy");
    let run = w
        .command(&[
            "run",
            "--root",
            ".",
            "--key",
            "t",
            "--",
            "/bin/sh",
            "-c",
            ": < /dev/null; cat in.txt > out.txt; echo noise; : > ready; sleep 3",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // The command reads in.txt, signals through `ready`, then sleeps. Change it while it sleeps.
    // Tracing takes a while to start, so wait for the signal rather than a fixed time.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    while !w.dir.join("ready").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the command never signalled"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    w.write("in.txt", "moved");
    let out = run.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!recorded(&stderr), "{stderr}");
    assert!(
        stderr.contains("in.txt changed while the command ran"),
        "{stderr}"
    );
    assert!(!stderr.contains("/dev/null"), "{stderr}");
}

#[test]
#[ignore = "removed in Z1"]
fn a_script_run_through_its_interpreter_line_is_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_script_run_through_its_interpreter_line_is_recorded") {
        return;
    }
    let w = Work::new("shebang");
    w.write("run.sh", "#!/bin/sh\ncat in.txt > out.txt\n");
    let mut mode = fs::metadata(w.dir.join("run.sh")).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o755);
    fs::set_permissions(w.dir.join("run.sh"), mode).unwrap();
    let out = w
        .command(&["run", "--root", ".", "--key", "t", "--", "./run.sh"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(recorded(&stderr), "{stderr}");
    // Changing the script runs it again.
    w.write(
        "run.sh",
        "#!/bin/sh\ncat in.txt > out.txt; echo more >> out.txt\n",
    );
    let out = w
        .command(&["run", "--root", ".", "--key", "t", "--", "./run.sh"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!skipped(&stderr), "{stderr}");
}

/// A program that starts `/bin/cat in.txt` with `posix_spawn` and a file action that changes the
/// child's directory first. No system call shows that directory change, so the tracer must read the
/// action itself.
#[test]
#[ignore = "removed in Z1"]
fn a_spawn_file_action_that_changes_directory_is_followed() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_spawn_file_action_that_changes_directory_is_followed") {
        return;
    }
    let w = Work::new("spawn");
    w.write("sub/in.txt", "first");
    w.write(
        "spawn.c",
        r#"#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
  posix_spawn_file_actions_t fa;
  posix_spawn_file_actions_init(&fa);
  posix_spawn_file_actions_addchdir_np(&fa, argv[1]);
  char *args[] = {"/bin/cat", "in.txt", 0};
  pid_t pid;
  if (posix_spawn(&pid, "/bin/cat", &fa, 0, args, environ) != 0) return 2;
  int status;
  waitpid(pid, &status, 0);
  return WIFEXITED(status) ? WEXITSTATUS(status) : 3;
}
"#,
    );
    let cc = Command::new("cc")
        .args(["-Wno-deprecated-declarations", "-o", "spawn", "spawn.c"])
        .current_dir(&w.dir)
        .output();
    if !cc.as_ref().is_ok_and(|out| out.status.success()) {
        eprintln!("skipped: no C compiler");
        return;
    }
    let script = "./spawn sub > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first), "{first}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "first");
    w.write("sub/in.txt", "second");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "second");
}

#[test]
#[ignore = "removed in Z1"]
fn never_touched_paths_are_recorded_and_invalidate() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("never_touched_paths_are_recorded_and_invalidate") {
        return;
    }
    let w = Work::new("cold-paths");
    w.write("sub/in.txt", "first\n");
    w.write(
        "cold-paths.c",
        r#"#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

static const char absent[16384] __attribute__((aligned(16384))) = "absent.txt";
static const char sub[16384] __attribute__((aligned(16384))) = "sub";
static const char input[16384] __attribute__((aligned(16384))) = "in.txt";

int main(void) {
  pid_t child = fork();
  if (child < 0) return 1;
  if (child == 0) {
    int present = access(absent, F_OK) == 0;
    if (!present && errno != ENOENT) _exit(2);
    if (chdir(sub) != 0) _exit(3);
    int fd = open(input, O_RDONLY);
    if (fd < 0) _exit(4);
    if (write(STDOUT_FILENO, present ? "present\n" : "missing\n", 8) != 8) _exit(5);
    char buffer[256];
    ssize_t n;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0)
      if (write(STDOUT_FILENO, buffer, (size_t)n) != n) _exit(6);
    if (n < 0 || close(fd) != 0) _exit(7);
    _exit(0);
  }
  int status;
  if (waitpid(child, &status, 0) != child) return 8;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 9;
}
"#,
    );
    w.compile_c("cold-paths");
    let script = "./cold-paths > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    w.assert_recorded(script, &first);
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\nfirst\n"
    );

    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\nfirst\n"
    );

    w.write("sub/in.txt", "second\n");
    let (code, changed) = w.sh(script);
    assert_eq!(code, 0, "{changed}");
    w.assert_recorded(script, &changed);
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\nsecond\n"
    );

    w.write("absent.txt", "now present\n");
    let (code, appeared) = w.sh(script);
    assert_eq!(code, 0, "{appeared}");
    w.assert_recorded(script, &appeared);
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "present\nsecond\n"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_never_touched_stat_path_is_recorded_or_refused_without_a_proof() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_never_touched_stat_path_is_recorded_or_refused_without_a_proof") {
        return;
    }
    let w = Work::new("cold-stat");
    w.write(
        "cold-stat.c",
        r#"#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char absent[16384] __attribute__((aligned(16384))) = "absent.txt";

int main(void) {
  pid_t child = fork();
  if (child < 0) return 1;
  if (child == 0) {
    struct stat st;
    int present = stat(absent, &st) == 0;
    if (!present && errno != ENOENT) _exit(2);
    if (write(STDOUT_FILENO, present ? "present\n" : "missing\n", 8) != 8) _exit(3);
    _exit(0);
  }
  int status;
  if (waitpid(child, &status, 0) != child) return 4;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 5;
}
"#,
    );
    w.compile_c("cold-stat");
    let script = "./cold-stat > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(!skipped(&first), "{first}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\n"
    );

    if recorded(&first) {
        eprintln!("cold stat path on {}: recorded", std::env::consts::ARCH);
        let (code, second) = w.sh(script);
        assert_eq!(code, 0, "{second}");
        assert!(skipped(&second), "{second}");
        w.write("absent.txt", "now present\n");
        let (code, changed) = w.sh(script);
        assert_eq!(code, 0, "{changed}");
        w.assert_recorded(script, &changed);
        assert_eq!(
            fs::read_to_string(w.dir.join("out.txt")).unwrap(),
            "present\n"
        );
    } else {
        assert!(
            first.contains("the tracer could not read a syscall argument from user memory")
                && first.contains("stat64:entry")
                && first.contains("invalid address"),
            "{first}\n--- DTrace diagnostic ---\n{}",
            w.diagnose(script)
        );
        let (code, second) = w.sh(script);
        assert_eq!(code, 0, "{second}");
        assert!(!skipped(&second), "{second}");
        assert_eq!(
            fs::read_to_string(w.dir.join("out.txt")).unwrap(),
            "missing\n"
        );
    }
}

#[test]
#[ignore = "removed in Z1"]
fn never_touched_literal_paths_are_recorded_and_invalidate() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("never_touched_literal_paths_are_recorded_and_invalidate") {
        return;
    }
    let w = Work::new("cold-literal-paths");
    w.write("sub/in.txt", "first\n");
    w.write(
        "cold-literals.c",
        r#"#include <errno.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
  pid_t child = fork();
  if (child < 0) return 1;
  if (child == 0) {
    int present = access("absent-literal.txt", F_OK) == 0;
    if (!present && errno != ENOENT) _exit(2);
    if (chdir("sub") != 0) _exit(3);
    int fd = open("in.txt", O_RDONLY);
    if (fd < 0) _exit(4);
    if (write(STDOUT_FILENO, present ? "present\n" : "missing\n", 8) != 8) _exit(5);
    char buffer[256];
    ssize_t n;
    while ((n = read(fd, buffer, sizeof(buffer))) > 0)
      if (write(STDOUT_FILENO, buffer, (size_t)n) != n) _exit(6);
    if (n < 0 || close(fd) != 0) _exit(7);
    _exit(0);
  }
  int status;
  if (waitpid(child, &status, 0) != child) return 8;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 9;
}
"#,
    );
    // Keep literals off the instruction page on both 4 KiB and 16 KiB hosts.
    let cc = Command::new("cc")
        .args([
            "-Wl,-sectalign,__TEXT,__cstring,0x4000",
            "-o",
            "cold-literals",
            "cold-literals.c",
        ])
        .current_dir(&w.dir)
        .output()
        .expect("C compiler is required for the DTrace fixture");
    assert!(
        cc.status.success(),
        "compiling cold-literals.c failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let script = "./cold-literals > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first) && !skipped(&first), "{first}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\nfirst\n"
    );

    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");

    w.write("sub/in.txt", "second\n");
    let (code, changed) = w.sh(script);
    assert_eq!(code, 0, "{changed}");
    assert!(recorded(&changed) && !skipped(&changed), "{changed}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "missing\nsecond\n"
    );

    w.write("absent-literal.txt", "now present\n");
    let (code, appeared) = w.sh(script);
    assert_eq!(code, 0, "{appeared}");
    assert!(recorded(&appeared) && !skipped(&appeared), "{appeared}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "present\nsecond\n"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn readlink_with_overlapping_path_and_output_tracks_the_link() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("readlink_with_overlapping_path_and_output_tracks_the_link") {
        return;
    }
    let w = Work::new("readlink-overlap");
    w.write("target-first", "first\n");
    w.write("target-second", "second\n");
    std::os::unix::fs::symlink("target-first", w.dir.join("lnk")).unwrap();
    w.write(
        "readlink-overlap.c",
        r#"#include <unistd.h>

int main(void) {
  char buf[1024] = "lnk";
  ssize_t n = readlink(buf, buf, sizeof(buf) - 1);
  if (n < 0) return 1;
  if (write(STDOUT_FILENO, buf, (size_t)n) != n) return 2;
  return write(STDOUT_FILENO, "\n", 1) == 1 ? 0 : 3;
}
"#,
    );
    w.compile_c("readlink-overlap");
    let script = "./readlink-overlap > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first) && !skipped(&first), "{first}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "target-first\n"
    );

    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");

    fs::remove_file(w.dir.join("lnk")).unwrap();
    std::os::unix::fs::symlink("target-second", w.dir.join("lnk")).unwrap();
    let (code, retargeted) = w.sh(script);
    assert_eq!(code, 0, "{retargeted}");
    assert!(
        recorded(&retargeted) && !skipped(&retargeted),
        "{retargeted}"
    );
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "target-second\n"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_null_path_is_refused_by_the_call_accounting() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_null_path_is_refused_by_the_call_accounting") {
        return;
    }
    let w = Work::new("null-path");
    w.write(
        "null-path.c",
        r#"#include <errno.h>
#include <stddef.h>
#include <unistd.h>

int main(void) {
  errno = 0;
  int result = access(NULL, F_OK);
  if (result != -1 || errno != EFAULT) return 1;
  return write(STDOUT_FILENO, "EFAULT\n", 7) == 7 ? 0 : 2;
}
"#,
    );
    w.compile_c("null-path");
    let script = "./null-path > out.txt";
    for _ in 0..2 {
        let (code, stderr) = w.sh(script);
        assert_eq!(code, 0, "{stderr}");
        assert!(!recorded(&stderr) && !skipped(&stderr), "{stderr}");
        assert!(
            stderr.contains("it made 1 call(s) to access whose path the tracer did not report"),
            "{stderr}"
        );
        assert_eq!(
            fs::read_to_string(w.dir.join("out.txt")).unwrap(),
            "EFAULT\n"
        );
        let explanation = w
            .command(&[
                "explain", "--root", ".", "--key", "t", "--", "/bin/sh", "-c", script,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&explanation.stderr);
        assert!(stderr.contains("no proof yet"), "{stderr}");
    }
}

#[test]
#[ignore = "removed in Z1"]
fn never_touched_spawn_actions_are_recorded_and_invalidate() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("never_touched_spawn_actions_are_recorded_and_invalidate") {
        return;
    }
    let w = Work::new("cold-spawn-actions");
    w.write("in.txt", "first\n");
    w.write(
        "cold-spawn.c",
        r#"#include <fcntl.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

int main(void) {
  long page = sysconf(_SC_PAGESIZE);
  if (page <= 0) return 1;
  posix_spawn_file_actions_t actions[64];
  int selected = -1;
  for (int i = 0; i < 64; ++i) {
    if (posix_spawn_file_actions_init(&actions[i]) != 0) return 2;
    if (posix_spawn_file_actions_addopen(&actions[i], 0, "in.txt", O_RDONLY, 0) != 0) return 2;
    for (int j = 0; j < 7; ++j)
      if (posix_spawn_file_actions_addinherit_np(&actions[i], 1) != 0) return 2;
    uintptr_t start = (uintptr_t)actions[i];
    if (start / (uintptr_t)page != (start + 8328 - 1) / (uintptr_t)page) {
      selected = i;
      break;
    }
  }
  if (selected < 0) return 4;
  pid_t child = fork();
  if (child < 0) return 5;
  if (child == 0) {
    char *args[] = {"/bin/cat", 0};
    pid_t spawned;
    if (posix_spawn(&spawned, "/bin/cat", &actions[selected], 0, args, environ) != 0) _exit(6);
    int status;
    if (waitpid(spawned, &status, 0) != spawned) _exit(7);
    _exit(WIFEXITED(status) ? WEXITSTATUS(status) : 8);
  }
  int status;
  if (waitpid(child, &status, 0) != child) return 9;
  return WIFEXITED(status) ? WEXITSTATUS(status) : 10;
}
"#,
    );
    w.compile_c("cold-spawn");
    let script = "./cold-spawn > out.txt";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(recorded(&first) && !skipped(&first), "{first}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "first\n"
    );

    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "first\n"
    );

    w.write("in.txt", "second\n");
    let (code, changed) = w.sh(script);
    assert_eq!(code, 0, "{changed}");
    assert!(recorded(&changed) && !skipped(&changed), "{changed}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "second\n"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn an_invalid_user_pointer_refuses_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("an_invalid_user_pointer_refuses_recording") {
        return;
    }
    let w = Work::new("invalid-pointer");
    w.write(
        "invalid-pointer.c",
        r#"#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

int main(void) {
  int fd = open((const char *)(uintptr_t)8, O_RDONLY);
  if (fd >= 0) { close(fd); return 1; }
  if (errno != EFAULT) return 2;
  return write(STDOUT_FILENO, "EFAULT\n", 7) == 7 ? 0 : 3;
}
"#,
    );
    w.compile_c("invalid-pointer");
    let script = "./invalid-pointer > out.txt";
    for _ in 0..2 {
        let (code, stderr) = w.sh(script);
        assert_eq!(code, 0, "{stderr}");
        assert!(!recorded(&stderr) && !skipped(&stderr), "{stderr}");
        assert!(
            stderr.contains("the tracer could not read a syscall argument from user memory"),
            "{stderr}"
        );
        assert_eq!(
            fs::read_to_string(w.dir.join("out.txt")).unwrap(),
            "EFAULT\n"
        );
    }
    let (code, report) = w.diagnostic("raw", script);
    assert_eq!(code, 0, "{report}");
    let context = report
        .lines()
        .find(|line| line.contains("dtrace raw DFAULT") && line.contains("exec=invalid-pointer"))
        .unwrap_or_else(|| panic!("invalid pointer fault context missing:\n{report}"));
    assert!(
        context.contains("errno=14")
            && context.contains("address=0x8")
            && context.contains("saved=0x8"),
        "{context}"
    );
    eprintln!(
        "invalid pointer fault on {}: {context}",
        std::env::consts::ARCH
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_path_read_that_faults_leaves_nothing_for_the_next_call() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_path_read_that_faults_leaves_nothing_for_the_next_call") {
        return;
    }
    let w = Work::new("fault-then-null");
    w.write(
        "fault-then-null.c",
        r#"#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

int main(void) {
  errno = 0;
  if (open((const char *)(uintptr_t)8, O_RDONLY) >= 0 || errno != EFAULT) return 1;
  errno = 0;
  if (open(NULL, O_RDONLY) >= 0 || errno != EFAULT) return 2;
  return write(STDOUT_FILENO, "EFAULT\n", 7) == 7 ? 0 : 3;
}
"#,
    );
    w.compile_c("fault-then-null");
    let (code, report) = w.diagnostic("raw", "./fault-then-null > out.txt");
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "EFAULT\n"
    );
    let faults = report
        .lines()
        .filter(|line| line.starts_with("stoop: dtrace raw DFAULT"))
        .count();
    assert_eq!(faults, 1, "{report}");
}

#[test]
#[ignore = "removed in Z1"]
fn truncate_reports_the_whole_path_when_the_file_it_shrinks_holds_it() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("truncate_reports_the_whole_path_when_the_file_it_shrinks_holds_it") {
        return;
    }
    let w = Work::new("mapped-truncate");
    mapped_path_fixture(&w);
    let (code, report) = w.diagnostic("list", "./mapped-path truncate > out.txt");
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "zeroed\n"
    );
    let paths = wrote(&report);
    assert!(
        paths.iter().any(|path| path.ends_with("/mapped.bin")),
        "{report}"
    );
    assert!(
        !paths.iter().any(|path| path.ends_with("/mapped")),
        "{report}"
    );
    assert!(
        !report.contains("could not read a syscall argument"),
        "{report}"
    );
    assert!(
        report.contains("DTrace diagnostic verdict: no loss announced"),
        "{report}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_truncating_open_reports_its_path_when_the_file_it_empties_holds_it() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_truncating_open_reports_its_path_when_the_file_it_empties_holds_it") {
        return;
    }
    let w = Work::new("mapped-open-truncate");
    mapped_path_fixture(&w);
    let (code, report) = w.diagnostic("list", "./mapped-path open > out.txt");
    assert_eq!(code, 0, "{report}");
    assert_eq!(
        fs::read_to_string(w.dir.join("out.txt")).unwrap(),
        "emptied\n"
    );
    let paths = wrote(&report);
    assert!(
        paths.iter().any(|path| path.ends_with("/mapped.bin")),
        "{report}"
    );
    assert!(
        !paths.iter().any(|path| path.ends_with("/mapped")),
        "{report}"
    );
    assert!(
        !report.contains("could not read a syscall argument"),
        "{report}"
    );
    assert!(
        report.contains("DTrace diagnostic verdict: no loss announced"),
        "{report}"
    );
}

#[test]
fn default_overlay_records_without_dtrace_opt_in() {
    let w = Work::new("optout");
    let script = "cat in.txt > out.txt";
    let (status, first) = w.sh(script);
    assert_eq!(status, 0, "{first}");
    assert!(recorded(&first), "{first}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "in");
    let (status, second) = w.sh(script);
    assert_eq!(status, 0, "{second}");
    assert!(skipped(&second), "{second}");
}

#[test]
fn doctor_reports_the_overlay_probe() {
    let w = Work::new("doctor");
    let out = w.command(&["doctor"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(
        stdout.contains("stoop: overlay: available (probe content recorded)"),
        "{stdout}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_mkdir_that_fails_because_the_directory_exists_does_not_hide_its_contents() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("a_mkdir_that_fails_because_the_directory_exists_does_not_hide_its_contents") {
        return;
    }
    let w = Work::new("eexist");
    w.write("d/child.txt", "one");
    let script = "mkdir d 2>/dev/null; cat d/child.txt > out.txt";
    let (_, first) = w.sh(script);
    assert!(recorded(&first), "{first}");
    w.write("d/child.txt", "two");
    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(!skipped(&second), "{second}");
    assert_eq!(fs::read_to_string(w.dir.join("out.txt")).unwrap(), "two");
}

#[test]
#[ignore = "removed in Z1"]
fn listing_the_repository_root_stops_the_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("listing_the_repository_root_stops_the_recording") {
        return;
    }
    let w = Work::new("rootlist");
    let (_, first) = w.sh("for f in *; do echo $f; done > out.txt");
    assert!(!recorded(&first), "{first}");
    assert!(first.contains("repository root"), "{first}");
}

#[test]
#[ignore = "removed in Z1"]
fn input_inherited_on_standard_input_stops_the_recording() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    if skip("input_inherited_on_standard_input_stops_the_recording") {
        return;
    }
    let w = Work::new("stdin");
    let out = w
        .command(&[
            "run",
            "--root",
            ".",
            "--key",
            "t",
            "--",
            "/bin/sh",
            "-c",
            "cat in.txt > out.txt",
        ])
        .stdin(std::process::Stdio::piped())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!recorded(&stderr), "{stderr}");
    assert!(stderr.contains("standard input"), "{stderr}");
}

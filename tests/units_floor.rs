//! Unit observation floor at the hooked command's real entry path.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod support;
mod units_common;

use std::fs::{self, File};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::process::{Command, Output, Stdio};
use units_common::*;

const SPLIT: (&str, &str) = ("STOOP_SPLIT", "1");
const ACTION: [(&str, &str); 3] = [SPLIT, ("T_EXEC", "./action"), ("T_EXEC_AT", "tests/a.t")];

fn suite() -> Suite {
    let s = Suite::new();
    let original = include_str!("fixtures/hook/t");
    let needle = "\tnote \"ran=$1\"\n";
    assert_eq!(original.matches(needle).count(), 1);
    let runner = original.replace(
        needle,
        concat!(
            "\tnote \"ran=$1\"\n",
            "\tif [ \"${T_STDIN:-}\" = 1 ]; then\n",
            "\t\tIFS= read -r input || :\n",
            "\t\tif [ \"$input\" = fail ]; then STATUS=1; fi\n",
            "\tfi\n",
            "\tif [ \"$TESTS\" = 1 ] && [ \"${T_EXEC_AT:-}\" = \"$1\" ]; then\n",
            "\t\t\"$T_EXEC\" || STATUS=1\n",
            "\tfi\n",
        ),
    );
    s.executable("t", &runner);
    s
}

fn ok(out: &Output) {
    assert_eq!(code(out), 0, "{}", text(&out.stderr));
}

fn command(s: &Suite, env: &[(&str, &str)], explain: bool) -> Command {
    let mut cmd = s.stoop(&s.root);
    cmd.arg(if explain { "explain" } else { "run" })
        .arg("--root")
        .arg(&s.root)
        .args(["--", "./t", HOOK]);
    for (name, value) in env {
        cmd.env(name, value);
    }
    cmd
}

fn launch(s: &Suite, env: &[(&str, &str)], stdin: Stdio, stdout: Stdio, explain: bool) -> Output {
    let mut cmd = command(s, env, explain);
    cmd.stdin(stdin).stdout(stdout).stderr(Stdio::piped());
    spawning(|| cmd.output()).unwrap()
}

fn pipe() -> (File, File) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // Each returned descriptor has a single owner.
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
}

fn cold(s: &Suite, env: &[(&str, &str)]) {
    ok(&s.hook(env));
    s.clear_log();
}

fn edit_a(s: &Suite) {
    s.write("tests/a.t", "src/shared.src\n\n");
}
fn launched(s: &Suite) -> Vec<String> {
    s.launches().iter().map(|l| l.args.join(" ")).collect()
}
fn version_count(s: &Suite, unit: &str) -> usize {
    s.bundle()
        .and_then(|b| b["units"][unit].as_array().map(Vec::len))
        .unwrap_or(0)
}
fn action(s: &Suite, body: &str) {
    s.executable("action", &format!("#!/usr/bin/python3\n{body}\n"));
}
fn unit_refused(s: &Suite, reason: &str, env: &[(&str, &str)]) {
    let out = s.hook(env);
    ok(&out);
    let err = text(&out.stderr);
    assert!(err.contains("stoop: not recorded for tests/a.t:"), "{err}");
    assert!(err.contains(reason), "{err}");
    assert_eq!(version_count(s, "tests/a.t"), 0, "{err}");
}

#[test]
fn a_changed_run_with_a_file_on_standard_input_takes_the_full_command() {
    let s = suite();
    let env = [SPLIT, ("T_STDIN", "1")];
    cold(&s, &env);
    edit_a(&s);
    let input = s.outside.join("input");
    fs::write(&input, "ok\nfail\n").unwrap();
    let mut direct = Command::new(s.root.join("t"));
    direct
        .current_dir(&s.root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LOG", &s.log)
        .env("T_STDIN", "1")
        .stdin(File::open(&input).unwrap());
    let direct = spawning(|| direct.output()).unwrap();
    assert_eq!(code(&direct), 1);
    s.clear_log();
    let out = launch(
        &s,
        &env,
        File::open(&input).unwrap().into(),
        Stdio::piped(),
        false,
    );
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert_eq!(launched(&s), [""]);
}

#[test]
fn an_attribution_pass_with_an_open_pipe_on_standard_input_runs_the_full_command() {
    let s = suite();
    cold(&s, &[]);
    edit_a(&s);
    let (reader, _writer) = pipe();
    let out = launch(&s, &[], reader.into(), Stdio::piped(), false);
    ok(&out);
    assert_eq!(launched(&s), [""], "{}", text(&out.stderr));
}

#[test]
fn an_exhausted_pipe_on_standard_input_keeps_the_pass() {
    let s = suite();
    cold(&s, &[]);
    edit_a(&s);
    let (reader, writer) = pipe();
    drop(writer);
    let out = launch(&s, &[], reader.into(), Stdio::piped(), false);
    ok(&out);
    assert_eq!(
        launched(&s),
        ["tests/a.t", "tests/b.t", "tests/c.t"],
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_buffered_pipe_with_no_writer_keeps_the_full_command() {
    use std::io::Write;
    let s = suite();
    cold(&s, &[]);
    edit_a(&s);
    let (reader, mut writer) = pipe();
    writer.write_all(b"buffered").unwrap();
    drop(writer);
    let out = launch(&s, &[], reader.into(), Stdio::piped(), false);
    ok(&out);
    assert_eq!(launched(&s), [""], "{}", text(&out.stderr));
}

#[test]
fn a_readable_inherited_descriptor_above_stderr_keeps_the_full_command() {
    use std::os::unix::process::CommandExt;
    let s = suite();
    cold(&s, &[SPLIT]);
    edit_a(&s);
    let input = s.outside.join("fd-input");
    fs::write(&input, "data\n").unwrap();
    let file = File::open(input).unwrap();
    let source = file.as_raw_fd();
    let mut cmd = command(&s, &[SPLIT], false);
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(source, 73) < 0 || libc::fcntl(73, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = spawning(|| cmd.output()).unwrap();
    ok(&out);
    assert_eq!(launched(&s), [""], "{}", text(&out.stderr));
}

#[test]
fn a_cloexec_pipe_above_stderr_does_not_refuse_the_subset() {
    use std::os::unix::process::CommandExt;
    let s = suite();
    cold(&s, &[SPLIT]);
    edit_a(&s);
    let (reader, _writer) = pipe();
    let source = reader.as_raw_fd();
    let mut cmd = command(&s, &[SPLIT], false);
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(source, 73) < 0 || libc::fcntl(73, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = spawning(|| cmd.output()).unwrap();
    ok(&out);
    assert_eq!(launched(&s), ["tests/a.t"], "{}", text(&out.stderr));
}

#[test]
fn explain_names_the_inherited_descriptor() {
    let s = suite();
    cold(&s, &[SPLIT]);
    edit_a(&s);
    let input = s.outside.join("input");
    fs::write(&input, "ok\n").unwrap();
    let out = launch(
        &s,
        &[SPLIT],
        File::open(&input).unwrap().into(),
        Stdio::piped(),
        true,
    );
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    let err = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(
        err.contains("standard input is a file, which a trace cannot see"),
        "{err}"
    );
}

#[test]
fn standard_output_to_a_repository_file_keeps_the_pass() {
    let s = suite();
    cold(&s, &[]);
    edit_a(&s);
    let out = launch(
        &s,
        &[],
        Stdio::null(),
        File::create(s.path("stdout.log")).unwrap().into(),
        false,
    );
    ok(&out);
    assert_eq!(
        launched(&s),
        ["tests/a.t", "tests/b.t", "tests/c.t"],
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_readable_socket_on_standard_output_keeps_the_pass() {
    let s = suite();
    cold(&s, &[]);
    edit_a(&s);
    let (socket, _peer) = UnixStream::pair().unwrap();
    let socket = unsafe { File::from_raw_fd(socket.into_raw_fd()) };
    let out = launch(&s, &[], Stdio::null(), socket.into(), false);
    ok(&out);
    assert_eq!(
        launched(&s),
        ["tests/a.t", "tests/b.t", "tests/c.t"],
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_unit_that_sends_a_datagram_to_a_local_port_keeps_no_proof() {
    let s = suite();
    action(&s, "import socket\ns=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.sendto(b'x', ('127.0.0.1', 9))");
    unit_refused(&s, "it sent a datagram to 127.0.0.1:9", &ACTION);
}

#[test]
fn a_unit_that_binds_a_socket_keeps_no_proof() {
    let s = suite();
    action(
        &s,
        "import socket\ns=socket.socket()\ns.bind(('127.0.0.1', 0))",
    );
    unit_refused(&s, "it bound a socket to 127.0.0.1:0", &ACTION);
}

#[test]
fn a_unit_that_reads_a_named_pipe_in_the_repository_keeps_no_proof() {
    let s = suite();
    let fifo = s.path("tests/in.fifo");
    let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    action(
        &s,
        "import os\nfd=os.open('tests/in.fifo', os.O_RDWR | os.O_NONBLOCK)\nos.close(fd)",
    );
    unit_refused(&s, "it read the named pipe tests/in.fifo", &ACTION);
}

#[test]
fn a_unit_that_opens_keyed_ipc_keeps_no_proof() {
    let s = suite();
    action(
        &s,
        concat!(
            "import ctypes, os\n",
            "c=ctypes.CDLL(None, use_errno=True)\n",
            "key=0x53000000 | (os.getpid() & 0xffffff)\n",
            "ident=c.shmget(key, 1, 0o1600)\n",
            "if ident >= 0: c.shmctl(ident, 0, None)\n",
            "name=('/stoop-floor-%d' % os.getpid()).encode()\n",
            "mq=c.mq_open(name, os.O_CREAT | os.O_RDWR, 0o600, None)\n",
            "if mq >= 0: c.mq_close(mq); c.mq_unlink(name)"
        ),
    );
    unit_refused(&s, "it opened System V IPC", &ACTION);
}

#[test]
fn a_unit_using_a_socket_pair_keeps_its_proof() {
    let s = suite();
    action(&s, "import socket\na,b=socket.socketpair(type=socket.SOCK_DGRAM)\na.send(b'x')\nassert b.recv(1) == b'x'");
    let out = s.hook(&ACTION);
    ok(&out);
    assert!(
        !text(&out.stderr).contains("not recorded for tests/a.t"),
        "{}",
        text(&out.stderr)
    );
    assert!(version_count(&s, "tests/a.t") > 0);
}

#[test]
fn a_unit_that_connects_to_a_local_port_keeps_no_proof() {
    let s = suite();
    action(
        &s,
        "import socket\ns=socket.socket()\ns.connect_ex(('127.0.0.1', 9))",
    );
    unit_refused(&s, "connect to 127.0.0.1:9", &ACTION);
}

#[test]
fn a_whole_command_that_sends_a_datagram_is_still_recorded() {
    let s = suite();
    action(&s, "import socket\ns=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.sendto(b'x', ('127.0.0.1', 9))");
    let out = s.run(&s.root, &[], &["./action"], &[]);
    ok(&out);
    assert!(!s.proofs().is_empty(), "{}", text(&out.stderr));
}

#[test]
fn a_subset_unit_reading_a_skipped_units_output_disables_the_suite() {
    let s = suite();
    let env = [SPLIT, ("T_WRITE_EACH", "1")];
    cold(&s, &env);
    assert!(version_count(&s, "tests/b.t") > 0);
    s.write("tests/a.t", "src/shared.src\ntests/b.out\n");
    let out = s.hook(&env);
    let state = s.bundle().unwrap()["state"].clone();
    assert_eq!(state["status"], "disabled", "{}", text(&out.stderr));
    assert_eq!(state["code"], "read_output", "{state}");
    assert!(text(&out.stderr).contains("tests/a.t read tests/b.out, which tests/b.t writes"));
}

#[test]
fn a_completion_unit_reading_another_units_output_disables_the_suite() {
    let s = suite();
    let env = [SPLIT, ("T_WRITE_EACH", "1")];
    cold(&s, &env);
    s.write("tests/a.t", "src/shared.src\ntests/b.out\n");
    let out = s.hook(&[SPLIT, ("T_WRITE_EACH", "1"), ("STOOP_FULL", "1")]);
    ok(&out);
    let state = s.bundle().unwrap()["state"].clone();
    assert_eq!(state["status"], "disabled", "{}", text(&out.stderr));
    assert_eq!(state["code"], "read_output", "{state}");
    assert!(text(&out.stderr).contains("tests/a.t read tests/b.out, which tests/b.t writes"));
}

#[test]
fn a_grouped_launch_reading_a_members_output_is_not_a_breach() {
    let s = suite();
    let gate = s.outside.join("group-output-gate");
    let runner = fs::read_to_string(s.path("t")).unwrap();
    let original = "\tif [ \"${T_WRITE_EACH:-}\" = 1 ]; then\n";
    assert_eq!(runner.matches(original).count(), 1);
    let runner = runner.replace(
        original,
        "\tif [ \"${T_WRITE_EACH:-}\" = 1 ] && { [ \"$COUNT\" -lt 2 ] || [ ! -e \"$FLOOR_GROUP_NO_OUTPUT\" ]; }; then\n",
    );
    s.executable("t", &runner);
    let env = [
        SPLIT,
        ("T_WRITE_EACH", "1"),
        ("T_GROUP_READ", "tests/b.out"),
        ("STOOP_SPLIT_GROUP", "1"),
        ("FLOOR_GROUP_NO_OUTPUT", gate.to_str().unwrap()),
    ];
    cold(&s, &env);
    fs::write(&gate, "on").unwrap();
    s.write("tests/a.t", "src/shared.src\n\n");
    s.write("tests/b.t", "src/shared.src\n\n");
    let out = s.hook(&env);
    ok(&out);
    assert!(
        launched(&s)
            .iter()
            .any(|args| args.contains("tests/a.t") && args.contains("tests/b.t")),
        "{:?}\n{}",
        launched(&s),
        text(&out.stderr)
    );
    let bundle = s.bundle().unwrap();
    assert_eq!(bundle["state"]["status"], "ready", "{}", text(&out.stderr));
    let table = bundle["table"].as_array().unwrap();
    let grouped = bundle["units"]["tests/a.t"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|version| version["exact"] == false)
        .any(|version| {
            let mut index = 0usize;
            version["inputs"].as_array().unwrap().iter().any(|delta| {
                index += delta.as_u64().unwrap() as usize;
                table[index]["path"] == "tests/b.out"
            })
        });
    assert!(
        grouped,
        "the grouped proof must retain the member's output as an input: {bundle}"
    );
}

#[test]
fn a_unit_launch_whose_tracer_wait_fails_runs_once_and_keeps_no_proof() {
    let s = suite();
    let source = s.outside.join("wait.c");
    let lib = s.outside.join("wait.so");
    let gate = s.outside.join("gate");
    fs::write(&source, r#"
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
pid_t waitpid(pid_t pid, int *status, int options) {
    static pid_t (*real_waitpid)(pid_t, int *, int);
    static int injected;
    if (!real_waitpid) real_waitpid = dlsym(RTLD_NEXT, "waitpid");
    const char *gate = getenv("WAIT_GATE"), *log = getenv("LOG");
    char exe[4096]; struct stat st;
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe)-1);
    if (n > 0) exe[n] = 0;
    if (pid == -1 && !injected && n > 6 && strcmp(exe+n-6, "/stoop") == 0 && gate && access(gate, F_OK) == 0 && log && stat(log, &st) == 0 && st.st_size > 0) {
        injected = 1; errno = EIO; return -1;
    }
    return real_waitpid(pid, status, options);
}
"#).unwrap();
    let cc = spawning(|| {
        Command::new("cc")
            .args(["-shared", "-fPIC", "-o"])
            .arg(&lib)
            .arg(&source)
            .arg("-ldl")
            .output()
    })
    .unwrap();
    assert!(cc.status.success(), "{}", text(&cc.stderr));
    let lib = lib.to_str().unwrap();
    let gate_str = gate.to_str().unwrap();
    let env = [SPLIT, ("LD_PRELOAD", lib), ("WAIT_GATE", gate_str)];
    cold(&s, &env);
    let before = version_count(&s, "tests/a.t");
    edit_a(&s);
    fs::write(&gate, "on").unwrap();
    let out = s.hook(&env);
    let launches = launched(&s);
    assert_eq!(
        launches
            .iter()
            .filter(|x| x.as_str() == "tests/a.t")
            .count(),
        1,
        "{launches:?}\n{}",
        text(&out.stderr)
    );
    assert!(text(&out.stderr).contains("wait"), "{}", text(&out.stderr));
    assert_eq!(
        version_count(&s, "tests/a.t"),
        before,
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn unit_launches_inherit_only_the_invocation_descriptors() {
    let s = suite();
    let log = s.outside.join("fds");
    action(
        &s,
        concat!(
            "import os\n",
            "items=[]\n",
            "for fd in os.listdir('/proc/self/fd'):\n",
            " if int(fd) < 3: continue\n",
            " try: target=os.readlink('/proc/self/fd/'+fd)\n",
            " except FileNotFoundError: continue\n",
            " items.append(fd+' '+target)\n",
            "open(os.environ['FLOOR_FD_LOG'], 'w').write('\\n'.join(items))"
        ),
    );
    let log = log.to_str().unwrap();
    let env = [ACTION[0], ACTION[1], ACTION[2], ("FLOOR_FD_LOG", log)];
    let out = s.hook(&env);
    ok(&out);
    let fds = fs::read_to_string(log).unwrap();
    assert!(
        !fds.contains("/.stoop/") && !fds.contains("pipe:[") && !fds.contains("socket:["),
        "{fds}"
    );
}

#[test]
fn a_named_pipe_under_an_ignored_path_keeps_the_proof() {
    let s = suite();
    let fifo = s.fifo();
    action(
        &s,
        "import os\nfd=os.open(os.environ['FLOOR_FIFO'], os.O_RDWR | os.O_NONBLOCK)\nos.close(fd)",
    );
    let fifo = fifo.to_str().unwrap();
    let env = [ACTION[0], ACTION[1], ACTION[2], ("FLOOR_FIFO", fifo)];
    let out = s.hook(&env);
    ok(&out);
    assert!(
        !text(&out.stderr).contains("not recorded for tests/a.t"),
        "{}",
        text(&out.stderr)
    );
    assert!(version_count(&s, "tests/a.t") > 0);
}

#[test]
fn an_outside_lookup_that_appeared_then_disappeared_keeps_no_unit_proof() {
    let s = suite();
    let shadow = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("stoop-floor-appeared-{}", std::process::id()));
    fs::create_dir_all(shadow.join("real")).unwrap();
    let shadow = fs::canonicalize(shadow).unwrap();
    assert!(
        !["/tmp", "/var/tmp", "/run", "/proc", "/sys", "/dev"]
            .iter()
            .any(|prefix| shadow.starts_with(prefix)),
        "fixture is ignored: {}",
        shadow.display()
    );
    std::os::unix::fs::symlink("real", shadow.join("alias")).unwrap();
    let candidate = shadow.join("alias/new-parent/file");
    let first = s.outside.join("first");
    let created = s.outside.join("created");
    let second = s.outside.join("second");
    let removed = s.outside.join("removed");
    action(
        &s,
        r#"import os, time
def wait(path):
 for _ in range(1000):
  if os.path.exists(path): return
  time.sleep(.01)
 raise RuntimeError('timed out waiting for ' + path)
path=os.environ['FLOOR_CANDIDATE']
assert not os.path.exists(path)
open(os.environ['FLOOR_FIRST'], 'w').close()
wait(os.environ['FLOOR_CREATED'])
assert os.path.exists(path)
open(os.environ['FLOOR_SECOND'], 'w').close()
wait(os.environ['FLOOR_REMOVED'])
"#,
    );
    let wait_first = first.clone();
    let wait_second = second.clone();
    let worker_candidate = candidate.clone();
    let signal_created = created.clone();
    let signal_removed = removed.clone();
    let worker = std::thread::spawn(move || {
        let wait = |path: &std::path::Path| {
            for _ in 0..1000 {
                if path.exists() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("timed out waiting for {}", path.display());
        };
        wait(&wait_first);
        fs::create_dir_all(worker_candidate.parent().unwrap()).unwrap();
        fs::write(&worker_candidate, "appeared").unwrap();
        fs::write(signal_created, "").unwrap();
        wait(&wait_second);
        fs::remove_file(worker_candidate).unwrap();
        fs::write(signal_removed, "").unwrap();
    });
    let env = [
        ACTION[0],
        ACTION[1],
        ACTION[2],
        ("FLOOR_CANDIDATE", candidate.to_str().unwrap()),
        ("FLOOR_FIRST", first.to_str().unwrap()),
        ("FLOOR_CREATED", created.to_str().unwrap()),
        ("FLOOR_SECOND", second.to_str().unwrap()),
        ("FLOOR_REMOVED", removed.to_str().unwrap()),
    ];
    let out = s.hook(&env);
    worker.join().unwrap();
    let _ = fs::remove_dir_all(shadow);
    ok(&out);
    let err = text(&out.stderr);
    assert_eq!(version_count(&s, "tests/a.t"), 0, "{err}");
    assert!(err.contains("appeared while the unit ran"), "{err}");
}

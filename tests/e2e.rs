//! End to end: the real binary, real processes, a real tree.
//! Tracing needs Linux, so these only run there.
#![cfg(target_os = "linux")]

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use support::ClearStoopEnv;

struct Ws {
    root: PathBuf,
    tracer: bool,
}

impl Ws {
    fn new(name: &str) -> Ws {
        let root = std::env::temp_dir().join(format!("stoop-e2e-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("in.txt"), "one").unwrap();
        Ws {
            root,
            tracer: support::tracer_pinned(),
        }
    }

    fn write(&self, rel: &str, body: &str) {
        let p = self.root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    /// Run `stoop <args>` in the workspace. Returns (exit code, stderr).
    fn stoop(&self, args: &[&str]) -> (i32, String) {
        let mut command = support::stoop();
        let (subcommand, args) = args.split_first().expect("stoop needs a subcommand");
        command.arg(subcommand);
        support::add_tracer(&mut command, self.tracer);
        let out = command
            .args(args)
            .current_dir(&self.root)
            .env(
                "STOOP_STORE",
                self.root.join("..").join(format!(
                    "{}-store",
                    self.root.file_name().unwrap().to_string_lossy()
                )),
            )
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
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn sh(&self, script: &str) -> (i32, String) {
        self.stoop(&["run", "--root", ".", "--key", "t", "--", "sh", "-c", script])
    }
}

fn skipped(s: &str) -> bool {
    s.contains("stoop: skip")
}

#[test]
fn option_miss_also_reports_all_changed_files() {
    let w = Ws::new("mixed-options-and-files");
    let script = "cat in.txt > out.txt";
    let first = env_case_script(&w, "GITHUB_CONTEXT_FIXTURE", "fixture", &[], "run", script);
    assert!(first.contains("stoop: recorded "), "{first}");
    fs::remove_file(w.root.join("in.txt")).unwrap();
    fs::remove_file(w.root.join("out.txt")).unwrap();
    let output = env_case_script(
        &w,
        "GITHUB_CONTEXT_FIXTURE",
        "fixture",
        &["--allow-network"],
        "explain",
        script,
    );
    assert_eq!(
        output.contains("options changed"),
        support::observer() != support::Observer::Overlay,
        "{output}"
    );
    assert!(
        output.contains("input in.txt") && output.contains("output out.txt"),
        "{output}"
    );
}

#[test]
fn a_missing_command_still_exits_127_with_the_same_output() {
    let w = Ws::new("missing-command");
    let out = support::stoop()
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "legacy-missing",
            "--",
            "/nonexistent/stoop-exec-probe",
        ])
        .current_dir(&w.root)
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &w.root)
        .env("STOOP_STORE", w.root.join("store"))
        .env("STOOP_LEARN_VOLATILE", "0")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(127));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("stoop: run legacy-missing: no proof yet\n"),
        "{stderr}"
    );
    if support::observer() == support::Observer::Overlay {
        assert!(stderr.contains("running without a proof"), "{stderr}");
        assert!(
            stderr.contains("cannot run /nonexistent/stoop-exec-probe"),
            "{stderr}"
        );
    } else {
        assert_eq!(stderr, "stoop: run legacy-missing: no proof yet\n");
    }
}

#[test]
fn shell_steps_in_different_working_directories_do_not_share_proofs() {
    let w = Ws::new("shell-cwd");
    git(&w.root, &["init", "-q"]);
    w.write("a/input", "same");
    w.write("b/input", "same");
    let script = w.root.join("script.sh");
    fs::write(&script, "cat input >/dev/null\n").unwrap();
    git(&w.root, &["add", "--", "a/input", "b/input", "script.sh"]);
    let run = |directory: &str| {
        let output = support::stoop()
            .args(["sh", script.to_str().unwrap()])
            .current_dir(w.root.join(directory))
            .env("GITHUB_WORKFLOW", "fixture")
            .env("GITHUB_JOB", "same-job")
            .env("STOOP_STORE", w.root.join(".stoop"))
            .env_remove("GITHUB_ACTIONS")
            .env_remove("RUNNER_TEMP")
            .env_remove("STOOP_SYNC")
            .env_remove("STOOP_SYNC_WRITE")
            .env_remove("STOOP_FULL")
            .env_remove("STOOP_OFF")
            .env_remove("STOOP_ENV_SALT")
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let first = run("a");
    assert!(first.contains("stoop: recorded "), "{first}");
    let second = run("b");
    assert!(
        second.contains("stoop: recorded ") && !skipped(&second),
        "{second}"
    );
    assert!(skipped(&run("a")));
    assert!(skipped(&run("b")));
    fs::remove_dir_all(&w.root).unwrap();
}

#[test]
fn shell_startup_options_invalidate_an_unmentioned_environment_change() {
    let w = Ws::new("shell-startup-env");
    let script = w.root.join("script.sh");
    fs::write(&script, "printf '%s\\n' \"$MISSING_BY_DESIGN\"\n").unwrap();
    let run = |shellopts: Option<&str>| {
        let mut command = support::stoop();
        command
            .args(["sh", script.to_str().unwrap()])
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("shell-store"))
            .env("STOOP_LEARN_VOLATILE", "0");
        if let Some(value) = shellopts {
            command.env("SHELLOPTS", value);
        }
        command.output().unwrap()
    };
    let first = run(None);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stderr).contains("stoop: recorded "));
    let changed = run(Some("nounset"));
    let stderr = String::from_utf8_lossy(&changed.stderr);
    assert!(!changed.status.success() && !skipped(&stderr), "{stderr}");
    assert!(stderr.contains("env `SHELLOPTS` changed"), "{stderr}");
}

#[test]
fn unchanged_inputs_skip_and_a_changed_input_runs() {
    let w = Ws::new("basic");
    let (c, e) = w.sh("cat in.txt > /dev/null");
    assert_eq!(c, 0, "{e}");
    assert!(e.contains("stoop: recorded "), "{e}");
    let (c, e) = w.sh("cat in.txt > /dev/null");
    assert_eq!(c, 0);
    assert!(skipped(&e), "second run should skip: {e}");
    w.write("in.txt", "two");
    let (_, e) = w.sh("cat in.txt > /dev/null");
    assert!(!skipped(&e) && e.contains("in.txt changed"), "{e}");
}

#[cfg(target_arch = "x86_64")]
#[test]
#[ignore = "removed in Z1"]
fn compat_openat2_syscall_is_not_recorded_as_native() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-compat");
    let script = "python3 -c 'import ctypes,mmap; m=mmap.mmap(-1,4096,prot=7); m.write(bytes.fromhex(\"53b8b501000031db31c931d231f6cd805bc3\")); p=ctypes.addressof(ctypes.c_char.from_buffer(m)); ctypes.CFUNCTYPE(ctypes.c_long)(p)()'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("foreign syscall ABI"),
        "{output}"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn x32_syscalls_are_denied_without_hiding_file_access() {
    let w = Ws::new("x32-denied");
    let script = "python3 -c 'import ctypes; c=ctypes.CDLL(None,use_errno=True); r=c.syscall(0x40000000|39); assert r == -1 and ctypes.get_errno() == 38, (r,ctypes.get_errno())'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
}

#[test]
#[ignore = "removed in Z1"]
fn userfaultfd_syscall_is_denied() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("userfaultfd-denied");
    let script = "python3 -c 'import ctypes,platform; c=ctypes.CDLL(None,use_errno=True); n=282 if platform.machine()==\"aarch64\" else 323; r=c.syscall(n,0); assert r == -1 and ctypes.get_errno() == 38, (r,ctypes.get_errno())'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
}

#[test]
#[ignore = "removed in Z1"]
fn userfaultfd_device_open_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("userfaultfd-device");
    let script = "python3 -c 'import os\ntry: fd=os.open(\"/dev/userfaultfd\",os.O_RDWR)\nexcept OSError: pass\nelse: os.close(fd)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("/dev/userfaultfd"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn userfaultfd_ioctls_are_not_recorded_even_on_an_unknown_descriptor() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("userfaultfd-ioctl");
    let (code, output) = w.sh("python3 -c 'import ctypes; ctypes.CDLL(None).ioctl(-1,0xaa00,0)'");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("userfaultfd ioctl"),
        "{output}"
    );
    let (code, output) = w.sh("python3 -c 'import ctypes; ctypes.CDLL(None).ioctl(-1,0x1234,0)'");
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
}

#[test]
#[ignore = "removed in Z1"]
fn clone_untraced_is_never_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("clone-untraced");
    let script = "python3 -c 'import ctypes,os,platform; n=220 if platform.machine()==\"aarch64\" else 56; p=ctypes.CDLL(None,use_errno=True).syscall(n,0x800000|17,0,0,0,0); assert p>=0,ctypes.get_errno(); os._exit(0) if p==0 else os.waitpid(p,0)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("untraced child"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn attempts_to_write_process_memory_are_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("process-memory-write");
    let (code, output) =
        w.sh("python3 -c 'import ctypes; ctypes.CDLL(None).process_vm_writev(-1,None,0,None,0,0)'");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("another process's memory"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn opening_a_proc_memory_file_for_writing_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("proc-memory-write");
    let (code, output) =
        w.sh("python3 -c 'import os; fd=os.open(\"/proc/self/mem\",os.O_WRONLY); os.close(fd)'");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("process memory file"),
        "{output}"
    );
}

#[test]
fn openat2_reads_are_recorded_and_changed_inputs_run_again() {
    let w = Ws::new("openat2-input");
    let script = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(0,0,0); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"in.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.read(f,100); os.close(f)'";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    let (code, second) = w.sh(script);
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
    w.write("in.txt", "changed");
    let (code, changed) = w.sh(script);
    assert_eq!(code, 0, "{changed}");
    assert!(
        !skipped(&changed) && changed.contains("in.txt changed"),
        "{changed}"
    );
}

#[test]
fn openat2_beneath_tracks_directory_type_and_file_contents() {
    let w = Ws::new("openat2-beneath");
    w.write("sub/in.txt", "identical");
    w.write("other/in.txt", "identical");
    let script = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(0,0,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"sub/in.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.read(f,100); os.close(f)'";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    assert!(skipped(&w.sh(script).1));
    w.write("sub/in.txt", "changed");
    let (_, changed) = w.sh(script);
    assert!(
        !skipped(&changed) && changed.contains("in.txt changed"),
        "{changed}"
    );
    w.write("sub/in.txt", "identical");
    let (_, restored) = w.sh(script);
    assert!(skipped(&restored), "{restored}");
    fs::remove_dir_all(w.root.join("sub")).unwrap();
    std::os::unix::fs::symlink(w.root.join("other"), w.root.join("sub")).unwrap();
    let (_, replaced) = w.sh(script);
    assert!(
        !skipped(&replaced) && replaced.contains("sub changed"),
        "{replaced}"
    );
}

#[test]
fn openat2_missing_intermediate_is_a_nofollow_input() {
    for (name, flags, target) in [
        ("beneath", 8, "/stoop-openat2-no-such-target"),
        ("no-symlinks", 4, "nonexistent"),
    ] {
        let w = Ws::new(&format!("openat2-missing-{name}"));
        w.write("d/keep", "one");
        let script = format!("python3 -c 'import ctypes,errno,sys; h=(ctypes.c_ulonglong*3)(0,0,{flags}); c=ctypes.CDLL(None,use_errno=True); f=c.syscall(437,-100,b\"d/sub/in.txt\",ctypes.byref(h),24); sys.exit(0 if f<0 and ctypes.get_errno()==errno.ENOENT else 1)'");
        let (code, first) = w.sh(&script);
        assert_eq!(code, 0, "{first}");
        assert!(first.contains("stoop: recorded"), "{first}");
        assert!(skipped(&w.sh(&script).1));
        std::os::unix::fs::symlink(target, w.root.join("d/sub")).unwrap();
        let (code, changed) = w.sh(&script);
        assert_eq!(code, 1, "{changed}");
        assert!(
            !skipped(&changed) && changed.contains("d/sub appeared"),
            "{changed}"
        );
    }
}

#[test]
fn openat2_can_create_a_missing_final_component() {
    let w = Ws::new("openat2-create");
    let script = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"new.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.write(f,b\"created\"); os.close(f)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
    assert_eq!(fs::read(w.root.join("new.txt")).unwrap(), b"created");
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_nonexclusive_creation_is_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-nonexclusive-create");
    let script = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(os.O_WRONLY|os.O_CREAT,0o644,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"new.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("without O_EXCL"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_refuses_a_shared_path_mapping() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-shared-path");
    let script = "python3 -c 'import ctypes,mmap,os; m=mmap.mmap(-1,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE); m[:7]=b\"in.txt\\0\"; p=(ctypes.c_char*7).from_buffer(m); h=(ctypes.c_ulonglong*3)(0,0,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,ctypes.c_void_p(ctypes.addressof(p)),ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("shared path memory"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_refuses_shared_filesystem_or_descriptor_tables() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    for (name, flags) in [("fs", 0x200), ("files", 0x400)] {
        let w = Ws::new(&format!("openat2-shared-{name}"));
        w.write(
            "share.py",
            &format!(
                r#"import ctypes, os, platform, signal
c = ctypes.CDLL(None, use_errno=True)
read, write = os.pipe()
nr = 220 if platform.machine() == "aarch64" else 56
child = c.syscall(nr, {flags} | signal.SIGCHLD, 0, 0, 0, 0)
assert child >= 0, ctypes.get_errno()
if child == 0:
    os.read(read, 1)
    os._exit(0)
h = (ctypes.c_ulonglong * 3)(0, 0, 8)
fd = c.syscall(437, -100, b"in.txt", ctypes.byref(h), 24)
assert fd >= 0, ctypes.get_errno()
os.close(fd)
os.write(write, b"x")
os.waitpid(child, 0)
"#
            ),
        );
        let (code, output) = w.sh("python3 share.py");
        assert_eq!(code, 0, "{output}");
        assert!(
            output.contains("not recorded")
                && output.contains("shared file descriptor table or filesystem context"),
            "{output}"
        );
    }
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_refuses_shared_filesystem_after_child_exec() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-shared-fs-exec");
    w.write(
        "probe.py",
        r#"import ctypes, os
h = (ctypes.c_ulonglong * 3)(0, 0, 8)
fd = ctypes.CDLL(None, use_errno=True).syscall(437, -100, b"in.txt", ctypes.byref(h), 24)
assert fd >= 0, ctypes.get_errno()
os.read(fd, 100)
os.close(fd)
"#,
    );
    w.write(
        "parent.py",
        r#"import ctypes, os, platform, signal
c = ctypes.CDLL(None, use_errno=True)
nr = 220 if platform.machine() == "aarch64" else 56
child = c.syscall(nr, 0x200 | signal.SIGCHLD, 0, 0, 0, 0)
assert child >= 0, ctypes.get_errno()
if child == 0:
    os.execvp("python3", ["python3", "probe.py"])
_, status = os.waitpid(child, 0)
assert os.waitstatus_to_exitcode(status) == 0
"#,
    );
    let (code, output) = w.sh("python3 parent.py");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded")
            && output.contains("shared file descriptor table or filesystem context"),
        "{output}"
    );
}

#[test]
fn openat2_after_vfork_child_exec_can_record() {
    let w = Ws::new("openat2-vfork");
    let script = "python3 -c 'import ctypes,os,subprocess; subprocess.run([\"true\"],check=True); h=(ctypes.c_ulonglong*3)(0,0,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"in.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
}

#[test]
fn openat2_tar_flags_and_supported_resolution_flags_record() {
    let w = Ws::new("openat2-tar-flags");
    w.write("sub/in.txt", "one");
    let tar = "python3 -c 'import ctypes,os; d=os.open(\".\",os.O_PATH|os.O_DIRECTORY); h=(ctypes.c_ulonglong*3)(os.O_PATH|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_DIRECTORY,0,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,d,b\"sub\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f); os.close(d)'";
    let (code, output) = w.sh(tar);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
    let supported = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(0,0,6); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"sub/in.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(supported);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
    std::os::unix::fs::symlink("sub/in.txt", w.root.join("link")).unwrap();
    let nofollow = "python3 -c 'import ctypes,os; h=(ctypes.c_ulonglong*3)(os.O_PATH|os.O_NOFOLLOW,0,8); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"link\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(nofollow);
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("stoop: recorded"), "{output}");
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_unsupported_resolution_and_unsafe_routes_are_refused() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-refused-routes");
    w.write("sub/in.txt", "one");
    std::os::unix::fs::symlink("sub", w.root.join("alias")).unwrap();
    std::os::unix::fs::symlink("sub/in.txt", w.root.join("link")).unwrap();
    for (path, resolve, base, cause) in [
        ("in.txt", 1, ".", "RESOLVE_NO_XDEV"),
        ("in.txt", 16, ".", "RESOLVE_IN_ROOT"),
        ("in.txt", 32, ".", "RESOLVE_CACHED"),
        ("in.txt", 64, ".", "0x40"),
        ("/etc/passwd", 8, ".", "absolute path"),
        ("sub/../in.txt", 8, ".", ".. component"),
        ("alias/in.txt", 8, ".", "symbolic link"),
        ("link", 8, ".", "symbolic link"),
        ("status", 8, "/proc/self", "beneath /proc"),
    ] {
        let script = format!("python3 -c 'import ctypes,os; d=os.open({base:?},os.O_PATH|os.O_DIRECTORY); h=(ctypes.c_ulonglong*3)(0,0,{resolve}); f=ctypes.CDLL(None,use_errno=True).syscall(437,d,{path:?}.encode(),ctypes.byref(h),24); os.close(f) if f>=0 else None; os.close(d)'");
        let (code, output) = w.sh(&script);
        assert_eq!(code, 0, "{output}");
        assert!(
            output.contains("not recorded") && output.contains(cause),
            "{cause}: {output}"
        );
    }
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_concurrent_link_swaps_never_record_an_exdev() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-race");
    w.write("sub/in.txt", "one");
    w.write("other/in.txt", "one");
    w.write(
        "race.py",
        r#"import ctypes, errno, os
libc = ctypes.CDLL(None, use_errno=True)
how = (ctypes.c_ulonglong * 3)(0, 0, 8)
child = os.fork()
if child == 0:
    for _ in range(200):
        os.rename("sub", "saved")
        os.symlink(os.path.abspath("other"), "sub")
        os.unlink("sub")
        os.rename("saved", "sub")
    os._exit(0)
exdev = False
for _ in range(500):
    fd = libc.syscall(437, -100, b"sub/in.txt", ctypes.byref(how), 24)
    if fd >= 0:
        os.close(fd)
    elif ctypes.get_errno() == errno.EXDEV:
        exdev = True
os.waitpid(child, 0)
if exdev:
    os.write(2, b"saw-exdev\n")
"#,
    );
    let (code, output) = w.sh("python3 race.py");
    assert_eq!(code, 0, "{output}");
    assert!(
        !output.contains("saw-exdev") || output.contains("not recorded"),
        "{output}"
    );
}

#[test]
fn tar_extract_records_and_invalidates_an_archive_change() {
    let w = Ws::new("openat2-real-tar");
    w.write("source/sub/in.txt", "one");
    fs::create_dir(w.root.join("out")).unwrap();
    assert!(Command::new("tar")
        .args(["-cf", "a.tar", "-C", "source", "."])
        .current_dir(&w.root)
        .status()
        .unwrap()
        .success());
    // Child output bypasses libtest's per-test capture so CI records the installed tar.
    let _ = Command::new("dpkg-query").args(["-W", "tar"]).status();
    let (code, first) = w.sh("tar -xf a.tar -C out");
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    assert!(skipped(&w.sh("tar -xf a.tar -C out").1));
    w.write("source/sub/in.txt", "two");
    assert!(Command::new("tar")
        .args(["-cf", "a.tar", "-C", "source", "."])
        .current_dir(&w.root)
        .status()
        .unwrap()
        .success());
    let (_, changed) = w.sh("tar -xf a.tar -C out");
    assert!(
        !skipped(&changed) && changed.contains("a.tar changed"),
        "{changed}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_with_shared_argument_mapping_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-shared-mapping");
    let script = "python3 -c 'import ctypes,mmap,os; m=mmap.mmap(-1,4096,flags=mmap.MAP_SHARED,prot=mmap.PROT_READ|mmap.PROT_WRITE); h=(ctypes.c_ulonglong*3).from_buffer(m); f=ctypes.CDLL(None,use_errno=True).syscall(437,-100,b\"in.txt\",ctypes.byref(h),24); assert f>=0,ctypes.get_errno(); os.close(f)'";
    let (code, output) = w.sh(script);
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("shared argument memory"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn openat2_with_a_live_shared_address_space_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("openat2-shared");
    w.write(
        "shared.py",
        r#"import ctypes, os, threading
ready, done = threading.Event(), threading.Event()
def worker():
    ready.set()
    done.wait(4)
t = threading.Thread(target=worker)
t.start()
assert ready.wait(4)
h = (ctypes.c_ulonglong * 3)(0, 0, 0)
fd = ctypes.CDLL(None, use_errno=True).syscall(437, -100, b"in.txt", ctypes.byref(h), 24)
assert fd >= 0, ctypes.get_errno()
os.close(fd)
done.set()
t.join()
"#,
    );
    let (code, output) = w.sh("python3 shared.py");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("shared process memory"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn traced_unix_listener_and_client_are_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("owned-unix-socket");
    w.write(
        "owned.py",
        r#"import os, socket
server = socket.socket(socket.AF_UNIX)
server.settimeout(4)
server.bind("owned.sock")
server.listen()
child = os.fork()
if child == 0:
    client = socket.socket(socket.AF_UNIX)
    client.settimeout(4)
    client.connect("owned.sock")
    client.sendall(b"x")
    assert client.recv(1) == b"y"
    client.close()
    os._exit(0)
peer, _ = server.accept()
peer.settimeout(4)
assert peer.recv(1) == b"x"
assert open("in.txt", "rb").read()
peer.sendall(b"y")
peer.close()
server.close()
assert os.waitpid(child, 0)[1] == 0
os.unlink("owned.sock")
"#,
    );
    let (code, output) = w.sh("python3 owned.py");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("local service"),
        "{output}"
    );

    let (code, allowed) = w.stoop(&[
        "run",
        "--root",
        ".",
        "--key",
        "allowed-unix",
        "--allow-network",
        "--",
        "python3",
        "owned.py",
    ]);
    assert_eq!(code, 0, "{allowed}");
    assert!(allowed.contains("stoop: recorded"), "{allowed}");
}

#[test]
fn internal_socketpair_exchange_records_and_tracks_inputs() {
    let w = Ws::new("internal-socketpair");
    w.write(
        "pair.py",
        r#"import os, socket
parent, child = socket.socketpair()
parent.settimeout(4)
child.settimeout(4)
pid = os.fork()
if pid == 0:
    parent.close()
    child.sendall(b"x")
    assert child.recv(1) == b"y"
    child.close()
    os._exit(0)
child.close()
assert parent.recv(1) == b"x"
assert open("in.txt", "rb").read()
parent.sendall(b"y")
parent.close()
assert os.waitpid(pid, 0)[1] == 0
"#,
    );
    let (code, first) = w.sh("python3 pair.py");
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    let (code, second) = w.sh("python3 pair.py");
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
    w.write("in.txt", "changed");
    let (code, changed) = w.sh("python3 pair.py");
    assert_eq!(code, 0, "{changed}");
    assert!(
        !skipped(&changed) && changed.contains("in.txt changed"),
        "{changed}"
    );
}

#[test]
fn nonblocking_accept_without_a_client_records() {
    let w = Ws::new("nonblocking-accept");
    w.write(
        "accept.py",
        r#"import os, socket
server = socket.socket(socket.AF_UNIX)
server.bind("empty.sock")
server.listen()
server.setblocking(False)
try:
    server.accept()
    raise AssertionError("accepted without a client")
except BlockingIOError:
    pass
server.close()
os.unlink("empty.sock")
"#,
    );
    let (code, first) = w.sh("python3 accept.py");
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    let (code, second) = w.sh("python3 accept.py");
    assert_eq!(code, 0, "{second}");
    assert!(skipped(&second), "{second}");
}

#[test]
#[ignore = "removed in Z1"]
fn a_shared_descriptor_table_cannot_authorize_a_unix_peer() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("shared-unix-fds");
    w.write(
        "shared-socket.py",
        r#"import os, socket, threading
server = socket.socket(socket.AF_UNIX)
server.settimeout(4)
server.bind("owned.sock")
server.listen()
def client():
    conn = socket.socket(socket.AF_UNIX)
    conn.settimeout(4)
    conn.connect("owned.sock")
    conn.sendall(b"x")
    conn.close()
t = threading.Thread(target=client)
t.start()
peer, _ = server.accept()
assert peer.recv(1) == b"x"
peer.close()
server.close()
t.join()
os.unlink("owned.sock")
"#,
    );
    let (code, output) = w.sh("python3 shared-socket.py");
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("not recorded"), "{output}");
}

#[test]
#[ignore = "removed in Z1"]
fn a_unix_socket_owned_outside_the_trace_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::os::unix::net::UnixListener;

    let w = Ws::new("foreign-unix-socket");
    let listener = UnixListener::bind(w.root.join("foreign.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < until {
            match listener.accept() {
                Ok(_) => return true,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(error) => panic!("accept: {error}"),
            }
        }
        false
    });
    let (code, output) = w.sh(
        "python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\"foreign.sock\"); s.close()'",
    );
    assert!(
        server.join().unwrap(),
        "outside listener received no connection"
    );
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("local service"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn a_datagram_socketpair_reconnected_to_an_outside_peer_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::os::unix::net::UnixDatagram;

    let w = Ws::new("foreign-unix-datagram");
    let server = UnixDatagram::bind(w.root.join("foreign.sock")).unwrap();
    server
        .set_read_timeout(Some(std::time::Duration::from_secs(4)))
        .unwrap();
    let receiver = std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        server
            .recv(&mut byte)
            .map(|n| n == 1 && byte == *b"x")
            .unwrap_or(false)
    });
    let script = "python3 -c 'import socket; a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM); a.connect(\"foreign.sock\"); a.send(b\"x\"); a.close(); b.close()'";
    let (code, output) = w.sh(script);
    assert!(
        receiver.join().unwrap(),
        "outside datagram listener received nothing"
    );
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("local service"),
        "{output}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn an_outside_client_accepted_by_the_trace_is_not_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    let w = Ws::new("foreign-unix-client");
    w.write(
        "server.py",
        r#"import os, socket
server = socket.socket(socket.AF_UNIX)
server.settimeout(4)
server.bind("owned.sock")
server.listen()
peer, _ = server.accept()
assert peer.recv(1) == b"x"
peer.close()
server.close()
os.unlink("owned.sock")
"#,
    );
    let path = w.root.join("owned.sock");
    let client = std::thread::spawn(move || {
        let until = std::time::Instant::now() + std::time::Duration::from_secs(4);
        while std::time::Instant::now() < until {
            if let Ok(mut stream) = UnixStream::connect(&path) {
                stream.write_all(b"x").unwrap();
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    });
    let (code, output) = w.sh("python3 server.py");
    assert!(client.join().unwrap(), "outside client could not connect");
    assert_eq!(code, 0, "{output}");
    assert!(
        output.contains("not recorded") && output.contains("accepted a connection"),
        "{output}"
    );
}

#[test]
fn a_file_the_command_never_read_does_not_matter() {
    let w = Ws::new("unrelated");
    w.sh("cat in.txt > /dev/null");
    w.write("other.txt", "x");
    w.write("sub/more.txt", "y");
    let (_, e) = w.sh("cat in.txt > /dev/null");
    assert!(skipped(&e), "{e}");
}

#[test]
fn a_file_that_was_absent_and_appears_runs_the_command() {
    let w = Ws::new("appears");
    let script = "[ -f config.json ] && cat config.json; cat in.txt > /dev/null; true";
    w.sh(script);
    assert!(skipped(&w.sh(script).1));
    w.write("config.json", "{}");
    let (_, e) = w.sh(script);
    assert!(!skipped(&e) && e.contains("config.json appeared"), "{e}");
}

#[test]
fn a_changed_binary_file_the_command_reads_runs_it_again() {
    let w = Ws::new("binary");
    let mut blob: Vec<u8> = (0..300_000u32)
        .map(|i| (i.wrapping_mul(2654435761) >> 11) as u8)
        .collect();
    blob.extend_from_slice(&[0, 255, 0, 0]);
    fs::write(w.root.join("data.bin"), &blob).unwrap();
    let script = "wc -c data.bin > /dev/null";
    w.sh(script);
    assert!(skipped(&w.sh(script).1));
    blob[150_000] ^= 1; // same size, one bit different, far from either end
    fs::write(w.root.join("data.bin"), &blob).unwrap();
    let (_, e) = w.sh(script);
    assert!(!skipped(&e) && e.contains("data.bin changed"), "{e}");
}

#[test]
fn a_new_entry_in_a_listed_directory_runs_the_command() {
    let w = Ws::new("listing");
    w.write("tests/a.txt", "a");
    let script = "ls tests > /dev/null";
    w.sh(script);
    assert!(skipped(&w.sh(script).1));
    w.write("tests/b.txt", "b");
    let (_, e) = w.sh(script);
    assert!(!skipped(&e), "{e}");
}

#[test]
fn a_failed_run_leaves_no_proof() {
    let w = Ws::new("fail");
    let (c, e) = w.sh("cat in.txt > /dev/null; exit 3");
    assert_eq!(c, 3, "exit code passes through: {e}");
    let (c, e) = w.sh("cat in.txt > /dev/null; exit 3");
    assert_eq!(c, 3);
    assert!(!skipped(&e), "{e}");
}

#[test]
fn a_file_the_run_wrote_is_not_an_input() {
    let w = Ws::new("outputs");
    let script = "cat in.txt > out.txt; cat out.txt > /dev/null";
    w.sh(script);
    let (_, e) = w.sh(script);
    assert!(
        skipped(&e),
        "a generated file that is still there must not block the skip: {e}"
    );
}

#[test]
fn a_skip_needs_the_outputs_still_in_place() {
    let w = Ws::new("outputs-missing");
    let script = "cat in.txt > built.bin";
    w.sh(script);
    fs::remove_file(w.root.join("built.bin")).unwrap();
    let (_, e) = w.sh(script);
    assert!(
        !skipped(&e) && e.contains("output built.bin missing"),
        "{e}"
    );
    assert!(
        w.root.join("built.bin").exists(),
        "the command must have run again"
    );
}

#[test]
fn a_changed_output_runs_the_command_again() {
    let w = Ws::new("outputs-changed");
    let script = "cat in.txt > built.bin";
    w.sh(script);
    w.write("built.bin", "tampered");
    let (_, e) = w.sh(script);
    assert!(
        !skipped(&e) && e.contains("output built.bin changed"),
        "{e}"
    );
}

#[test]
fn ignored_outputs_do_not_block_a_skip() {
    let w = Ws::new("outputs-ignored");
    w.write(".stoopignore", "report.xml\n");
    let script = "cat in.txt > report.xml";
    w.sh(script);
    fs::remove_file(w.root.join("report.xml")).unwrap();
    let (_, e) = w.sh(script);
    assert!(skipped(&e), "{e}");
}

#[test]
fn temp_files_the_run_removes_are_not_outputs() {
    let w = Ws::new("outputs-temp");
    let script = "cat in.txt > scratch.tmp; rm scratch.tmp";
    w.sh(script);
    let (_, e) = w.sh(script);
    assert!(skipped(&e), "{e}");
}

#[test]
fn children_and_grandchildren_are_traced() {
    let w = Ws::new("children");
    w.write("deep.txt", "d");
    let script = "sh -c 'sh -c \"cat deep.txt > /dev/null\"'";
    w.sh(script);
    w.write("deep.txt", "changed");
    let (_, e) = w.sh(script);
    assert!(!skipped(&e) && e.contains("deep.txt changed"), "{e}");
}

#[test]
fn reading_git_state_is_recorded_and_skips_after_a_new_commit() {
    let w = Ws::new("git");
    git(&w.root, &["init", "-q"]);
    git(&w.root, &["add", "--", "in.txt"]);
    git(
        &w.root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "first",
        ],
    );
    let before = git(&w.root, &["rev-parse", "HEAD"]);
    let script = "cat .git/HEAD > /dev/null";
    let (code, first) = w.sh(script);
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    let (_, second) = w.sh(script);
    assert!(skipped(&second), "{second}");
    git(
        &w.root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--allow-empty",
            "-qm",
            "second",
        ],
    );
    assert_ne!(before, git(&w.root, &["rev-parse", "HEAD"]));
    let (_, after_commit) = w.sh(script);
    assert!(skipped(&after_commit), "{after_commit}");
}

#[test]
fn ignoring_git_makes_it_skippable() {
    let w = Ws::new("gitignore");
    git(&w.root, &["init", "-q"]);
    git(&w.root, &["add", "--", "in.txt"]);
    w.write(".stoopignore", ".git\n");
    let script = "cat .git/HEAD in.txt > /dev/null";
    w.sh(script);
    assert!(skipped(&w.sh(script).1));
}

#[test]
fn unreadable_git_index_runs_without_recording() {
    let w = Ws::new("unreadable-index");
    fs::create_dir(w.root.join(".git")).unwrap();
    let (code, stderr) = w.sh("cat in.txt >/dev/null; printf ran > marker");
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(fs::read_to_string(w.root.join("marker")).unwrap(), "ran");
    assert!(
        stderr.contains("not recorded: cannot list the Git index"),
        "{stderr}"
    );
    let store = w.root.with_file_name(format!(
        "{}-store",
        w.root.file_name().unwrap().to_string_lossy()
    ));
    assert!(!store.join("proofs/t.json").exists(), "{stderr}");
}

/// Run with FOO set to `v` and extra args before `--`.
fn run_with_foo(w: &Ws, v: &str, extra: &[&str]) -> String {
    let mut args = vec!["run", "--root", ".", "--key", "e"];
    args.extend(extra);
    args.extend(["--", "sh", "-c", "cat in.txt > /dev/null"]);
    let out = support::stoop()
        .args(args)
        .current_dir(&w.root)
        .env("STOOP_STORE", w.root.with_extension("env-store"))
        .env("FOO", v)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("RUNNER_TEMP")
        .env_remove("STOOP_MATRIX")
        .env_remove("STOOP_SYNC")
        .env_remove("STOOP_SYNC_WRITE")
        .env_remove("STOOP_ENV_SALT")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn env_direct(
    w: &Ws,
    subcommand: &str,
    variables: &[(&str, &str)],
    options: &[&str],
    program: &[&str],
) -> String {
    let mut command = support::stoop();
    command
        .current_dir(&w.root)
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &w.root)
        .env("STOOP_STORE", w.root.with_extension("direct-store"))
        .env("STOOP_LEARN_VOLATILE", "0")
        .args([subcommand, "--root", ".", "--key", "direct"])
        .args(options)
        .arg("--")
        .args(program);
    for (name, value) in variables {
        command.env(name, value);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success() || (subcommand == "explain" && output.status.code() == Some(1)),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn unnamed_ordinary_name_skips_and_a_repository_mention_runs() {
    let unnamed = Ws::new("unnamed-ordinary");
    let command = ["cat", "in.txt"];
    assert!(
        env_direct(&unnamed, "run", &[("SHLVL", "1")], &[], &command).contains("stoop: recorded ")
    );
    let explain = env_direct(
        &unnamed,
        "explain",
        &[
            ("SHLVL", "2"),
            ("STOOP_SPLIT", "1"),
            ("STOOP_USER_NOTE", "1"),
            ("GITHUB_RUN_ID", "123"),
        ],
        &[],
        &command,
    );
    assert!(
        explain.contains("ignored env `SHLVL`: not named by the command or its qualifying files"),
        "{explain}"
    );
    assert!(!explain.contains("ignored env `STOOP_SPLIT`"), "{explain}");
    assert!(
        explain.contains("ignored env `STOOP_USER_NOTE`"),
        "{explain}"
    );
    assert!(explain.contains("ignored env `GITHUB_RUN_ID`"), "{explain}");
    assert!(!explain.contains("ignored env `GIT_CONFIG_"), "{explain}");
    assert!(skipped(&env_direct(
        &unnamed,
        "run",
        &[("SHLVL", "2")],
        &[],
        &command
    )));

    let named = Ws::new("named-ordinary");
    named.write("in.txt", "SHLVL");
    assert!(
        env_direct(&named, "run", &[("SHLVL", "1")], &[], &command).contains("stoop: recorded ")
    );
    let explain = env_direct(&named, "explain", &[("SHLVL", "2")], &[], &command);
    assert!(
        explain.contains("env `SHLVL`") && explain.contains("named in file in.txt"),
        "{explain}"
    );
    assert!(!skipped(&env_direct(
        &named,
        "run",
        &[("SHLVL", "2")],
        &[],
        &command
    )));
}

#[test]
fn outside_runner_mentions_do_not_count_but_repository_and_command_mentions_do() {
    for (index, name) in ["HOSTNAME", "GITHUB_EVENT_NAME"].into_iter().enumerate() {
        let outside = Ws::new(&format!("outside-runner-{index}"));
        let external = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("stoop-external-env-{}-{index}", std::process::id()));
        fs::write(&external, name).unwrap();
        let path = external.to_str().unwrap();
        let command = ["cat", "in.txt", path];
        assert!(env_direct(&outside, "run", &[(name, "old")], &[], &command)
            .contains("stoop: recorded "));
        let proof: serde_json::Value = serde_json::from_slice(
            &fs::read(
                outside
                    .root
                    .with_extension("direct-store")
                    .join("proofs/direct.json"),
            )
            .unwrap(),
        )
        .unwrap();
        let includes_external = proof["proofs"][0]["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|input| input["path"] == path);
        assert_eq!(
            includes_external,
            support::observer() != support::Observer::Overlay,
            "unexpected external input state: {path}"
        );
        let next = env_direct(&outside, "run", &[(name, "new")], &[], &command);
        assert!(skipped(&next), "{name}: {next}");
        fs::remove_file(external).unwrap();

        let repo = Ws::new(&format!("inside-runner-{name}"));
        repo.write("in.txt", name);
        let command = ["cat", "in.txt"];
        assert!(
            env_direct(&repo, "run", &[(name, "old")], &[], &command).contains("stoop: recorded ")
        );
        let explain = env_direct(&repo, "explain", &[(name, "new")], &[], &command);
        assert!(
            explain.contains("named in file in.txt"),
            "{name}: {explain}"
        );
        assert!(!skipped(&env_direct(
            &repo,
            "run",
            &[(name, "new")],
            &[],
            &command
        )));

        let mentioned = Ws::new(&format!("command-runner-{name}"));
        let command = ["printf", "%s", name];
        assert!(
            env_direct(&mentioned, "run", &[(name, "old")], &[], &command)
                .contains("stoop: recorded ")
        );
        let explain = env_direct(&mentioned, "explain", &[(name, "new")], &[], &command);
        assert!(explain.contains("named in command"), "{name}: {explain}");
        assert!(!skipped(&env_direct(
            &mentioned,
            "run",
            &[(name, "new")],
            &[],
            &command
        )));
    }
}

#[test]
fn restore_switch_counts_unnamed_non_runner_names_and_scan_all_is_a_noop() {
    let w = Ws::new("env-policy-switch");
    let command = ["cat", "in.txt"];
    let vars = |scan: &'static str, count: &'static str, value: &'static str| {
        [
            ("STOOP_ENV_SCAN_ALL", scan),
            ("STOOP_ENV_COUNT_ALL", count),
            ("CUSTOM_ENV", value),
        ]
    };
    assert!(
        env_direct(&w, "run", &vars("0", "0", "one"), &[], &command).contains("stoop: recorded ")
    );
    let no_op = env_direct(&w, "run", &vars("1", "0", "two"), &[], &command);
    assert!(skipped(&no_op), "{no_op}");
    assert!(
        env_direct(&w, "run", &vars("1", "1", "two"), &[], &command).contains("stoop: recorded ")
    );
    let restored = env_direct(&w, "run", &vars("1", "1", "three"), &[], &command);
    assert!(
        !skipped(&restored) && restored.contains("env `CUSTOM_ENV` changed"),
        "{restored}"
    );
}

#[test]
fn external_implicit_and_forced_names_keep_their_negative_controls() {
    let command = ["cat", "in.txt"];
    let implicit = Ws::new("direct-implicit-env");
    assert!(
        env_direct(&implicit, "run", &[("NODE_ENV", "one")], &[], &command)
            .contains("stoop: recorded ")
    );
    assert!(!skipped(&env_direct(
        &implicit,
        "run",
        &[("NODE_ENV", "two")],
        &[],
        &command
    )));

    let forced = Ws::new("direct-forced-env");
    let options = ["--ignore-env", "SHLVL", "--env", "SHLVL"];
    assert!(
        env_direct(&forced, "run", &[("SHLVL", "1")], &options, &command)
            .contains("stoop: recorded ")
    );
    let explain = env_direct(&forced, "explain", &[("SHLVL", "2")], &options, &command);
    assert!(explain.contains("forced by --env"), "{explain}");
    assert!(
        !explain.contains("explicitly ignored by --ignore-env"),
        "{explain}"
    );
    assert!(!skipped(&env_direct(
        &forced,
        "run",
        &[("SHLVL", "2")],
        &options,
        &command
    )));

    let ignored = Ws::new("direct-ignored-env");
    ignored.write("in.txt", "SHLVL");
    let options = ["--ignore-env", "SHLVL"];
    assert!(
        env_direct(&ignored, "run", &[("SHLVL", "1")], &options, &command)
            .contains("stoop: recorded ")
    );
    let explain = env_direct(&ignored, "explain", &[("SHLVL", "2")], &options, &command);
    assert!(
        explain.contains("ignored env `SHLVL`: explicitly ignored by --ignore-env"),
        "{explain}"
    );
    assert!(skipped(&env_direct(
        &ignored,
        "run",
        &[("SHLVL", "2")],
        &options,
        &command
    )));
}

fn env_case(w: &Ws, name: &str, value: &str, extra: &[&str], subcommand: &str) -> String {
    env_case_script(w, name, value, extra, subcommand, "cat in.txt > /dev/null")
}

fn env_case_script(
    w: &Ws,
    name: &str,
    value: &str,
    extra: &[&str],
    subcommand: &str,
    script: &str,
) -> String {
    let mut args = vec![subcommand, "--root", ".", "--key", "case"];
    args.extend(extra);
    args.extend(["--", "sh", "-c", script]);
    let out = support::stoop()
        .args(args)
        .current_dir(&w.root)
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &w.root)
        .env("STOOP_STORE", w.root.with_extension("case-store"))
        .env("STOOP_LEARN_VOLATILE", "0")
        .env(name, value)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn an_unmentioned_ci_environment_change_skips() {
    let w = Ws::new("ci-env-irrelevant");
    let first = env_case(&w, "CI_VARIANT", "one", &[], "run");
    assert!(first.contains("stoop: recorded "), "{first}");
    let output = env_case(&w, "CI_VARIANT", "two", &[], "run");
    assert!(skipped(&output), "first: {first}\nsecond: {output}");
}

#[test]
fn scan_all_legacy_switch_does_not_change_relevance() {
    let w = Ws::new("scan-all-opt-in");
    let invoke = |mode: &str, value: &str| {
        let output = support::stoop()
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("opt-in-store"))
            .env("STOOP_ENV_SCAN_ALL", mode)
            .env("NONRUNNER_CUSTOM", value)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "opt-in",
                "--",
                "sh",
                "-c",
                "cat in.txt >/dev/null",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(invoke("1", "a").contains("stoop: recorded "));
    assert!(skipped(&invoke("1", "b")));
    assert!(skipped(&invoke("0", "c")));
}

#[test]
fn runner_variable_not_named_in_inputs_does_not_invalidate() {
    for name in [
        "GITHUB_OUTPUT",
        "GITHUB_ARTIFACTS",
        "ACTIONS_ORCHESTRATION_ID",
        "RUNNER_TRACKING_ID",
    ] {
        let w = Ws::new(&format!("runner-env-unused-{name}"));
        let (old, new) = if name == "GITHUB_OUTPUT" {
            let old = w.root.with_extension("old-output");
            let new = w.root.with_extension("new-output");
            fs::write(&old, "").unwrap();
            fs::write(&new, "").unwrap();
            (
                old.to_string_lossy().into_owned(),
                new.to_string_lossy().into_owned(),
            )
        } else {
            ("old".to_string(), "new".to_string())
        };
        assert!(env_case(&w, name, &old, &[], "run").contains("stoop: recorded "));
        let output = env_case(&w, name, &new, &[], "run");
        assert!(skipped(&output), "{name}: {output}");
    }
}

#[test]
fn github_file_command_writes_refuse_recording() {
    for name in [
        "GITHUB_OUTPUT",
        "GITHUB_ENV",
        "GITHUB_PATH",
        "GITHUB_STATE",
        "GITHUB_STEP_SUMMARY",
    ] {
        let w = Ws::new(&format!("file-command-{name}"));
        let path = w.root.join("file-command");
        fs::write(&path, "").unwrap();
        let script = format!("printf 'x=y\\n' >> \"${name}\"");
        let output = support::stoop()
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("file-command-store"))
            .env(name, &path)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "file-command",
                "--",
                "sh",
                "-c",
                &script,
            ])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stderr}");
        assert!(
            stderr.contains("not recorded") && stderr.contains("GitHub Actions file command"),
            "{name}: {stderr}"
        );
    }
}

#[test]
fn newly_assigned_file_command_destination_blocks_an_old_proof() {
    let w = Ws::new("new-file-command-destination");
    let path = w.root.join("fixed-output");
    let invoke = |destination: Option<&Path>| {
        let mut command = support::stoop();
        command
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("fixed-store"))
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "fixed",
                "--",
                "sh",
                "-c",
                "printf x > fixed-output",
            ]);
        if let Some(destination) = destination {
            command.env("GITHUB_OUTPUT", destination);
        }
        command.output().unwrap()
    };
    let first = invoke(None);
    assert!(String::from_utf8_lossy(&first.stderr).contains("stoop: recorded "));
    let second = invoke(Some(&path));
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(!skipped(&stderr), "{stderr}");
    assert_eq!(fs::read(&path).unwrap(), b"x");
    if support::observer() == support::Observer::Overlay {
        assert!(stderr.contains("stoop: recorded "), "{stderr}");
    } else {
        assert!(stderr.contains("GitHub Actions file command"), "{stderr}");
    }
}

#[test]
fn removed_write_target_does_not_block_unrelated_file_command_destination() {
    let w = Ws::new("removed-write-target");
    let dest = w.root.with_extension("runner-output");
    fs::write(&dest, "").unwrap();
    let script = "touch temporary; rm temporary";
    let first = env_case_script(
        &w,
        "GITHUB_OUTPUT",
        dest.to_str().unwrap(),
        &[],
        "run",
        script,
    );
    assert!(first.contains("stoop: recorded "), "{first}");
    let second = env_case_script(
        &w,
        "GITHUB_OUTPUT",
        dest.to_str().unwrap(),
        &[],
        "run",
        script,
    );
    assert!(skipped(&second), "{second}");
}

#[test]
fn absent_sandbox_file_commands_do_not_block_unrelated_writes() {
    let w = Ws::new("absent-file-commands");
    let invoke = |event: &str, state: &str, directory: &str| {
        let sandbox = w.root.with_extension(directory);
        fs::create_dir_all(&sandbox).unwrap();
        let mut command = support::stoop();
        command
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("sandbox-store"))
            .env("STOOP_STORE_STATE", state)
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_RUN_ID", event)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "sandbox",
                "--",
                "sh",
                "-c",
                "touch temporary; rm temporary",
            ]);
        for name in [
            "GITHUB_OUTPUT",
            "GITHUB_ENV",
            "GITHUB_PATH",
            "GITHUB_STATE",
            "GITHUB_STEP_SUMMARY",
        ] {
            command.env(name, sandbox.join(name));
        }
        let out = command.output().unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let first = invoke("push", "cold", "sandbox-record");
    assert!(first.contains("stoop: recorded "), "{first}");
    let second = invoke("pull_request", "verified", "sandbox-check");
    assert!(skipped(&second), "{second}");
}

#[test]
fn unmentioned_github_execution_context_changes_skip() {
    let w = Ws::new("cross-event-context");
    let invoke = |event: &str, sha: &str, git_ref: &str, actor: &str| {
        let out = support::stoop()
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("cross-event-store"))
            .env("GITHUB_EVENT_NAME", event)
            .env("GITHUB_SHA", sha)
            .env("GITHUB_REF", git_ref)
            .env("GITHUB_ACTOR", actor)
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "cross-event",
                "--",
                "sh",
                "-c",
                "cat in.txt > /dev/null",
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(invoke("push", "a", "refs/heads/main", "x").contains("stoop: recorded "));
    let next = invoke("pull_request", "b", "refs/pull/1/merge", "y");
    assert!(skipped(&next), "{next}");
    let w = Ws::new("mentioned-actor");
    w.write("in.txt", "GITHUB_ACTOR");
    assert!(env_case(&w, "GITHUB_ACTOR", "x", &[], "run").contains("stoop: recorded "));
    assert!(!skipped(&env_case(&w, "GITHUB_ACTOR", "y", &[], "run")));
}

#[test]
fn runner_variable_read_by_script_invalidates_the_proof() {
    let w = Ws::new("runner-env-read");
    w.write("reader.sh", "printf '%s' \"$GITHUB_OUTPUT\" > result.txt\n");
    let script = "sh reader.sh";
    assert!(
        env_case_script(&w, "GITHUB_OUTPUT", "old", &[], "run", script)
            .contains("stoop: recorded ")
    );
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "old"
    );
    let result = env_case_script(&w, "GITHUB_OUTPUT", "new", &[], "run", script);
    assert!(!skipped(&result), "{result}");
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "new"
    );
}

#[test]
fn dynamically_assembled_nsc_name_requires_explicit_env() {
    let w = Ws::new("nsc-dynamic-env");
    w.write(
        "reader.c",
        r#"#include <stdlib.h>
#include <stdio.h>
#include <string.h>
int main(void) {
 char n[32]; strcpy(n, "NSC_"); strcat(n, "VM_ID");
 FILE *f = fopen("result.txt", "w"); if (!f) return 1;
 const char *v = getenv(n); fputs(v ? v : "", f); return fclose(f);
}
"#,
    );
    assert!(Command::new("cc")
        .current_dir(&w.root)
        .args(["-O0", "reader.c", "-o", "reader"])
        .status()
        .unwrap()
        .success());
    let script = "./reader";
    assert!(
        env_case_script(&w, "NSC_VM_ID", "first", &[], "run", script).contains("stoop: recorded ")
    );
    assert!(skipped(&env_case_script(
        &w,
        "NSC_VM_ID",
        "second",
        &[],
        "run",
        script
    )));
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "first"
    );
    let forced = ["--env", "NSC_VM_ID", "--key", "nsc-forced"];
    assert!(
        env_case_script(&w, "NSC_VM_ID", "first", &forced, "run", script)
            .contains("stoop: recorded ")
    );
    let output = env_case_script(&w, "NSC_VM_ID", "second", &forced, "run", script);
    assert!(!skipped(&output), "{output}");
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "second"
    );
}

#[test]
fn dynamically_named_native_runner_dependency_must_be_declared() {
    let w = Ws::new("native-dynamic-env");
    w.write(
        "reader.c",
        r#"#include <stdlib.h>
#include <stdio.h>
#include <string.h>
int main(void) {
  char n[32]; strcpy(n, "GITHUB_"); strcat(n, "DYNAMIC");
  const char *v = getenv(n);
  FILE *f = fopen("result.txt", "w"); if (!f) return 1;
  fputs(v ? v : "", f); return fclose(f);
}
"#,
    );
    assert!(Command::new("cc")
        .current_dir(&w.root)
        .args(["-O0", "reader.c", "-o", "reader"])
        .status()
        .unwrap()
        .success());
    let options = ["--env", "GITHUB_DYNAMIC"];
    let script = "./reader";
    assert!(
        env_case_script(&w, "GITHUB_DYNAMIC", "old", &options, "run", script)
            .contains("stoop: recorded ")
    );
    let result = env_case_script(&w, "GITHUB_DYNAMIC", "new", &options, "run", script);
    assert!(!skipped(&result), "{result}");
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "new"
    );
    // This is the remaining default-policy limit: without --env, the split
    // name is absent from the executable bytes and a changed value can skip.
    let default_policy = ["--key", "native-default"];
    assert!(
        env_case_script(&w, "GITHUB_DYNAMIC", "old", &default_policy, "run", script)
            .contains("stoop: recorded ")
    );
    let missed = env_case_script(&w, "GITHUB_DYNAMIC", "new", &default_policy, "run", script);
    assert!(skipped(&missed), "{missed}");
    assert_eq!(
        fs::read_to_string(w.root.join("result.txt")).unwrap(),
        "old"
    );
}

#[test]
fn a_clean_env_wrapper_does_not_count_unread_runner_values() {
    let w = Ws::new("clean-env-wrapper");
    let script = "env -i /bin/true";
    assert!(
        env_case_script(&w, "GITHUB_UNUSED", "old", &[], "run", script)
            .contains("stoop: recorded ")
    );
    assert!(skipped(&env_case_script(
        &w,
        "GITHUB_UNUSED",
        "new",
        &[],
        "run",
        script
    )));
}

#[test]
fn nested_assignment_env_wrapper_is_not_an_environment_dump() {
    let w = Ws::new("assignment-env-wrapper");
    w.write(
        "reader.sh",
        "#!/usr/bin/env sh\nenv FIXED=value /bin/true\n",
    );
    let script = "sh reader.sh";
    assert!(
        env_case_script(&w, "GITHUB_UNUSED", "old", &[], "run", script)
            .contains("stoop: recorded ")
    );
    assert!(skipped(&env_case_script(
        &w,
        "GITHUB_UNUSED",
        "new",
        &[],
        "run",
        script
    )));
}

#[test]
fn shell_builtin_environment_dump_ignores_unnamed_runner_values() {
    let w = Ws::new("shell-env-dump");
    w.write("reader.sh", "(export -p) > result.txt\n");
    let script = "sh reader.sh";
    assert!(
        env_case_script(&w, "GITHUB_UNUSED", "old", &[], "run", script)
            .contains("stoop: recorded ")
    );
    let result = env_case_script(&w, "GITHUB_UNUSED", "new", &[], "run", script);
    assert!(skipped(&result), "{result}");
    assert!(fs::read_to_string(w.root.join("result.txt"))
        .unwrap()
        .contains("old"));
}

#[test]
fn nested_printenv_ignores_unnamed_runner_values() {
    let w = Ws::new("nested-printenv");
    w.write("reader.sh", "printenv > result.txt\n");
    let script = "sh reader.sh";
    assert!(
        env_case_script(&w, "GITHUB_UNUSED", "old", &[], "run", script)
            .contains("stoop: recorded ")
    );
    let result = env_case_script(&w, "GITHUB_UNUSED", "new", &[], "run", script);
    assert!(skipped(&result), "{result}");
}

#[test]
fn hook_proofs_count_inherited_runner_and_stoop_names() {
    for name in ["GITHUB_HOOK_DEPENDENCY", "STOOP_HOOK_DEPENDENCY"] {
        let w = Ws::new(&format!("hook-env-{name}"));
        w.write(
            "reader.sh",
            &format!("printf '%s' \"${name}\" > result.txt\n"),
        );
        let invoke = |value: &str| {
            let out = support::stoop()
                .current_dir(&w.root)
                .clear_stoop_env()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", &w.root)
                .env("STOOP_STORE", w.root.with_extension("hook-store"))
                .env(name, value)
                .args([
                    "run",
                    "--root",
                    ".",
                    "--key",
                    "hook-env",
                    "--",
                    "sh",
                    "-c",
                    "sh reader.sh",
                    "sh",
                    "{changed:*.t}",
                ])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        assert!(invoke("old").contains("stoop: recorded "));
        let output = invoke("new");
        assert!(!skipped(&output), "{output}");
        assert_eq!(
            fs::read_to_string(w.root.join("result.txt")).unwrap(),
            "new"
        );
    }
}

#[test]
fn redacted_diagnostics_hide_environment_derived_paths() {
    let w = Ws::new("redacted-path");
    let invoke = |subcommand: &str, value: &str| {
        support::stoop()
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("redacted-store"))
            .env("STOOP_REDACT_PATHS", "1")
            .env("GITHUB_SECRET_PATH", value)
            .args([
                subcommand,
                "--root",
                ".",
                "--key",
                "redacted",
                "--env",
                "GITHUB_SECRET_PATH",
                "--",
                "sh",
                "-c",
                "printf x > \"$GITHUB_SECRET_PATH\"",
            ])
            .output()
            .unwrap()
    };
    let first = invoke("run", "secret-path-value");
    assert!(String::from_utf8_lossy(&first.stderr).contains("stoop: recorded "));
    fs::remove_file(w.root.join("secret-path-value")).unwrap();
    let explained = invoke("explain", "another-path-value");
    let explanation = String::from_utf8_lossy(&explained.stderr);
    assert!(
        explanation.contains("output [path redacted]"),
        "{explanation}"
    );
    assert!(
        !explanation.contains("secret-path-value") && !explanation.contains("another-path-value"),
        "{explanation}"
    );
    let second = invoke("run", "another-path-value");
    let output = String::from_utf8_lossy(&second.stderr);
    assert!(output.contains("output [path redacted]"), "{output}");
    assert!(
        output.contains("env `GITHUB_SECRET_PATH` changed"),
        "{output}"
    );
    assert!(
        !output.contains("secret-path-value") && !output.contains("another-path-value"),
        "{output}"
    );
}
#[test]
fn environment_dump_readers_count_unnamed_variables() {
    for (name, script) in [
        ("env", "env > /dev/null"),
        ("printenv", "printenv > /dev/null"),
        ("proc-environ", "cat /proc/self/environ > /dev/null"),
    ] {
        let w = Ws::new(&format!("environment-dump-{name}"));
        let first = env_case_script(&w, "DUMP_CONTROL", "old", &[], "run", script);
        assert!(first.contains("stoop: recorded "), "{name}: {first}");
        let second = env_case_script(&w, "DUMP_CONTROL", "new", &[], "run", script);
        assert!(
            !skipped(&second) && second.contains("env `DUMP_CONTROL` changed"),
            "{name}: {second}"
        );
    }
}

#[test]
fn a_variable_named_in_a_read_file_counts_even_if_it_is_a_ci_variable() {
    let w = Ws::new("env-in-file");
    w.write("in.txt", "Use CI_VARIANT when selecting a build.\n");
    assert!(env_case(&w, "CI_VARIANT", "one", &[], "run").contains("stoop: recorded "));
    let output = env_case(&w, "CI_VARIANT", "two", &[], "explain");
    assert!(
        output.contains("env `CI_VARIANT` changed") && output.contains("named in file in.txt"),
        "{output}"
    );
    let output = env_case(&w, "CI_VARIANT", "two", &[], "run");
    assert!(
        !skipped(&output) && output.contains("env `CI_VARIANT` changed"),
        "{output}"
    );
}

#[test]
fn a_ci_variable_named_in_the_command_counts() {
    let w = Ws::new("ci-env-in-command");
    let script = "echo CI_VARIANT > /dev/null; cat in.txt > /dev/null";
    assert!(
        env_case_script(&w, "CI_VARIANT", "one", &[], "run", script).contains("stoop: recorded ")
    );
    let output = env_case_script(&w, "CI_VARIANT", "two", &[], "explain", script);
    assert!(
        output.contains("env `CI_VARIANT` changed") && output.contains("named in command"),
        "{output}"
    );
    let output = env_case_script(&w, "CI_VARIANT", "two", &[], "run", script);
    assert!(
        !skipped(&output) && output.contains("env `CI_VARIANT` changed"),
        "{output}"
    );
}

#[test]
fn explicitly_forcing_or_ignoring_a_ci_variable_takes_precedence() {
    let forced = Ws::new("ci-env-forced");
    let options = ["--ignore-env", "CI_VARIANT", "--env", "CI_VARIANT"];
    assert!(env_case(&forced, "CI_VARIANT", "one", &options, "run").contains("stoop: recorded "));
    let output = env_case(&forced, "CI_VARIANT", "two", &options, "run");
    assert!(
        !skipped(&output) && output.contains("env `CI_VARIANT` changed"),
        "{output}"
    );

    let ignored = Ws::new("ci-env-ignored");
    ignored.write("in.txt", "CI_VARIANT");
    let options = ["--ignore-env", "CI_VARIANT"];
    assert!(env_case(&ignored, "CI_VARIANT", "one", &options, "run").contains("stoop: recorded "));
    assert!(skipped(&env_case(
        &ignored,
        "CI_VARIANT",
        "two",
        &options,
        "run"
    )));
}

#[test]
fn an_allowlisted_environment_change_runs() {
    let w = Ws::new("env-allowlisted");
    assert!(env_case(&w, "NODE_ENV", "one", &[], "run").contains("stoop: recorded "));
    let output = env_case(&w, "NODE_ENV", "two", &[], "explain");
    assert!(
        output.contains("env `NODE_ENV` changed") && output.contains("allowlisted"),
        "{output}"
    );
    let output = env_case(&w, "NODE_ENV", "two", &[], "run");
    assert!(
        !skipped(&output) && output.contains("env `NODE_ENV` changed"),
        "{output}"
    );
}

#[test]
fn env_force_includes_an_unmentioned_variable() {
    let w = Ws::new("env-forced");
    assert!(run_with_foo(&w, "a", &["--env", "FOO"]).contains("stoop: recorded "));
    let output = run_with_foo(&w, "b", &["--env", "FOO"]);
    assert!(
        !skipped(&output) && output.contains("env `FOO` changed"),
        "{output}"
    );
}

#[test]
fn an_explicit_ignore_overrides_a_file_mention() {
    let w = Ws::new("env-ignore-mentioned");
    w.write("in.txt", "FOO\n");
    assert!(run_with_foo(&w, "a", &["--ignore-env", "FOO"]).contains("stoop: recorded "));
    let output = run_with_foo(&w, "b", &["--ignore-env", "FOO"]);
    assert!(skipped(&output), "{output}");
}

#[test]
fn force_include_wins_when_both_environment_options_name_the_same_variable() {
    let w = Ws::new("env-both-options");
    let options = ["--ignore-env", "FOO", "--env", "FOO"];
    assert!(run_with_foo(&w, "a", &options).contains("stoop: recorded "));
    let output = run_with_foo(&w, "b", &options);
    assert!(
        !skipped(&output) && output.contains("env `FOO` changed"),
        "{output}"
    );
}

#[test]
fn ignored_value_cannot_match_a_newly_forced_unset_name() {
    let w = Ws::new("env-ignore-then-force-unset");
    let run = |option: &str, value: Option<&str>| {
        let mut command = support::stoop();
        command
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "case",
                option,
                "CI_VARIANT",
                "--",
            ])
            .args(["sh", "-c", "test \"${CI_VARIANT-}\" = pass"])
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", w.root.with_extension("case-store"))
            .env("STOOP_LEARN_VOLATILE", "0");
        if let Some(value) = value {
            command.env("CI_VARIANT", value);
        }
        command.output().unwrap()
    };
    let first = run("--ignore-env", Some("pass"));
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let changed = run("--env", None);
    let stderr = String::from_utf8_lossy(&changed.stderr);
    assert!(!changed.status.success() && !skipped(&stderr), "{stderr}");
    assert!(stderr.contains("env `CI_VARIANT` changed"), "{stderr}");
}

#[test]
fn a_forced_absent_name_tracks_empty_and_nonempty_values() {
    let w = Ws::new("env-forced-absent");
    let store = w.root.with_extension("case-store");
    let run = |value: Option<&str>| {
        let mut command = support::stoop();
        command
            .args([
                "run",
                "--root",
                ".",
                "--key",
                "case",
                "--env",
                "GITHUB_HEAD_REF",
                "--",
                "true",
            ])
            .current_dir(&w.root)
            .clear_stoop_env()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &w.root)
            .env("STOOP_STORE", &store)
            .env("STOOP_LEARN_VOLATILE", "0");
        if let Some(value) = value {
            command.env("GITHUB_HEAD_REF", value);
        }
        command.output().unwrap()
    };
    let first = run(None);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let proof: serde_json::Value =
        serde_json::from_slice(&fs::read(store.join("proofs/case.json")).unwrap()).unwrap();
    assert_eq!(proof["proofs"][0]["env"]["GITHUB_HEAD_REF"], "u");
    assert!(skipped(&String::from_utf8_lossy(&run(None).stderr)));
    for value in ["", "feature"] {
        let changed = run(Some(value));
        let stderr = String::from_utf8_lossy(&changed.stderr);
        assert!(changed.status.success() && !skipped(&stderr), "{stderr}");
        assert!(stderr.contains("env `GITHUB_HEAD_REF` changed"), "{stderr}");
    }
}

#[test]
fn old_format_proof_is_cold_even_with_tracer_version_fifteen() {
    let w = Ws::new("env-old-format");
    assert!(env_case(&w, "UNUSED_ENV", "one", &[], "run").contains("stoop: recorded "));
    let path = w.root.with_extension("case-store").join("proofs/case.json");
    let recorded = fs::read(&path).unwrap();
    for version in [4, 5, 8] {
        let mut proof: serde_json::Value = serde_json::from_slice(&recorded).unwrap();
        proof["v"] = version.into();
        proof["proofs"][0]["provenance"]["version"] = 15.into();
        fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
        let output = env_case(&w, "UNUSED_ENV", "one", &[], "run");
        assert!(
            !skipped(&output) && output.contains("stoop: recorded "),
            "{output}"
        );
    }
}

#[test]
fn a_new_format_proof_without_relevance_evidence_is_not_trusted() {
    let w = Ws::new("env-missing-relevance");
    assert!(env_case(&w, "UNUSED_ENV", "one", &[], "run").contains("stoop: recorded "));
    let path = w.root.with_extension("case-store").join("proofs/case.json");
    let mut proof: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    proof["proofs"][0]
        .as_object_mut()
        .unwrap()
        .remove("env_relevance");
    fs::write(&path, serde_json::to_vec(&proof).unwrap()).unwrap();
    let output = env_case(&w, "UNUSED_ENV", "one", &[], "explain");
    assert!(
        !skipped(&output)
            && output.contains("proof environment relevance runtime hook dependency missing"),
        "{output}"
    );
}

fn environment_diagnostic(w: &Ws, subcommand: &str, vars: &[(&str, &str)]) -> (i32, String) {
    let mut command = support::stoop();
    command
        .clear_stoop_env()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", &w.root)
        .env("STOOP_STORE", w.root.join(".stoop"))
        .env("STOOP_LEARN_VOLATILE", "0")
        .current_dir(&w.root)
        .args([
            subcommand,
            "--root",
            ".",
            "--key",
            "env-diagnostic",
            "--",
            "sh",
            "-c",
            "cat in.txt > /dev/null",
        ]);
    for (name, value) in vars {
        command.env(name, value);
    }
    let out = command.output().unwrap();
    assert!(out.stdout.is_empty());
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn environment_diagnostic_reports_a_changed_value() {
    let w = Ws::new("env-diagnostic-changed");
    w.write("in.txt", "DIAG_FOO");
    let old = [("DIAG_FOO", "old-secret")];
    let new = [("DIAG_FOO", "new-secret")];
    let (code, first) = environment_diagnostic(&w, "run", &old);
    assert_eq!(code, 0, "{first}");
    assert!(first.contains("stoop: recorded "), "{first}");
    assert!(skipped(&environment_diagnostic(&w, "run", &old).1));
    let (code, output) = environment_diagnostic(&w, "run", &new);
    assert_eq!(code, 0, "{output}");
    assert!(
        !skipped(&output) && output.contains("env `DIAG_FOO` changed"),
        "{output}"
    );
    assert!(
        !output.contains("old-secret") && !output.contains("new-secret"),
        "{output}"
    );
}

#[test]
fn environment_diagnostic_reports_an_added_variable() {
    let w = Ws::new("env-diagnostic-added");
    w.write("in.txt", "DIAG_ADDED");
    assert!(environment_diagnostic(&w, "run", &[])
        .1
        .contains("stoop: recorded "));
    let (code, output) = environment_diagnostic(&w, "run", &[("DIAG_ADDED", "secret")]);
    assert_eq!(code, 0, "{output}");
    assert!(
        !skipped(&output) && output.contains("env `DIAG_ADDED` changed (added)"),
        "{output}"
    );
    assert!(!output.contains("secret"), "{output}");
}

#[test]
fn environment_diagnostic_reports_a_removed_variable() {
    let w = Ws::new("env-diagnostic-removed");
    w.write("in.txt", "DIAG_REMOVED");
    assert!(
        environment_diagnostic(&w, "run", &[("DIAG_REMOVED", "secret")])
            .1
            .contains("stoop: recorded ")
    );
    let (code, output) = environment_diagnostic(&w, "run", &[]);
    assert_eq!(code, 0, "{output}");
    assert!(
        !skipped(&output) && output.contains("env `DIAG_REMOVED` changed (removed)"),
        "{output}"
    );
    assert!(!output.contains("secret"), "{output}");
}

#[test]
fn environment_diagnostic_explain_lists_each_name_without_values() {
    let w = Ws::new("env-diagnostic-explain");
    w.write("in.txt", "DIAG_ALPHA DIAG_BETA DIAG_CHARLIE");
    let old = [
        ("DIAG_ALPHA", "old-secret"),
        ("DIAG_CHARLIE", "removed-secret"),
    ];
    let new = [("DIAG_ALPHA", "new-secret"), ("DIAG_BETA", "added-secret")];
    assert!(environment_diagnostic(&w, "run", &old)
        .1
        .contains("stoop: recorded "));
    let (code, output) = environment_diagnostic(&w, "explain", &new);
    assert_eq!(code, 1, "{output}");
    assert!(output.contains("proof 1 ("), "{output}");
    assert!(
        output.contains("env `DIAG_ALPHA` changed; env `DIAG_BETA` changed (added); env `DIAG_CHARLIE` changed (removed)"),
        "{output}"
    );
    let lines: Vec<_> = output
        .lines()
        .filter(|line| line.starts_with("  changed") && line.contains("env `"))
        .collect();
    assert_eq!(
        lines,
        [
            "  changed: env `DIAG_ALPHA` (named in file in.txt)",
            "  changed (added): env `DIAG_BETA` (named in file in.txt)",
            "  changed (removed): env `DIAG_CHARLIE` (named in file in.txt)",
        ],
        "{output}"
    );
    assert!(!output.contains("secret"), "{output}");

    let capped = Ws::new("env-diagnostic-explain-cap");
    capped.write(
        "in.txt",
        &(0..25)
            .map(|n| format!("DIAG_{n:02}"))
            .collect::<Vec<_>>()
            .join(" "),
    );
    assert!(environment_diagnostic(&capped, "run", &[])
        .1
        .contains("stoop: recorded "));
    let names: Vec<_> = (0..25).map(|n| format!("DIAG_{n:02}")).collect();
    let vars: Vec<_> = names.iter().map(|name| (name.as_str(), "secret")).collect();
    let (code, output) = environment_diagnostic(&capped, "explain", &vars);
    assert_eq!(code, 1, "{output}");
    assert!(
        output.contains("env `DIAG_00` changed (added)")
            && output.contains("env `DIAG_24` changed (added)"),
        "{output}"
    );
    let lines: Vec<_> = output
        .lines()
        .filter(|line| line.starts_with("  changed") && line.contains("env `"))
        .collect();
    assert_eq!(lines.len(), 25, "{output}");
    assert!(
        lines.contains(&"  changed (added): env `DIAG_24` (named in file in.txt)"),
        "{output}"
    );
    assert!(!output.contains("secret"), "{output}");
    capped.write("in.txt", "changed input");
    let (_, run_output) = environment_diagnostic(&capped, "run", &vars);
    for name in &names {
        assert!(
            !run_output.contains(&format!("env `{name}` changed")),
            "{run_output}"
        );
    }
    assert!(run_output.contains("input in.txt changed"), "{run_output}");
    assert!(!run_output.contains("secret"), "{run_output}");
}

#[test]
fn an_ignored_variable_may_change_freely() {
    let w = Ws::new("env-ignore");
    run_with_foo(&w, "a", &["--ignore-env", "FOO"]);
    assert!(skipped(&run_with_foo(&w, "b", &["--ignore-env", "FOO"])));
}

const NET: &str =
    "cat in.txt > /dev/null; bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null; true";

fn with_probe(w: &Ws, probe: &str, script: &str) -> (i32, String) {
    w.stoop(&[
        "run", "--root", ".", "--key", "p", "--probe", probe, "--", "sh", "-c", script,
    ])
}

#[test]
fn a_declared_probe_lets_a_networked_step_be_recorded_and_skipped() {
    let w = Ws::new("probe");
    w.write("probe.txt", "v1");
    let (_, e) = with_probe(&w, "cat probe.txt", NET);
    assert!(e.contains("stoop: recorded "), "{e}");
    assert!(skipped(&with_probe(&w, "cat probe.txt", NET).1));
}

#[test]
fn a_changed_probe_runs_the_command_again() {
    let w = Ws::new("probe-changed");
    w.write("probe.txt", "v1");
    with_probe(&w, "cat probe.txt", NET);
    w.write("probe.txt", "v2");
    let (_, e) = with_probe(&w, "cat probe.txt", NET);
    assert!(
        !skipped(&e) && e.contains("probe `cat probe.txt` changed"),
        "{e}"
    );
}

#[test]
fn a_failing_probe_is_never_assumed_unchanged() {
    let w = Ws::new("probe-fails");
    let (_, e) = with_probe(&w, "false", NET);
    assert!(e.contains("not recorded") && e.contains("probe"), "{e}");
    assert!(!skipped(&with_probe(&w, "false", NET).1));
}

#[test]
fn dropping_a_probe_invalidates_the_proof() {
    let w = Ws::new("probe-dropped");
    w.write("probe.txt", "v1");
    with_probe(&w, "cat probe.txt", NET);
    let (_, e) = w.stoop(&[
        "run",
        "--allow-network",
        "--root",
        ".",
        "--key",
        "p",
        "--",
        "sh",
        "-c",
        NET,
    ]);
    assert!(!skipped(&e), "{e}");
}

#[test]
fn a_probe_that_changes_during_the_run_blocks_recording() {
    let w = Ws::new("probe-midrun");
    w.write("probe.txt", "v1");
    let script = "cat in.txt > /dev/null; echo changed > probe.txt";
    let (_, e) = with_probe(&w, "cat probe.txt", script);
    assert!(
        e.contains("not recorded") && e.contains("changed while the command ran"),
        "{e}"
    );
}

#[test]
#[ignore = "removed in Z1"]
fn using_the_network_is_never_recorded() {
    let Some(_tracer) = support::pin_tracer() else {
        return;
    };
    let w = Ws::new("net");
    let script = "cat in.txt > /dev/null; bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null; true";
    let (_, e) = w.sh(script);
    assert!(e.contains("not recorded") && e.contains("network"), "{e}");
    assert!(!skipped(&w.sh(script).1));
}

#[test]
fn allow_network_records_it_anyway() {
    let w = Ws::new("net-allowed");
    let script = "cat in.txt > /dev/null; bash -c 'exec 3<>/dev/tcp/127.0.0.1/9' 2>/dev/null; true";
    let run = || {
        w.stoop(&[
            "run",
            "--allow-network",
            "--root",
            ".",
            "--key",
            "n",
            "--",
            "sh",
            "-c",
            script,
        ])
        .1
    };
    run();
    assert!(skipped(&run()));
}

#[test]
fn full_mode_never_skips_but_still_records() {
    let w = Ws::new("full");
    w.sh("cat in.txt > /dev/null");
    let out = support::stoop()
        .args([
            "run",
            "--root",
            ".",
            "--key",
            "t",
            "--",
            "sh",
            "-c",
            "cat in.txt > /dev/null",
        ])
        .current_dir(&w.root)
        .env(
            "STOOP_STORE",
            w.root.join("..").join(format!(
                "{}-store",
                w.root.file_name().unwrap().to_string_lossy()
            )),
        )
        .env("STOOP_FULL", "1")
        .env_remove("GITHUB_ACTIONS")
        .env_remove("RUNNER_TEMP")
        .env_remove("STOOP_MATRIX")
        .env_remove("STOOP_SYNC")
        .env_remove("STOOP_SYNC_WRITE")
        .env_remove("STOOP_ENV_SALT")
        .output()
        .unwrap();
    let e = String::from_utf8_lossy(&out.stderr);
    assert!(e.contains("stoop: run") && !skipped(&e), "{e}");
}

#[test]
fn explain_reports_without_running() {
    let w = Ws::new("explain");
    w.sh("cat in.txt > /dev/null; touch ran");
    fs::remove_file(w.root.join("ran")).ok();
    w.write("in.txt", "new");
    let (c, e) = w.stoop(&[
        "explain",
        "--root",
        ".",
        "--key",
        "t",
        "--",
        "sh",
        "-c",
        "cat in.txt > /dev/null; touch ran",
    ]);
    assert_eq!(c, 1, "{e}");
    assert!(e.contains("in.txt"), "{e}");
    assert!(!w.root.join("ran").exists());
}

#[test]
fn shell_mode_keys_on_script_content_not_its_file_name() {
    let w = Ws::new("shellmode");
    let a = w.root.join("step-aaa.sh");
    let b = w.root.join("step-bbb.sh");
    let body = "cat in.txt > /dev/null\n";
    fs::write(&a, body).unwrap();
    fs::write(&b, body).unwrap();
    let first = w.stoop(&["sh", a.to_str().unwrap()]);
    assert_eq!(first.0, 0, "{}", first.1);
    let store = w.root.with_file_name(format!(
        "{}-store",
        w.root.file_name().unwrap().to_string_lossy()
    ));
    let proof_file = fs::read_dir(store.join("proofs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let proof: serde_json::Value = serde_json::from_slice(&fs::read(proof_file).unwrap()).unwrap();
    let patterns = proof["proofs"][0]["ignore"].as_array().unwrap();
    assert!(
        !patterns
            .iter()
            .any(|p| p.as_str().is_some_and(|s| s.contains("step-aaa.sh"))),
        "{patterns:?}"
    );
    let (_, e) = w.stoop(&["sh", b.to_str().unwrap()]);
    assert!(skipped(&e), "{e}");
}

#[test]
fn mkdir_over_existing_ancestors_does_not_hide_the_inputs() {
    // `mkdir -p` (and Rust's create_dir_all, and so cargo) calls mkdir on every ancestor
    // of the target, top down. Those calls fail with EEXIST. They once turned the whole
    // repository into "output" and an edit to a read file went unnoticed.
    let w = Ws::new("mkdirp");
    let script = "mkdir -p \"$PWD/out/deep\"; cat in.txt > /dev/null";
    let (c, e) = w.sh(script);
    assert_eq!(c, 0, "{e}");
    w.write("in.txt", "edited");
    let (_, e) = w.sh(script);
    assert!(
        !skipped(&e) && e.contains("in.txt changed"),
        "an edit to a file the command read must be seen: {e}"
    );
}

// ---- sharing proofs through a git remote --------------------------------------------

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A bare repository standing in for GitHub, GitLab or any other remote.
fn bare(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "stoop-e2e-{}-{name}-remote.git",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    git(&p, &["init", "--bare", "-q", "."]);
    p
}

impl Ws {
    /// Make the workspace a git checkout whose `origin` is `remote`.
    fn with_remote(self, remote: &Path) -> Ws {
        git(&self.root, &["init", "-q", "."]);
        git(&self.root, &["add", "--", "in.txt"]);
        git(
            &self.root,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        self
    }
}

fn published(remote: &Path) -> Vec<String> {
    git(
        remote,
        &["for-each-ref", "--format=%(refname)", "refs/stoop/"],
    )
    .lines()
    .map(String::from)
    .collect()
}

const SCRIPT: &str = "cat in.txt > /dev/null";

fn run_sync(w: &Ws, extra: &[&str]) -> (i32, String) {
    // These transport controls differ between checkouts and are not read by SCRIPT.
    let mut args = vec![
        "run",
        "--root",
        ".",
        "--key",
        "s",
        "--ignore-env",
        "STOOP_STORE",
        "--ignore-env",
        "STOOP_SYNC",
        "--ignore-env",
        "STOOP_SYNC_WRITE",
    ];
    args.extend(extra);
    args.extend(["--", "sh", "-c", SCRIPT]);
    w.stoop(&args)
}

#[test]
fn a_proof_published_by_one_checkout_lets_another_skip() {
    let remote = bare("share");
    let a = Ws::new("sync-a").with_remote(&remote);
    let b = Ws::new("sync-b").with_remote(&remote);
    let (_, e) = run_sync(&a, &["--sync", "git", "--sync-write"]);
    assert!(e.contains("published"), "{e}");
    assert_eq!(published(&remote), vec!["refs/stoop/s".to_string()]);
    // B has no local proof and does not write; it reads A's.
    let (c, e) = run_sync(&b, &["--sync", "git"]);
    assert_eq!(c, 0, "{e}");
    assert!(skipped(&e), "B should skip on A's proof: {e}");
}

#[test]
fn a_published_proof_does_not_hide_a_changed_input() {
    let remote = bare("changed");
    let a = Ws::new("syncc-a").with_remote(&remote);
    let b = Ws::new("syncc-b").with_remote(&remote);
    run_sync(&a, &["--sync", "git", "--sync-write"]);
    b.write("in.txt", "different");
    let (_, e) = run_sync(&b, &["--sync", "git"]);
    assert!(!skipped(&e) && e.contains("in.txt changed"), "{e}");
}

#[test]
fn sync_only_reads_unless_write_is_asked_for() {
    let remote = bare("readonly");
    let a = Ws::new("syncr-a").with_remote(&remote);
    let (_, e) = run_sync(&a, &["--sync", "git"]);
    assert!(
        e.contains("stoop: recorded ") && !e.contains("published"),
        "{e}"
    );
    assert!(
        published(&remote).is_empty(),
        "nothing may be published without --sync-write"
    );
}

#[test]
fn an_unreachable_remote_never_fails_the_step() {
    let a = Ws::new("syncu-a").with_remote(Path::new("/nonexistent/remote.git"));
    let (c, e) = run_sync(&a, &["--sync", "git", "--sync-write"]);
    assert_eq!(c, 0, "the command's own exit status must pass through: {e}");
    assert!(e.contains("sync:") && e.contains("continuing"), "{e}");
    assert!(
        e.contains("stoop: recorded "),
        "the local proof is still recorded: {e}"
    );
    // and the local proof works
    assert!(skipped(&run_sync(&a, &[]).1));
}

#[test]
fn pull_fetches_every_published_proof_so_steps_never_wait_on_the_network() {
    let remote = bare("pull");
    let a = Ws::new("syncp-a").with_remote(&remote);
    let b = Ws::new("syncp-b").with_remote(&remote);
    run_sync(&a, &["--sync", "git", "--sync-write"]);
    let (c, e) = b.stoop(&["pull", "--sync", "git", "--root", "."]);
    assert_eq!(c, 0, "{e}");
    assert!(e.contains("pulled 1"), "{e}");
    // No --sync here: the proof is already in B's local store.
    assert!(skipped(&run_sync(&b, &[]).1));
}

#[test]
fn prune_removes_expired_published_proofs() {
    let remote = bare("prune");
    let a = Ws::new("syncx-a").with_remote(&remote);
    run_sync(&a, &["--sync", "git", "--sync-write"]);
    assert_eq!(published(&remote).len(), 1);
    std::thread::sleep(std::time::Duration::from_millis(3100));
    let (c, e) = a.stoop(&[
        "prune",
        "--sync",
        "git",
        "--sync-write",
        "--max-age",
        "1s",
        "--root",
        ".",
    ]);
    assert_eq!(c, 0, "{e}");
    assert!(published(&remote).is_empty(), "{e}");
    // Without write it refuses rather than deleting.
    a.stoop(&["forget", "s", "--root", "."]);
    run_sync(&a, &["--sync", "git", "--sync-write"]);
    assert_eq!(
        published(&remote).len(),
        1,
        "republished after forgetting the local proof"
    );
    let (c, _) = a.stoop(&["prune", "--sync", "git", "--max-age", "0", "--root", "."]);
    assert_ne!(c, 0);
    assert_eq!(published(&remote).len(), 1);
}

#[test]
fn republishing_keeps_proofs_other_runs_published() {
    let remote = bare("merge");
    let a = Ws::new("syncm-a").with_remote(&remote);
    let b = Ws::new("syncm-b").with_remote(&remote);
    run_sync(&a, &["--sync", "git", "--sync-write"]);
    b.write("in.txt", "variant");
    run_sync(&b, &["--sync", "git", "--sync-write"]); // proof for a different input state
                                                      // A third checkout sees both: it can skip for either variant.
    let c = Ws::new("syncm-c").with_remote(&remote);
    assert!(skipped(&run_sync(&c, &["--sync", "git"]).1), "variant one");
    c.write("in.txt", "variant");
    assert!(skipped(&run_sync(&c, &["--sync", "git"]).1), "variant two");
}

/// Run with `--sync git` and the given STOOP_* variables set in the environment.
fn run_with_env(w: &Ws, vars: &[(&str, &str)]) -> String {
    let mut c = support::stoop();
    c.args([
        "run",
        "--root",
        ".",
        "--key",
        "s",
        "--sync",
        "git",
        "--ignore-env",
        "STOOP_FULL",
        "--ignore-env",
        "STOOP_OFF",
        "--ignore-env",
        "STOOP_SYNC_WRITE",
        "--",
        "sh",
        "-c",
        SCRIPT,
    ])
    .current_dir(&w.root)
    .env(
        "STOOP_STORE",
        w.root.join("..").join(format!(
            "{}-store",
            w.root.file_name().unwrap().to_string_lossy()
        )),
    )
    .env_remove("STOOP_FULL")
    .env_remove("STOOP_OFF")
    .env_remove("STOOP_SYNC_WRITE");
    for (k, v) in vars {
        c.env(k, v);
    }
    String::from_utf8_lossy(&c.output().unwrap().stderr).into_owned()
}

#[test]
fn an_empty_or_false_sync_write_variable_does_not_publish() {
    // The CI idiom `STOOP_SYNC_WRITE: ${{ cond && '1' || '' }}` sets the variable to an
    // empty string when the condition is false. That must not turn publishing on.
    for (i, v) in ["", "0", "false", "no", "off", "  "].iter().enumerate() {
        let remote = bare(&format!("envoff{i}"));
        let w = Ws::new(&format!("envoff{i}")).with_remote(&remote);
        let e = run_with_env(&w, &[("STOOP_SYNC_WRITE", v)]);
        assert!(
            e.contains("stoop: recorded ") && !e.contains("published"),
            "value {v:?}: {e}"
        );
        assert!(
            published(&remote).is_empty(),
            "value {v:?} must not publish"
        );
    }
}

#[test]
fn a_truthy_sync_write_variable_publishes() {
    for (i, v) in ["1", "true", "yes"].iter().enumerate() {
        let remote = bare(&format!("envon{i}"));
        let w = Ws::new(&format!("envon{i}")).with_remote(&remote);
        let e = run_with_env(&w, &[("STOOP_SYNC_WRITE", v)]);
        assert!(e.contains("published"), "value {v:?}: {e}");
        assert_eq!(published(&remote).len(), 1, "value {v:?}");
    }
}

#[test]
fn an_empty_or_zero_full_variable_does_not_force_a_rerun() {
    let remote = bare("fullzero");
    let w = Ws::new("fullzero").with_remote(&remote);
    run_with_env(&w, &[]);
    for v in ["", "0", "false"] {
        let e = run_with_env(&w, &[("STOOP_FULL", v)]);
        assert!(
            skipped(&e),
            "STOOP_FULL={v:?} must not disable skipping: {e}"
        );
    }
    assert!(!skipped(&run_with_env(&w, &[("STOOP_FULL", "1")])));
}

#[test]
fn an_empty_off_variable_does_not_disable_stoop() {
    let remote = bare("offempty");
    let w = Ws::new("offempty").with_remote(&remote);
    run_with_env(&w, &[]);
    assert!(skipped(&run_with_env(&w, &[("STOOP_OFF", "")])));
}

/// Run with the given variables; returns stderr. `FOO` is a low-entropy "secret".
fn run_salted(w: &Ws, vars: &[(&str, &str)], extra: &[&str]) -> String {
    let mut args = vec!["run", "--root", ".", "--key", "salt", "--env", "FOO"];
    args.extend(extra);
    args.extend(["--", "sh", "-c", SCRIPT]);
    let mut c = support::stoop();
    c.args(args)
        .current_dir(&w.root)
        .env(
            "STOOP_STORE",
            w.root.join("..").join(format!(
                "{}-store",
                w.root.file_name().unwrap().to_string_lossy()
            )),
        )
        .env_remove("STOOP_ENV_SALT")
        .env_remove("STOOP_SYNC_WRITE")
        .env("FOO", "hunter2");
    for (k, v) in vars {
        c.env(k, v);
    }
    String::from_utf8_lossy(&c.output().unwrap().stderr).into_owned()
}

fn proof_text(w: &Ws) -> String {
    let dir = w
        .root
        .join("..")
        .join(format!(
            "{}-store",
            w.root.file_name().unwrap().to_string_lossy()
        ))
        .join("proofs");
    fs::read_dir(dir)
        .unwrap()
        .map(|e| fs::read_to_string(e.unwrap().path()).unwrap())
        .collect()
}

#[test]
fn a_salted_proof_does_not_contain_the_plain_hash_of_a_secret() {
    let guess = blake3::hash(b"hunter2").to_hex().to_string();
    let plain = Ws::new("salt-plain");
    run_salted(&plain, &[], &[]);
    assert!(
        proof_text(&plain).contains(&guess),
        "without a salt the plain hash is what is stored"
    );
    let salted = Ws::new("salt-on");
    let e = run_salted(&salted, &[("STOOP_ENV_SALT", "repo-secret")], &[]);
    assert!(e.contains("stoop: recorded "), "{e}");
    let text = proof_text(&salted);
    assert!(
        !text.contains(&guess),
        "a dictionary guess of the value must not match anything stored"
    );
    assert!(
        text.contains("\"FOO\":\"s:"),
        "salted hashes carry the s: prefix: {text}"
    );
    assert!(
        !text.contains("repo-secret"),
        "the salt itself is never stored"
    );
}

#[test]
fn the_same_salt_skips_and_a_different_or_missing_salt_runs() {
    let w = Ws::new("salt-match");
    run_salted(&w, &[("STOOP_ENV_SALT", "one")], &[]);
    assert!(skipped(&run_salted(&w, &[("STOOP_ENV_SALT", "one")], &[])));
    let e = run_salted(&w, &[("STOOP_ENV_SALT", "two")], &[]);
    assert!(
        !skipped(&e)
            && regex::Regex::new(r"env `[^`]+` changed")
                .unwrap()
                .is_match(&e),
        "another salt cannot match: {e}"
    );
    // A run without the secret (a fork pull request) cannot verify, so it runs.
    let w2 = Ws::new("salt-missing");
    run_salted(&w2, &[("STOOP_ENV_SALT", "one")], &[]);
    assert!(!skipped(&run_salted(&w2, &[], &[])));
}

#[test]
fn a_changed_variable_still_runs_with_a_salt() {
    let w = Ws::new("salt-changed");
    run_salted(&w, &[("STOOP_ENV_SALT", "one")], &[]);
    let e = run_salted(&w, &[("STOOP_ENV_SALT", "one"), ("FOO", "other")], &[]);
    assert!(!skipped(&e) && e.contains("env `FOO` changed"), "{e}");
}

#[test]
fn publishing_without_a_salt_warns_and_with_a_salt_does_not() {
    let remote = bare("salt-warn");
    let a = Ws::new("salt-warn-a").with_remote(&remote);
    let e = run_salted(&a, &[("STOOP_SYNC_WRITE", "1")], &["--sync", "git"]);
    assert!(
        e.contains("published") && e.contains("STOOP_ENV_SALT"),
        "{e}"
    );
    let remote2 = bare("salt-warn2");
    let b = Ws::new("salt-warn-b").with_remote(&remote2);
    let e = run_salted(
        &b,
        &[("STOOP_SYNC_WRITE", "1"), ("STOOP_ENV_SALT", "s")],
        &["--sync", "git"],
    );
    assert!(
        e.contains("published") && !e.contains("STOOP_ENV_SALT"),
        "{e}"
    );
}

#[test]
fn io_uring_is_refused_inside_a_traced_command_so_runtimes_fall_back() {
    let w = Ws::new("iouring");
    // syscall 425 is io_uring_setup on x86-64 and arm64. Entries = 0 is EINVAL natively;
    // under stoop the kernel answers ENOSYS (38) before the call is looked at.
    let probe = "perl -e 'syscall(425, 0, 0); exit(($!+0) == 38 ? 0 : 7)'; cat in.txt > /dev/null";
    let (code, e) = w.sh(probe);
    assert_eq!(
        code, 0,
        "io_uring_setup should have been refused with ENOSYS: {e}"
    );
    assert!(
        e.contains("stoop: recorded "),
        "refusing io_uring must not make the run unrecordable: {e}"
    );
}

#[test]
fn an_expired_proof_no_longer_skips() {
    let w = Ws::new("expiry");
    let run = |age: &str| {
        w.stoop(&[
            "run",
            "--max-age",
            age,
            "--root",
            ".",
            "--key",
            "x",
            "--",
            "sh",
            "-c",
            "cat in.txt > /dev/null",
        ])
        .1
    };
    run("1h");
    assert!(skipped(&run("1h")));
    std::thread::sleep(std::time::Duration::from_millis(3100));
    let e = run("1s");
    assert!(!skipped(&e) && e.contains("proof expired"), "{e}");
}

#[test]
fn no_record_checks_but_never_writes() {
    let w = Ws::new("norecord");
    w.stoop(&[
        "run",
        "--no-record",
        "--root",
        ".",
        "--key",
        "n",
        "--",
        "sh",
        "-c",
        "cat in.txt > /dev/null",
    ]);
    let (_, e) = w.stoop(&[
        "run",
        "--no-record",
        "--root",
        ".",
        "--key",
        "n",
        "--",
        "sh",
        "-c",
        "cat in.txt > /dev/null",
    ]);
    assert!(!skipped(&e), "{e}");
}

// ---- the executable bit is part of a file's identity ----------------------------------

fn set_exec(p: &Path, exec: bool) {
    use std::os::unix::fs::PermissionsExt;
    let mode = if exec { 0o755 } else { 0o644 };
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn chmod_minus_x_on_an_input_reruns() {
    let w = Ws::new("chmodinput");
    w.write("s.sh", "echo hi\n");
    set_exec(&w.root.join("s.sh"), true);
    let script = "cat s.sh > /dev/null";
    let (c, e) = w.sh(script);
    assert_eq!(c, 0, "{e}");
    assert!(skipped(&w.sh(script).1));
    set_exec(&w.root.join("s.sh"), false);
    let (_, e) = w.sh(script);
    assert!(!skipped(&e) && e.contains("s.sh changed"), "{e}");
}

#[test]
fn a_step_that_chmods_reruns_in_a_fresh_checkout() {
    let w = Ws::new("chmodfresh");
    w.write("s.sh", "echo hi\n");
    let script = "chmod +x s.sh";
    let (c, e) = w.sh(script);
    assert_eq!(c, 0, "{e}");
    // A fresh checkout has the same bytes, without the mode the step produced.
    set_exec(&w.root.join("s.sh"), false);
    let (_, e) = w.sh(script);
    assert!(!skipped(&e) && e.contains("output s.sh changed"), "{e}");
}

#[test]
fn upgrading_reruns_executables_once() {
    let w = Ws::new("upgrade");
    w.write("s.sh", "echo hi\n");
    set_exec(&w.root.join("s.sh"), true);
    let script = "cat s.sh > /dev/null";
    assert_eq!(w.sh(script).0, 0);
    assert!(skipped(&w.sh(script).1));
    // A proof written before the bit was part of the id holds `f:` for this executable.
    let store = w.root.with_file_name(format!(
        "{}-store",
        w.root.file_name().unwrap().to_string_lossy()
    ));
    let file = store.join("proofs").join("t.json");
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for p in v["proofs"].as_array_mut().unwrap() {
        for input in p["inputs"].as_array_mut().unwrap() {
            if input["path"] == "s.sh" {
                let id = input["id"].as_str().unwrap().replacen("x:", "f:", 1);
                input["id"] = id.into();
            }
        }
    }
    fs::write(&file, serde_json::to_vec(&v).unwrap()).unwrap();
    let (_, e) = w.sh(script);
    assert!(
        !skipped(&e) && e.contains("s.sh changed"),
        "it reruns once: {e}"
    );
    assert!(skipped(&w.sh(script).1), "and then skips");
}

#[test]
fn retargeting_a_written_through_link_reruns() {
    let w = Ws::new("retarget-write");
    w.write("one", "one");
    w.write("two", "two");
    std::os::unix::fs::symlink("one", w.root.join("link")).unwrap();
    let script = "echo x > link";
    assert_eq!(w.sh(script).0, 0);
    fs::remove_file(w.root.join("link")).unwrap();
    std::os::unix::fs::symlink("two", w.root.join("link")).unwrap();
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn retargeting_a_written_through_directory_link_reruns() {
    let w = Ws::new("retarget-directory");
    w.write("sub/keep", "x");
    w.write("other/keep", "x");
    std::os::unix::fs::symlink("sub", w.root.join("link")).unwrap();
    let script = "echo x > link/f";
    assert_eq!(w.sh(script).0, 0);
    fs::remove_file(w.root.join("link")).unwrap();
    std::os::unix::fs::symlink("other", w.root.join("link")).unwrap();
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn write_through_link_dotdot_does_not_hide_a_different_input() {
    let w = Ws::new("dotdot-real-input");
    w.write("sub/inner/keep", "k");
    w.write("out", "old");
    std::os::unix::fs::symlink("sub/inner", w.root.join("link")).unwrap();
    let script = "cat out >/dev/null; echo x > link/../out";
    assert_eq!(w.sh(script).0, 0);
    w.write("out", "new");
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn mkdir_through_link_dotdot_does_not_hide_a_different_directory_input() {
    let w = Ws::new("mkdir-dotdot-input");
    w.write("sub/inner/keep", "k");
    w.write("gen/config", "old");
    std::os::unix::fs::symlink("sub/inner", w.root.join("link")).unwrap();
    let script = "mkdir link/../gen; cat gen/config > out.txt";
    assert_eq!(w.sh(script).0, 0);
    w.write("gen/config", "new");
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn proc_cwd_alias_reads_recheck_the_actual_file() {
    for (name, script) in [
        ("self", "cat /proc/self/cwd/in.txt >/dev/null"),
        ("thread", "cat /proc/thread-self/cwd/in.txt >/dev/null"),
        ("root", "cat /proc/thread-self/root$PWD/in.txt >/dev/null"),
        ("task", "cat /proc/$$/task/$$/cwd/in.txt >/dev/null"),
        ("dotdot", "cat /proc/self/../$$/cwd/in.txt >/dev/null"),
        (
            "relative",
            "P=$$; (cd /proc && cat $P/cwd/in.txt >/dev/null)",
        ),
    ] {
        let w = Ws::new(&format!("proc-{name}"));
        let (status, first) = w.sh(script);
        assert_eq!(status, 0, "{name}: {first}");
        assert!(first.contains("stoop: recorded "), "{name}: {first}");
        w.write("in.txt", "changed");
        let (_, second) = w.sh(script);
        assert!(!skipped(&second), "{name}: {second}");
    }
}

#[test]
fn proc_thread_cwd_write_is_recorded_as_output() {
    let w = Ws::new("proc-thread-write");
    let script = "cat in.txt > /proc/thread-self/cwd/out.txt";
    assert_eq!(w.sh(script).0, 0);
    fs::remove_file(w.root.join("out.txt")).unwrap();
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn same_process_chdir_then_relative_open_is_tracked() {
    let w = Ws::new("chdir-relative");
    w.write("sub/f", "old");
    let script = "cd sub; : < f";
    assert_eq!(w.sh(script).0, 0);
    w.write("sub/f", "new");
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn process_substitution_is_recordable() {
    let w = Ws::new("process-substitution");
    let (status, err) = w.sh("bash -c 'cat <(echo hello) >/dev/null'");
    assert_eq!(status, 0, "{err}");
    assert!(err.contains("stoop: recorded"), "{err}");
}

#[test]
fn reopened_regular_descriptor_is_recorded() {
    let w = Ws::new("regular-descriptor");
    let script = "exec 3< in.txt; cat /proc/self/fd/3 >/dev/null";
    let (status, first) = w.sh(script);
    assert_eq!(status, 0, "{first}");
    assert!(first.contains("stoop: recorded"), "{first}");
    w.write("in.txt", "changed");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn cargo_build_with_jobserver_descriptors_is_recordable() {
    let w = Ws::new("cargo-jobserver");
    w.write(
        "Cargo.toml",
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    w.write("src/main.rs", "fn main() {}\n");
    w.write(".stoopignore", "target/\n");
    let (status, err) = w.sh("cargo build --offline");
    assert_eq!(status, 0, "{err}");
    assert!(err.contains("stoop: recorded"), "{err}");
}

#[test]
fn changing_a_repository_shebang_interpreter_reruns() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("shebang-interpreter");
    fs::copy("/bin/sh", w.root.join("interp")).unwrap();
    w.write("script", "#!./interp\necho hello\n");
    fs::set_permissions(w.root.join("script"), fs::Permissions::from_mode(0o755)).unwrap();
    let script = "./script";
    let (status, err) = w.sh(script);
    assert_eq!(status, 0, "{err}");
    assert!(skipped(&w.sh(script).1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("interp"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    let (_, err) = w.sh(script);
    assert!(!skipped(&err), "{err}");
}

#[test]
fn outside_symlink_to_proc_self_cwd_uses_tracee_directory() {
    let w = Ws::new("proc-symlink-cwd");
    w.write("sub/config.txt", "old");
    let alias = std::env::temp_dir().join(format!("stoop-proc-cwd-{}", std::process::id()));
    let _ = fs::remove_file(&alias);
    std::os::unix::fs::symlink("/proc/self/cwd", &alias).unwrap();
    let script = format!("cd sub && cat {}/config.txt >/dev/null", alias.display());
    let (status, first) = w.sh(&script);
    assert_eq!(status, 0, "{first}");
    w.write("sub/config.txt", "new");
    let (_, second) = w.sh(&script);
    let _ = fs::remove_file(alias);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn nested_shebang_interpreter_changes_rerun() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("nested-shebang");
    fs::copy("/bin/sh", w.root.join("interp")).unwrap();
    w.write("wrap", "#!./interp\necho wrapped\n");
    w.write("script", "#!./wrap\n");
    for name in ["wrap", "script"] {
        fs::set_permissions(w.root.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(w.sh("./script").0, 0);
    assert!(skipped(&w.sh("./script").1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("interp"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(!skipped(&w.sh("./script").1));
}

#[test]
fn relative_shebang_interpreter_is_resolved_from_the_tracee_cwd() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("shebang-relative-cwd");
    w.write("sub/keep", "keep");
    fs::copy("/bin/sh", w.root.join("sub/interp")).unwrap();
    w.write("script", "#!./interp\necho hello\n");
    fs::set_permissions(w.root.join("script"), fs::Permissions::from_mode(0o755)).unwrap();
    let command = "cd sub && ../script";
    assert_eq!(w.sh(command).0, 0);
    assert!(skipped(&w.sh(command).1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("sub/interp"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(!skipped(&w.sh(command).1));
}

#[test]
fn changing_an_in_repository_elf_loader_reruns() {
    use std::io::Write;
    let w = Ws::new("elf-loader");
    let loader = if cfg!(target_arch = "x86_64") {
        "/lib64/ld-linux-x86-64.so.2"
    } else {
        "/lib/ld-linux-aarch64.so.1"
    };
    fs::copy(loader, w.root.join("myld.so")).unwrap();
    w.write("main.c", "int main(void) { return 0; }\n");
    let linker = format!("-Wl,--dynamic-linker={}", w.root.join("myld.so").display());
    let build = Command::new("cc")
        .current_dir(&w.root)
        .args(["main.c", "-o", "program", &linker])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert_eq!(w.sh("./program").0, 0);
    assert!(skipped(&w.sh("./program").1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("myld.so"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(!skipped(&w.sh("./program").1));
}

#[test]
fn retargeting_a_directory_to_proc_cwd_invalidates_magic_epoch() {
    let w = Ws::new("magic-epoch");
    w.write("sub/config.txt", "old");
    let script =
        "cd sub && mkdir d && cat d/x; rm -r d && ln -s /proc/self/cwd d && cat d/config.txt";
    let (status, first) = w.sh(script);
    assert_eq!(status, 0, "{first}");
    w.write("sub/config.txt", "new");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn final_component_symlink_to_proc_cwd_is_not_skipped_by_fast_path() {
    let w = Ws::new("magic-final-link");
    w.write("sub/config.txt", "old");
    let script = "cd sub && ln -s /proc/self/cwd/config.txt x && test -e y; cat x";
    let (status, first) = w.sh(script);
    assert_eq!(status, 0, "{first}");
    w.write("sub/config.txt", "new");
    let (_, second) = w.sh(script);
    assert!(!skipped(&second), "{second}");
}

#[test]
fn fexecve_script_tracks_repository_shebang_interpreter() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let w = Ws::new("fexecve-script");
    fs::copy("/bin/sh", w.root.join("interp")).unwrap();
    w.write("script", "#!./interp\necho hello\n");
    fs::set_permissions(w.root.join("script"), fs::Permissions::from_mode(0o755)).unwrap();
    let command = "python3 -c 'import os; f=os.open(\"script\", os.O_RDONLY); os.set_inheritable(f, True); os.execve(f, [\"script\"], os.environ)'";
    let (status, first) = w.sh(command);
    assert_eq!(status, 0, "{first}");
    assert!(skipped(&w.sh(command).1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("interp"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(!skipped(&w.sh(command).1));
}

#[test]
fn fexecve_elf_tracks_repository_loader() {
    use std::io::Write;
    let w = Ws::new("fexecve-elf");
    let loader = if cfg!(target_arch = "x86_64") {
        "/lib64/ld-linux-x86-64.so.2"
    } else {
        "/lib/ld-linux-aarch64.so.1"
    };
    fs::copy(loader, w.root.join("myld.so")).unwrap();
    w.write("main.c", "int main(void) { return 0; }\n");
    let linker = format!("-Wl,--dynamic-linker={}", w.root.join("myld.so").display());
    let build = Command::new("cc")
        .current_dir(&w.root)
        .args(["main.c", "-o", "program", &linker])
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let command = "python3 -c 'import os; f=os.open(\"program\", os.O_RDONLY); os.execve(f, [\"program\"], os.environ)'";
    let (status, first) = w.sh(command);
    assert_eq!(status, 0, "{first}");
    assert!(skipped(&w.sh(command).1));
    fs::OpenOptions::new()
        .append(true)
        .open(w.root.join("myld.so"))
        .unwrap()
        .write_all(&[0])
        .unwrap();
    assert!(!skipped(&w.sh(command).1));
}

#[allow(dead_code)]
fn _unused(_: &Path) {}

//! Review controls for outside misses, kernel interpreters, and unnamed datagrams.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

mod support;
mod units_common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use units_common::*;

static NEXT: AtomicUsize = AtomicUsize::new(0);
const SPLIT: (&str, &str) = ("STOOP_SPLIT", "1");

struct Outside(PathBuf);
impl Outside {
    fn new() -> Self {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "stoop-review-floor-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(dir.join("pad")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        assert!(
            !["/tmp", "/var/tmp", "/run", "/var/run", "/proc", "/sys", "/dev"]
                .iter()
                .any(|prefix| dir.starts_with(prefix)),
            "outside fixture must not be under a default ignore: {}",
            dir.display()
        );
        Self(dir)
    }
}
impl Drop for Outside {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn action(s: &Suite, body: &str) {
    s.executable("action", &format!("#!/usr/bin/python3\n{body}\n"));
}
fn runner(s: &Suite) {
    let original = include_str!("fixtures/hook/t");
    let needle = "\tnote \"ran=$1\"\n";
    assert_eq!(original.matches(needle).count(), 1);
    s.executable(
        "t",
        &original.replace(
            needle,
            concat!(
        "\tnote \"ran=$1\"\n",
        "\tif [ \"$1\" = tests/b.t ]; then ./action || { note \"failed=$1\"; STATUS=1; }; fi\n",
    ),
        ),
    );
}
fn count(s: &Suite, unit: &str) -> usize {
    s.bundle()
        .and_then(|v| v["units"][unit].as_array().map(Vec::len))
        .unwrap_or(0)
}
fn ok(out: &std::process::Output) {
    assert_eq!(code(out), 0, "{}", text(&out.stderr));
}
fn check_direct_failure(s: &Suite, env: &[(&str, &str)]) {
    s.write("tests/a.t", "src/shared.src\n\n");
    let direct = s.direct(&s.root, &[], env);
    assert_eq!(code(&direct), 1, "{}", text(&direct.stderr));
    s.clear_log();
    let run = s.hook(env);
    assert_eq!(
        code(&run),
        1,
        "a changed run must not omit the failing unit: {}",
        text(&run.stderr)
    );
}

fn final_only_appearance(kind: &str) {
    let s = Suite::new();
    let outside = Outside::new();
    let candidate = match kind {
        "ordinary" => {
            fs::create_dir(outside.0.join("real")).unwrap();
            std::os::unix::fs::symlink("real", outside.0.join("alias")).unwrap();
            outside.0.join("alias/item")
        }
        "dotdot" => outside.0.join("pad/../item"),
        "dangling" => {
            let link = outside.0.join("link");
            std::os::unix::fs::symlink("target", &link).unwrap();
            link
        }
        "enotdir" => {
            fs::write(outside.0.join("block"), "not a directory").unwrap();
            outside.0.join("block/item")
        }
        _ => unreachable!(),
    };
    runner(&s);
    action(
        &s,
        r#"import os, sys, time
present=os.path.isfile(os.environ['FLOOR_PATH'])
if os.environ.get('STOOP_UNITS') == 'tests/b.t':
 open(os.environ['FLOOR_READY'], 'w').close()
 for _ in range(1500):
  if os.path.exists(os.environ['FLOOR_RELEASE']): break
  time.sleep(.01)
 else: raise RuntimeError('fixture timed out')
sys.exit(int(present))"#,
    );
    let ready = s.outside.join("ready");
    let release = s.outside.join("release");
    let env = [
        SPLIT,
        ("FLOOR_PATH", candidate.to_str().unwrap()),
        ("FLOOR_READY", ready.to_str().unwrap()),
        ("FLOOR_RELEASE", release.to_str().unwrap()),
    ];
    let writer = std::thread::spawn({
        let ready = ready.clone();
        let release = release.clone();
        let path = candidate.clone();
        let kind = kind.to_owned();
        move || {
            for _ in 0..1500 {
                if ready.exists() {
                    if kind == "enotdir" {
                        fs::remove_file(path.parent().unwrap()).unwrap();
                        fs::create_dir(path.parent().unwrap()).unwrap();
                    }
                    fs::write(path, "new").unwrap();
                    fs::write(release, "ok").unwrap();
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            panic!("unit did not complete its first lookup");
        }
    });
    let warm = s.hook(&env);
    writer.join().unwrap();
    ok(&warm);
    assert!(candidate.exists());
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "a final-only appearance must not leave a proof: {}",
        text(&warm.stderr)
    );
    assert!(
        text(&warm.stderr).contains("not recorded for tests/b.t"),
        "{}",
        text(&warm.stderr)
    );
    check_direct_failure(&s, &env);
}

#[test]
fn review_ordinary_miss_appears_after_last_lookup() {
    final_only_appearance("ordinary");
}
#[test]
fn review_dotdot_miss_appears_after_last_lookup() {
    final_only_appearance("dotdot");
}
#[test]
fn review_enotdir_miss_appears_after_last_lookup() {
    final_only_appearance("enotdir");
}

#[test]
fn review_dangling_target_appears_after_last_lookup() {
    final_only_appearance("dangling");
}

#[test]
fn review_dangling_outside_link_cannot_leave_a_proof() {
    let s = Suite::new();
    let outside = Outside::new();
    let link = outside.0.join("link");
    let target = outside.0.join("target");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    runner(&s);
    action(
        &s,
        "import os,sys\nsys.exit(int(os.path.isfile(os.environ['FLOOR_PATH'])))",
    );
    let env = [SPLIT, ("FLOOR_PATH", link.to_str().unwrap())];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "dangling link must not leave a proof: {}",
        text(&warm.stderr)
    );
    assert!(
        text(&warm.stderr).contains("not recorded for tests/b.t"),
        "{}",
        text(&warm.stderr)
    );
    fs::write(target, "created").unwrap();
    check_direct_failure(&s, &env);
}

#[test]
fn review_non_utf8_outside_misses_are_not_recorded() {
    for dotdot in [false, true] {
        let s = Suite::new();
        let outside = Outside::new();
        runner(&s);
        action(&s, "import os\np=os.fsencode(os.environ['FLOOR_PATH'])+b'/missing-\\xff'\nassert not os.path.exists(p)");
        let dir = if dotdot {
            outside.0.join("pad/..")
        } else {
            outside.0.clone()
        };
        let env = [SPLIT, ("FLOOR_PATH", dir.to_str().unwrap())];
        let out = s.hook(&env);
        ok(&out);
        assert_eq!(
            count(&s, "tests/b.t"),
            0,
            "non-UTF-8 miss must refuse: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("not valid UTF-8"),
            "{}",
            text(&out.stderr)
        );
    }
}

#[test]
fn review_kernel_shebang_through_dotdot_cannot_leave_a_proof() {
    let s = Suite::new();
    let outside = Outside::new();
    let source = outside.0.join("loader.c");
    fs::write(&source, "int main(void) { return FLOOR_CODE; }\n").unwrap();
    for (name, define) in [
        ("loader", "-DFLOOR_CODE=0"),
        ("fail-loader", "-DFLOOR_CODE=1"),
    ] {
        let cc = spawning(|| {
            support::command("cc")
                .args([define, "-o"])
                .arg(outside.0.join(name))
                .arg(&source)
                .output()
        })
        .unwrap();
        assert!(cc.status.success(), "{}", text(&cc.stderr));
    }
    let loader = outside.0.join("pad/../loader");
    runner(&s);
    s.executable("action", &format!("#!{}\n", loader.display()));
    let env = [SPLIT];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/a.t"),
        1,
        "completion must have recorded a unit: {}",
        text(&warm.stderr)
    );
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "kernel-loaded dotdot interpreter must not leave a proof: {}",
        text(&warm.stderr)
    );
    assert!(
        text(&warm.stderr).contains("not recorded for tests/b.t"),
        "{}",
        text(&warm.stderr)
    );
    fs::rename(outside.0.join("fail-loader"), outside.0.join("loader")).unwrap();
    check_direct_failure(&s, &env);
}

#[test]
fn review_connected_sendmsg_with_zero_name_length_keeps_a_proof() {
    let common = r#"import ctypes as c, socket
class Iov(c.Structure): _fields_=[('base',c.c_void_p),('len',c.c_size_t)]
class Msg(c.Structure): _fields_=[('name',c.c_void_p),('namelen',c.c_uint),('iov',c.POINTER(Iov)),('iovlen',c.c_size_t),('control',c.c_void_p),('controllen',c.c_size_t),('flags',c.c_int)]
left,right=socket.socketpair(type=socket.SOCK_DGRAM)
body=c.create_string_buffer(b'x'); iov=Iov(c.addressof(body),1); name=c.create_string_buffer(b'x')
lib=c.CDLL(None)"#;
    for script in [
        "assert lib.sendto(left.fileno(),body,1,0,None,16)==1",
        "msg=Msg(None,16,c.pointer(iov),1,None,0,0)\nassert lib.sendmsg(left.fileno(),c.byref(msg),0)==1",
        "msg=Msg(c.addressof(name),0,c.pointer(iov),1,None,0,0)\nassert lib.sendmsg(left.fileno(),c.byref(msg),0)==1",
        "assert lib.sendto(left.fileno(),body,1,0,c.addressof(name),0)==1",
    ] {
        let s = Suite::new();
        let original = include_str!("fixtures/hook/t");
        let needle = "\tnote \"ran=$1\"\n";
        s.executable("t", &original.replace(needle, "\tnote \"ran=$1\"\n\tif [ \"$TESTS\" = 1 ] && [ \"$1\" = tests/a.t ]; then ./action || STATUS=1; fi\n"));
        action(&s, &format!("{common}\n{script}\nassert right.recv(1)==b'x'"));
        let out = s.hook(&[SPLIT]);
        ok(&out);
        assert!(
            count(&s, "tests/a.t") > 0,
            "unnamed connected send must retain proof for {script}: {}",
            text(&out.stderr)
        );
    }
}

#[test]
fn review_ignored_or_existing_link_targets_keep_a_proof() {
    for ignored in [false, true] {
        let s = Suite::new();
        let outside = Outside::new();
        let link = outside.0.join("link");
        let target = if ignored {
            s.outside.join("ignored-missing-target")
        } else {
            let target = outside.0.join("existing-target");
            fs::write(&target, "present").unwrap();
            target
        };
        std::os::unix::fs::symlink(target, &link).unwrap();
        runner(&s);
        action(&s, "import os\nos.path.exists(os.environ['FLOOR_PATH'])");
        let env = [SPLIT, ("FLOOR_PATH", link.to_str().unwrap())];
        let out = s.hook(&env);
        ok(&out);
        assert!(
            count(&s, "tests/b.t") > 0,
            "existing or ignored targets must retain a proof: {}",
            text(&out.stderr)
        );
    }
}

struct RestoreMode(PathBuf);
impl Drop for RestoreMode {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

#[test]
fn review_unreadable_at_proof_refuses() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let s = Suite::new();
    let outside = Outside::new();
    let dir = outside.0.join("locked");
    fs::create_dir(&dir).unwrap();
    let _restore = RestoreMode(dir.clone());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    let target = dir.join("missing");
    runner(&s);
    action(
        &s,
        "import os\ntry: os.stat(os.environ['FLOOR_PATH'])\nexcept OSError: pass",
    );
    let env = [SPLIT, ("FLOOR_PATH", target.to_str().unwrap())];
    let out = s.hook(&env);
    ok(&out);
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "an unreadable miss cannot prove absence: {}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains("not recorded for tests/b.t"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains("could not verify"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn review_absent_miss_becomes_unreadable_at_decision() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let s = Suite::new();
    let outside = Outside::new();
    let dir = outside.0.join("locked");
    fs::create_dir(&dir).unwrap();
    let _restore = RestoreMode(dir.clone());
    let target = dir.join("missing");
    runner(&s);
    action(&s, "import os,sys\ntry: os.stat(os.environ['FLOOR_PATH'])\nexcept FileNotFoundError: sys.exit(0)\nexcept PermissionError: sys.exit(1)\nsys.exit(1)");
    let env = [SPLIT, ("FLOOR_PATH", target.to_str().unwrap())];
    let warm = s.hook(&env);
    ok(&warm);
    assert!(
        count(&s, "tests/b.t") > 0,
        "the missing path must initially be recorded: {}",
        text(&warm.stderr)
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
    s.write("tests/a.t", "src/shared.src\n\n");
    let direct = s.direct(&s.root, &[], &env);
    assert_eq!(code(&direct), 1, "{}", text(&direct.stderr));
    let out = s.hook(&env);
    assert_eq!(code(&out), 1, "{}", text(&out.stderr));
    assert!(
        text(&out.stderr).contains("could not verify"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn review_absent_miss_becomes_unreadable_before_final_check() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let s = Suite::new();
    let outside = Outside::new();
    let dir = outside.0.join("locked");
    fs::create_dir(&dir).unwrap();
    let _restore = RestoreMode(dir.clone());
    std::os::unix::fs::symlink("locked", outside.0.join("alias")).unwrap();
    let target = outside.0.join("alias/missing");
    let ready = s.outside.join("ready");
    let release = s.outside.join("release");
    runner(&s);
    action(
        &s,
        r#"import os, time
try: os.stat(os.environ['FLOOR_PATH'])
except FileNotFoundError: pass
if os.environ.get('STOOP_UNITS') == 'tests/b.t':
 open(os.environ['FLOOR_READY'], 'w').close()
 for _ in range(1500):
  if os.path.exists(os.environ['FLOOR_RELEASE']): break
  time.sleep(.01)
 else: raise RuntimeError('fixture timed out')"#,
    );
    let env = [
        SPLIT,
        ("FLOOR_PATH", target.to_str().unwrap()),
        ("FLOOR_READY", ready.to_str().unwrap()),
        ("FLOOR_RELEASE", release.to_str().unwrap()),
    ];
    let worker_ready = ready.clone();
    let worker_release = release.clone();
    let worker = std::thread::spawn(move || {
        for _ in 0..1500 {
            if worker_ready.exists() {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
                fs::write(worker_release, "ok").unwrap();
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("unit did not complete its first lookup");
    });
    let out = s.hook(&env);
    worker.join().unwrap();
    ok(&out);
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "the final check cannot prove absence: {}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains("not recorded for tests/b.t"),
        "{}",
        text(&out.stderr)
    );
    assert!(
        text(&out.stderr).contains("could not verify"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn review_kernel_elf_interpreter_through_dotdot_cannot_leave_a_proof() {
    let s = Suite::new();
    let outside = Outside::new();
    let report = spawning(|| support::command("readelf").args(["-l", "/bin/sh"]).output()).unwrap();
    assert!(report.status.success(), "{}", text(&report.stderr));
    let report = text(&report.stdout);
    let interpreter = report
        .lines()
        .find_map(|line| line.split_once("Requesting program interpreter:"))
        .map(|(_, path)| path.trim().trim_end_matches(']'))
        .expect("the system shell names its ELF interpreter");
    let loader = outside.0.join("loader");
    std::os::unix::fs::symlink(interpreter, &loader).unwrap();
    let raw = outside.0.join("pad/../loader");
    let source = outside.0.join("program.c");
    fs::write(&source, "int main(void) { return 0; }\n").unwrap();
    let cc = spawning(|| {
        support::command("cc")
            .arg(&source)
            .arg(format!("-Wl,--dynamic-linker={}", raw.display()))
            .arg("-o")
            .arg(s.path("action"))
            .output()
    })
    .unwrap();
    assert!(cc.status.success(), "{}", text(&cc.stderr));
    runner(&s);
    let env = [SPLIT];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/a.t"),
        1,
        "completion must have recorded a unit: {}",
        text(&warm.stderr)
    );
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "kernel-loaded dotdot ELF interpreter must not leave a proof: {}",
        text(&warm.stderr)
    );
    assert!(text(&warm.stderr).contains("not recorded for tests/b.t"));
    fs::remove_file(&loader).unwrap();
    std::os::unix::fs::symlink("/bin/false", &loader).unwrap();
    check_direct_failure(&s, &env);
}

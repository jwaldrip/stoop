//! Review controls for lossless observations and conservative outside walks.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

#[allow(dead_code)]
#[path = "../src/ignore.rs"]
mod fixture_ignore;
#[path = "fixture_ignore/mod.rs"]
mod pathutil;

mod support;
mod units_common;

use std::fs;
use std::os::unix::ffi::OsStringExt;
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
                "stoop-round2-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::create_dir_all(dir.join("pad")).unwrap();
        let dir = fs::canonicalize(dir).unwrap();
        pathutil::assert_not_default_ignored(&dir);
        Self(dir)
    }
}
impl Drop for Outside {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn runner(s: &Suite, action: &str) {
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
    s.executable("action", &format!("#!/usr/bin/python3\n{action}\n"));
}
fn count(s: &Suite, unit: &str) -> usize {
    s.bundle()
        .and_then(|v| v["units"][unit].as_array().map(Vec::len))
        .unwrap_or(0)
}
fn ok(out: &std::process::Output) {
    assert_eq!(
        code(out),
        0,
        "stdout: {}\nstderr: {}",
        text(&out.stdout),
        text(&out.stderr)
    );
}
fn full_failure_after_edit(s: &Suite, env: &[(&str, &str)]) {
    s.write("tests/a.t", "src/shared.src\n\n");
    let direct = s.direct(&s.root, &[], env);
    assert_eq!(code(&direct), 1, "{}", text(&direct.stderr));
    let out = s.hook(env);
    assert_eq!(
        code(&out),
        1,
        "a changed run must not omit b: {}",
        text(&out.stderr)
    );
}

const LINK_CALL: &str = r#"import ctypes, errno, os
libc=ctypes.CDLL(None,use_errno=True); libc.syscall.restype=ctypes.c_long
form=os.environ['FLOOR_FORM']; nr=ctypes.c_long(int(os.environ['FLOOR_NR'])); flags=int(os.environ['FLOOR_FLAGS'])
path=os.fsencode(os.environ['FLOOR_PATH']); buf=ctypes.create_string_buffer(4096); here=ctypes.c_long(-100)
argv,envp=(ctypes.c_char_p*2)(path,None),(ctypes.c_char_p*1)(None)
result={'readlinkat':lambda:libc.syscall(nr,here,path,buf,4096),
 'readlink':lambda:libc.syscall(nr,path,buf,4096), 'stat':lambda:libc.syscall(nr,path,buf),
 'fstatat':lambda:libc.syscall(nr,here,path,buf,flags), 'statx':lambda:libc.syscall(nr,here,path,flags,0x7ff,buf),
 'faccessat':lambda:libc.syscall(nr,here,path,0,flags), 'openat':lambda:libc.syscall(nr,here,path,flags,0),
 'open':lambda:libc.syscall(nr,path,flags,0), 'execveat':lambda:libc.syscall(nr,here,path,argv,envp,flags)}[form]()
code=ctypes.get_errno()
if os.environ['FLOOR_EXPECT']=='ok':
 assert result>=0, os.strerror(code)
 if form in ('openat','open'): os.close(result)
else:
 assert result == -1 and code == getattr(errno,os.environ['FLOOR_EXPECT']), (result,os.strerror(code))"#;

fn link_call(
    form: &str,
    nr: libc::c_long,
    flags: libc::c_int,
    suffix: &str,
    expect: &str,
    keeps: bool,
) {
    let s = Suite::new();
    let outside = Outside::new();
    let link = outside.0.join("link");
    std::os::unix::fs::symlink(outside.0.join("target"), &link).unwrap();
    runner(&s, LINK_CALL);
    let path = format!("{}{suffix}", link.display());
    let nr = nr.to_string();
    let flags = flags.to_string();
    let env = [
        SPLIT,
        ("FLOOR_PATH", path.as_str()),
        ("FLOOR_FORM", form),
        ("FLOOR_NR", nr.as_str()),
        ("FLOOR_FLAGS", flags.as_str()),
        ("FLOOR_EXPECT", expect),
    ];
    let out = s.hook(&env);
    ok(&out);
    assert_eq!(
        count(&s, "tests/b.t") > 0,
        keeps,
        "{form}{suffix}: {}",
        text(&out.stderr)
    );
    if !keeps {
        assert!(
            text(&out.stderr).contains("not recorded for tests/b.t"),
            "{}",
            text(&out.stderr)
        );
    }
}
macro_rules! link_case {
    ($name:ident, $form:expr, $nr:expr, $flags:expr, $suffix:expr, $expect:expr, $keeps:expr) => {
        #[test]
        fn $name() {
            link_call($form, $nr, $flags, $suffix, $expect, $keeps);
        }
    };
}
link_case!(
    round2_readlinkat_inspects_link,
    "readlinkat",
    libc::SYS_readlinkat,
    0,
    "",
    "ok",
    true
);
link_case!(
    round2_fstatat_nofollow_inspects_link,
    "fstatat",
    libc::SYS_newfstatat,
    libc::AT_SYMLINK_NOFOLLOW,
    "",
    "ok",
    true
);
link_case!(
    round2_statx_nofollow_inspects_link,
    "statx",
    libc::SYS_statx,
    libc::AT_SYMLINK_NOFOLLOW,
    "",
    "ok",
    true
);
link_case!(
    round2_faccessat2_nofollow_inspects_link,
    "faccessat",
    libc::SYS_faccessat2,
    libc::AT_SYMLINK_NOFOLLOW,
    "",
    "ok",
    true
);
link_case!(
    round2_openat_path_nofollow_inspects_link,
    "openat",
    libc::SYS_openat,
    libc::O_PATH | libc::O_NOFOLLOW,
    "",
    "ok",
    true
);
link_case!(
    round2_openat_nofollow_inspects_link,
    "openat",
    libc::SYS_openat,
    libc::O_NOFOLLOW,
    "",
    "ELOOP",
    true
);
link_case!(
    round2_execveat_nofollow_inspects_link,
    "execveat",
    libc::SYS_execveat,
    libc::AT_SYMLINK_NOFOLLOW,
    "",
    "ELOOP",
    true
);
#[cfg(target_arch = "x86_64")]
link_case!(
    round2_readlink_inspects_link,
    "readlink",
    libc::SYS_readlink,
    0,
    "",
    "ok",
    true
);
#[cfg(target_arch = "x86_64")]
link_case!(
    round2_lstat_inspects_link,
    "stat",
    libc::SYS_lstat,
    0,
    "",
    "ok",
    true
);
#[cfg(target_arch = "x86_64")]
link_case!(
    round2_open_nofollow_inspects_link,
    "open",
    libc::SYS_open,
    libc::O_NOFOLLOW,
    "",
    "ELOOP",
    true
);
link_case!(
    round2_fstatat_follow_refuses,
    "fstatat",
    libc::SYS_newfstatat,
    0,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_statx_follow_refuses,
    "statx",
    libc::SYS_statx,
    0,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_faccessat2_follow_refuses,
    "faccessat",
    libc::SYS_faccessat2,
    0,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_faccessat_ignores_junk_flags,
    "faccessat",
    libc::SYS_faccessat,
    libc::AT_SYMLINK_NOFOLLOW,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_openat_path_follow_refuses,
    "openat",
    libc::SYS_openat,
    libc::O_PATH,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_execveat_follow_refuses,
    "execveat",
    libc::SYS_execveat,
    0,
    "",
    "ENOENT",
    false
);
link_case!(
    round2_fstatat_slash_forces_follow,
    "fstatat",
    libc::SYS_newfstatat,
    libc::AT_SYMLINK_NOFOLLOW,
    "/",
    "ENOENT",
    false
);
link_case!(
    round2_readlinkat_dot_forces_follow,
    "readlinkat",
    libc::SYS_readlinkat,
    0,
    "/.",
    "ENOENT",
    false
);

fn nofollow_special_target(form: &str, nr: libc::c_long, flags: libc::c_int, cycle: bool) {
    let s = Suite::new();
    let outside = Outside::new();
    let link = outside.0.join("link");
    let target = outside.0.join("target");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    if cycle {
        std::os::unix::fs::symlink(&link, &target).unwrap();
    } else {
        let path = std::ffi::CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }
    runner(&s, LINK_CALL);
    if cycle {
        // Whole-command tracing keeps its existing link-walk behavior. Exercise
        // this control only in the individual unit launch.
        let script = fs::read_to_string(s.path("t")).unwrap();
        let full = "\tif [ \"$1\" = tests/b.t ]; then ./action";
        let unit = "\tif [ \"$TESTS\" = 1 ] && [ \"$1\" = tests/b.t ]; then ./action";
        assert_eq!(script.matches(full).count(), 1);
        s.executable("t", &script.replace(full, unit));
    }
    let path = link.to_str().unwrap();
    let nr = nr.to_string();
    let flags = flags.to_string();
    let env = [
        SPLIT,
        ("FLOOR_PATH", path),
        ("FLOOR_FORM", form),
        ("FLOOR_NR", nr.as_str()),
        ("FLOOR_FLAGS", flags.as_str()),
        ("FLOOR_EXPECT", if cycle { "ok" } else { "ELOOP" }),
    ];
    let out = s.hook(&env);
    ok(&out);
    assert!(
        count(&s, "tests/b.t") > 0,
        "an unfollowed link must not inspect its target: {}",
        text(&out.stderr)
    );
}

#[test]
fn round2_readlinkat_does_not_follow_a_link_cycle() {
    nofollow_special_target("readlinkat", libc::SYS_readlinkat, 0, true);
}

#[test]
fn round2_open_nofollow_does_not_read_a_fifo_target() {
    nofollow_special_target("openat", libc::SYS_openat, libc::O_NOFOLLOW, false);
}

#[test]
fn round2_final_link_cannot_cancel_enotdir_with_dotdot() {
    let s = Suite::new();
    let outside = Outside::new();
    let blocker = outside.0.join("blocker");
    fs::write(&blocker, "ordinary file").unwrap();
    fs::write(outside.0.join("payload"), "exists").unwrap();
    std::os::unix::fs::symlink(outside.0.join("blocker/../payload"), s.path("alias")).unwrap();
    assert_eq!(
        fs::metadata(s.path("alias")).unwrap_err().raw_os_error(),
        Some(libc::ENOTDIR)
    );
    runner(&s, "import os,sys\nsys.exit(int(os.path.isfile('alias')))");
    let env = [SPLIT];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "an incomplete link walk must refuse: {}",
        text(&warm.stderr)
    );
    fs::remove_file(&blocker).unwrap();
    fs::create_dir(blocker).unwrap();
    full_failure_after_edit(&s, &env);
}

fn symlink_target_directory_requirement(suffix: &str, directory: bool) {
    let s = Suite::new();
    let outside = Outside::new();
    let node = outside.0.join("node");
    if directory {
        fs::create_dir(&node).unwrap();
    } else {
        fs::write(&node, "ordinary file").unwrap();
    }
    let link = outside.0.join("link");
    std::os::unix::fs::symlink(format!("node{suffix}"), &link).unwrap();
    let requires_directory = !suffix.is_empty();
    if requires_directory && !directory {
        assert_eq!(
            fs::metadata(&link).unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
    } else {
        assert_eq!(fs::metadata(&link).unwrap().is_dir(), directory);
    }
    let action = if directory {
        "import os\nassert os.path.isdir(os.environ['FLOOR_LINK'])"
    } else {
        "import os,sys\nsys.exit(int(os.path.isdir(os.environ['FLOOR_LINK'])))"
    };
    runner(&s, action);
    let env = [SPLIT, ("FLOOR_LINK", link.to_str().unwrap())];
    let warm = s.hook(&env);
    ok(&warm);
    let keeps_proof = count(&s, "tests/b.t") > 0;
    assert_eq!(
        keeps_proof,
        directory || !requires_directory,
        "directory requirement on symlink target {suffix:?}: {}",
        text(&warm.stderr)
    );
    if requires_directory && !directory {
        fs::remove_file(&node).unwrap();
        fs::create_dir(&node).unwrap();
        full_failure_after_edit(&s, &env);
    }
}

#[test]
fn round3_symlink_target_trailing_slash_requires_directory() {
    symlink_target_directory_requirement("/", false);
}

#[test]
fn round3_symlink_target_final_dot_requires_directory() {
    symlink_target_directory_requirement("/.", false);
}

#[test]
fn round3_plain_file_symlink_target_keeps_proof() {
    symlink_target_directory_requirement("", false);
}

#[test]
fn round3_directory_symlink_target_final_dot_keeps_proof() {
    symlink_target_directory_requirement("/.", true);
}

#[test]
fn round2_five_shebangs_cannot_hide_elf_interpreter() {
    let s = Suite::new();
    let outside = Outside::new();
    let report = spawning(|| support::command("readelf").args(["-l", "/bin/sh"]).output()).unwrap();
    assert!(report.status.success(), "{}", text(&report.stderr));
    let report = text(&report.stdout);
    let interp = report
        .lines()
        .find_map(|line| line.split_once("Requesting program interpreter:"))
        .map(|(_, p)| p.trim().trim_end_matches(']'))
        .expect("native interpreter");
    let loader = outside.0.join("loader");
    std::os::unix::fs::symlink(interp, &loader).unwrap();
    let source = outside.0.join("program.c");
    fs::write(&source, "int main(void){return 0;}\n").unwrap();
    let raw = outside.0.join("pad/../loader");
    let cc = spawning(|| {
        support::command("cc")
            .arg(&source)
            .arg(format!("-Wl,--dynamic-linker={}", raw.display()))
            .arg("-o")
            .arg(s.path("elf-program"))
            .output()
    })
    .unwrap();
    assert!(cc.status.success(), "{}", text(&cc.stderr));
    runner(&s, "pass");
    for (from, to) in [
        ("action", "hop1"),
        ("hop1", "hop2"),
        ("hop2", "hop3"),
        ("hop3", "hop4"),
        ("hop4", "elf-program"),
    ] {
        s.executable(from, &format!("#!{}\n", s.path(to).display()));
    }
    let env = [SPLIT];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/a.t"),
        1,
        "completion precondition: {}",
        text(&warm.stderr)
    );
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "an uninspected interpreter chain must not leave a proof: {}",
        text(&warm.stderr)
    );
    fs::remove_file(&loader).unwrap();
    std::os::unix::fs::symlink("/bin/false", loader).unwrap();
    full_failure_after_edit(&s, &env);
}

#[test]
fn round2_non_utf8_lossy_ignore_reaches_unit_judgment() {
    let s = Suite::new();
    let outside = Outside::new();
    let raw = outside
        .0
        .join(std::ffi::OsString::from_vec(b"missing-\xff".to_vec()));
    let fake = raw.to_string_lossy().into_owned();
    s.write(".stoopignore", &format!("{fake}\n"));
    runner(&s,"import os,sys\np=os.fsencode(os.environ['FLOOR_DIR'])+b'/missing-\\xff'\nsys.exit(int(os.path.exists(p)))");
    let env = [SPLIT, ("FLOOR_DIR", outside.0.to_str().unwrap())];
    let warm = s.hook(&env);
    ok(&warm);
    assert_eq!(
        count(&s, "tests/b.t"),
        0,
        "raw invalid name must refuse: {}",
        text(&warm.stderr)
    );
    assert!(
        text(&warm.stderr).contains("not valid UTF-8"),
        "{}",
        text(&warm.stderr)
    );
    fs::write(raw, "now exists").unwrap();
    full_failure_after_edit(&s, &env);
}

//! Failing-first controls for the PR #59 review at fec93ac. Each test names the finding it guards
//! and fails on the code before that finding's fix. Positive controls in the same test pin the
//! behaviour the fix must keep.

use super::*;
use crate::ignore::Ignore;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{symlink, PermissionsExt};

fn scratch(name: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("stoop-witness-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    fs::canonicalize(&base).unwrap()
}

fn stat_of(path: &Path) -> identity::FileStat {
    identity::file_stat(&fs::symlink_metadata(path).unwrap())
}

fn landing(ino: u64, mode: u32) -> AtomicLanding {
    AtomicLanding {
        stat: identity::FileStat {
            dev: 1,
            ino,
            size: 1,
            mtime_ns: 1,
            ctime_ns: 1,
            mode,
        },
    }
}

fn rec_for<'a>(root: &Path, ignore: &'a Ignore) -> Rec<'a> {
    Rec {
        phys: Physical::new(root, root),
        footprint_phys: Physical::new(root, root),
        ignore,
        root: root.to_path_buf(),
        unit_floor: false,
        hashed: 0,
        read_budget: ReadBudget::default(),
        prior_binding: None,
        oid_epoch: None,
        link_walks: BTreeMap::new(),
        redirected_reads: HashSet::new(),
    }
}

fn tracer_for(rec: Rec<'_>) -> Tracer<'_> {
    Tracer {
        ops: HashMap::new(),
        cwds: HashMap::new(),
        magic_epoch: 0,
        magic_cache: HashMap::new(),
        pending_topology: HashSet::new(),
        pending_witness: HashMap::new(),
        pending_consumption: HashSet::new(),
        pending_connect: HashMap::new(),
        pending_openat2: HashMap::new(),
        pending_shim_open: HashMap::new(),
        shim_scope: None,
        pending_accept: HashSet::new(),
        pending_listener: HashSet::new(),
        consumption_fds: HashMap::new(),
        observe_consumption: false,
        consumption_candidates: None,
        shared_fds: false,
        confirmed_reads: HashMap::new(),
        landing_inodes: HashMap::new(),
        shared_context: false,
        shared_vm_tasks: HashSet::new(),
        shared_path_tasks: HashSet::new(),
        pending_path_shares: HashMap::new(),
        vfork_parents: HashMap::new(),
        pending_shared_clone: HashSet::new(),
        live_tasks: HashSet::new(),
        syscall: 0,
        allow_network: false,
        rec: Some(rec),
        execs: None,
        t: Trace::default(),
    }
}

fn connect_args(address: &[u8], len: usize) -> [u64; 6] {
    [0, address.as_ptr() as u64, len as u64, 0, 0, 0]
}

fn local_address(path: &[u8]) -> Vec<u8> {
    let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
    address.extend_from_slice(path);
    address
}

fn test_tid() -> i32 {
    unsafe { libc::syscall(libc::SYS_gettid) as i32 }
}

#[test]
fn name_service_connects_keep_the_existing_exemption() {
    let root = scratch("connect-name-service");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    for path in [
        &b"/var/run/nscd/socket\0"[..],
        &b"/run/nscd/socket\0"[..],
        &b"/run/systemd/resolve/io.systemd.Resolve\0"[..],
        &b"/run/systemd/userdb/io.systemd.DynamicUser\0"[..],
        &b"/run/systemd/userdb/io.systemd.Multiplexer\0"[..],
        &b"/run/systemd/userdb/io.systemd.NameServiceSwitch\0"[..],
    ] {
        let address = local_address(path);
        tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
        assert!(tracer.pending_connect.is_empty(), "{path:?}");
        assert!(
            tracer.t.unsound.is_empty(),
            "{path:?}: {:?}",
            tracer.t.unsound
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_rejects_an_abstract_address_before_exit() {
    let root = scratch("connect-abstract-guard");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let address = local_address(b"\0test");
    tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
    assert!(tracer.pending_connect.is_empty());
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("an abstract socket")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_rejects_address_lengths_above_the_inspection_limit() {
    let root = scratch("connect-length-guard");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let mut address = local_address(b"/missing\0");
    address.resize(129, 0);
    tracer.check_connect(test_tid(), &connect_args(&address, 129));
    assert!(tracer.pending_connect.is_empty());
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_rejects_a_short_address_read() {
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
    let memory = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(memory, libc::MAP_FAILED);
    let boundary = unsafe { (memory as *mut u8).add(page) };
    assert_eq!(
        unsafe { libc::mprotect(boundary.cast(), page, libc::PROT_NONE) },
        0
    );
    let address = unsafe { std::slice::from_raw_parts_mut(boundary.sub(3), 3) };
    address.copy_from_slice(&[
        (libc::AF_UNIX as u16).to_ne_bytes()[0],
        (libc::AF_UNIX as u16).to_ne_bytes()[1],
        b'x',
    ]);
    let root = scratch("connect-short-read");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    tracer.check_connect(test_tid(), &connect_args(address, 10));
    assert!(tracer.pending_connect.is_empty());
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    assert_eq!(unsafe { libc::munmap(memory, page * 2) }, 0);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_unresolvable_name_gets_the_local_refusal() {
    let root = scratch("connect-unresolvable");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let address = local_address(b"/proc/self/fd/999999/socket\0");
    tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
    assert!(tracer.pending_connect.is_empty());
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("it connected to a local service")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_process_relative_aliases_are_refused() {
    let root = scratch("connect-proc-self");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    for name in [
        &b"/proc/self/missing.sock\0"[..],
        &b"/proc/thread-self/missing.sock\0"[..],
    ] {
        let raw = PathBuf::from(OsString::from_vec(name[..name.len() - 1].to_vec()));
        assert!(tracer
            .map_magic_path(test_tid(), raw, Access::Look, false)
            .is_some());
        let address = local_address(name);
        tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
        assert!(tracer.pending_connect.is_empty());
    }
    assert_eq!(tracer.t.unsound.len(), 2);
    assert!(tracer
        .t
        .unsound
        .iter()
        .all(|reason| reason.contains("local service")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn numeric_proc_magic_socket_aliases_are_refused() {
    let root = scratch("connect-proc-numeric");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let directory = fs::File::open(&root).unwrap();
    for component in [
        "cwd".to_owned(),
        "root".to_owned(),
        format!("fd/{}", directory.as_raw_fd()),
    ] {
        let path = format!("/proc/{}/{component}/missing.sock\0", std::process::id());
        let address = local_address(path.as_bytes());
        tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
        assert!(tracer.pending_connect.is_empty(), "{path:?}");
    }
    assert_eq!(tracer.t.unsound.len(), 3);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_refuses_a_socket_that_appears_before_exit() {
    let root = scratch("connect-appeared");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let socket = root.join("s");
    let mut name = socket.as_os_str().as_bytes().to_vec();
    name.push(0);
    let address = local_address(&name);
    tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    tracer.finish_connect(test_tid(), Some(-(libc::ENOENT as i64)));
    assert!(tracer.t.socket_absences.is_empty());
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    drop(listener);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn replaced_and_drained_pending_connects_are_refused() {
    let root = scratch("connect-pending");
    let ignore = Ignore::new(&[], None, &[]);
    let address = local_address(b"/stoop-missing-pending.sock\0");
    let mut replaced = tracer_for(rec_for(&root, &ignore));
    replaced.check_connect(test_tid(), &connect_args(&address, address.len()));
    replaced.check_connect(test_tid(), &connect_args(&address, address.len()));
    assert!(replaced
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    let mut drained = tracer_for(rec_for(&root, &ignore));
    drained.check_connect(test_tid(), &connect_args(&address, address.len()));
    assert!(drained.pending_connect.contains_key(&test_tid()));
    let completed = drained.finish();
    assert!(completed
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn connect_address_and_working_directory_must_stay_identical() {
    let pending = PendingConnect {
        path: "/tmp/a".into(),
        what: "a".into(),
        address: 0,
        bytes: vec![1, 2, 3],
        cwd: Some("/tmp".into()),
    };
    assert!(connect_address_unchanged(
        &pending,
        Some(&[1, 2, 3]),
        Some(Path::new("/tmp"))
    ));
    assert!(!connect_address_unchanged(
        &pending,
        Some(&[1, 2, 4]),
        Some(Path::new("/tmp"))
    ));
    assert!(!connect_address_unchanged(
        &pending,
        Some(&[1, 2, 3]),
        Some(Path::new("/other"))
    ));
    assert!(!connect_address_unchanged(&pending, Some(&[1, 2, 3]), None));
    assert!(!connect_address_unchanged(
        &pending,
        None,
        Some(Path::new("/tmp"))
    ));
}

#[test]
fn changed_connect_address_is_refused_at_exit() {
    let root = scratch("connect-address-changed");
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let mut address = local_address(b"/stoop-absent-a.sock\0");
    tracer.check_connect(test_tid(), &connect_args(&address, address.len()));
    address[3] = b'x';
    tracer.finish_connect(test_tid(), Some(-(libc::ENOENT as i64)));
    assert!(tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service")));
    assert!(tracer.t.socket_absences.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn changed_relative_cwd_is_read_again_at_exit() {
    let root = scratch("connect-cwd-change");
    let first = root.join("a");
    let second = root.join("b");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    let a = CString::new(first.as_os_str().as_bytes()).unwrap();
    let b = CString::new(second.as_os_str().as_bytes()).unwrap();
    let address = local_address(b"missing.sock\0");
    let mut ready = [0; 2];
    let mut command = [0; 2];
    assert_eq!(unsafe { libc::pipe(ready.as_mut_ptr()) }, 0);
    assert_eq!(unsafe { libc::pipe(command.as_mut_ptr()) }, 0);
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            libc::close(ready[0]);
            libc::close(command[1]);
            if libc::chdir(a.as_ptr()) != 0 {
                libc::_exit(1);
            }
            let mut byte = 1u8;
            libc::write(ready[1], (&byte as *const u8).cast(), 1);
            libc::read(command[0], (&mut byte as *mut u8).cast(), 1);
            if libc::chdir(b.as_ptr()) != 0 {
                libc::_exit(2);
            }
            libc::write(ready[1], (&byte as *const u8).cast(), 1);
            libc::read(command[0], (&mut byte as *mut u8).cast(), 1);
            libc::_exit(0);
        }
    }
    unsafe {
        libc::close(ready[1]);
        libc::close(command[0]);
    }
    let mut byte = 0u8;
    assert_eq!(
        unsafe { libc::read(ready[0], (&mut byte as *mut u8).cast(), 1) },
        1
    );
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    tracer.check_connect(child, &connect_args(&address, address.len()));
    let had_pending = tracer.pending_connect.contains_key(&child);
    assert_eq!(
        unsafe { libc::write(command[1], (&byte as *const u8).cast(), 1) },
        1
    );
    assert_eq!(
        unsafe { libc::read(ready[0], (&mut byte as *mut u8).cast(), 1) },
        1
    );
    tracer.finish_connect(child, Some(-(libc::ENOENT as i64)));
    let no_fact = tracer.t.socket_absences.is_empty();
    let refused = tracer
        .t
        .unsound
        .iter()
        .any(|reason| reason.contains("local service"));
    assert_eq!(
        unsafe { libc::write(command[1], (&byte as *const u8).cast(), 1) },
        1
    );
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0);
    unsafe {
        libc::close(ready[0]);
        libc::close(command[1]);
    }
    assert!(had_pending, "the entry must be inspectable");
    assert!(no_fact && refused, "a changed cwd must be refused");
    fs::remove_dir_all(root).unwrap();
}

/// Hold a real tracee at an exit stop and vary each wait-status predicate independently.
fn traced_connect_exit(compat: bool) -> (u32, i64, Option<i64>, Option<i64>, Option<i64>) {
    let child = unsafe { libc::fork() };
    assert!(child >= 0);
    if child == 0 {
        unsafe {
            if libc::ptrace(libc::PTRACE_TRACEME as _, 0, 0, 0) < 0 {
                libc::_exit(126);
            }
            libc::kill(libc::getpid(), libc::SIGSTOP);
            #[cfg(target_arch = "x86_64")]
            if compat {
                std::arch::asm!("int 0x80", inlateout("rax") 20_i64 => _, options(nostack));
            } else {
                libc::syscall(libc::SYS_getpid);
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                let _ = compat;
                libc::syscall(libc::SYS_getpid);
            }
            libc::_exit(0);
        }
    }
    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert!(libc::WIFSTOPPED(status));
    assert_eq!(
        unsafe {
            libc::ptrace(
                libc::PTRACE_SETOPTIONS as _,
                child,
                0,
                libc::PTRACE_O_TRACESYSGOOD as libc::c_long,
            )
        },
        0
    );
    let expected = if compat { 0x4000_0003 } else { AUDIT_ARCH };
    let mut found = None;
    for _ in 0..32 {
        assert_eq!(
            unsafe { libc::ptrace(libc::PTRACE_SYSCALL as _, child, 0, 0) },
            0
        );
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        if !libc::WIFSTOPPED(status) {
            break;
        }
        if let Some((arch, result)) = syscall_exit_info(child) {
            if arch == expected {
                found = Some((
                    arch,
                    result,
                    syscall_exit_result_if_stopped(child, status),
                    syscall_exit_result_if_stopped(child, (libc::SIGTRAP | 0x80) << 8),
                    syscall_exit_result_if_stopped(child, (libc::SIGSTOP << 8) | 0x7f),
                ));
                break;
            }
        }
    }
    let _ = kill_and_reap(child);
    found.expect("the real tracee reached the requested syscall-exit architecture")
}

#[test]
fn connect_exit_requires_the_real_syscall_stop_status() {
    let (arch, result, stopped, not_stopped, wrong_signal) = traced_connect_exit(false);
    assert_eq!(arch, AUDIT_ARCH);
    assert_eq!(stopped, Some(result));
    assert_eq!(not_stopped, None);
    assert_eq!(wrong_signal, None);
}

#[cfg(target_arch = "x86_64")]
#[test]
fn connect_exit_rejects_a_compat_int80_architecture() {
    let (arch, _, stopped, _, _) = traced_connect_exit(true);
    assert_eq!(arch, 0x4000_0003);
    assert_eq!(stopped, None);
}

#[test]
fn unit_floor_dotdot_overflow_cannot_be_hidden_by_later_filtering() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-dotdot-overflow-{}", std::process::id()));
    let root = base.join("repo");
    let shadow = base.join("shadow");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(shadow.join("x")).unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    for index in 0..1026 {
        tracer.record_dotdot_miss(&shadow.join(format!("x/../missing-{index}")), Access::Look);
    }
    assert_eq!(tracer.t.dotdot_misses.len(), 1025);
    // Even if every retained candidate later appears, the unretained candidate refuses the unit.
    assert_eq!(
        tracer.t.unit_refusals,
        ["it looked for more than 1,024 missing paths outside the repository"]
    );
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unit_floor_dotdot_appearance_refuses_unless_created_by_the_launch() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-dotdot-appeared-{}", std::process::id()));
    let root = base.join("repo");
    let shadow = base.join("shadow");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(shadow.join("x")).unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    let missing = shadow.join("x/../appeared");
    tracer.record_dotdot_miss(&missing, Access::Look);
    fs::write(shadow.join("appeared"), b"outside writer").unwrap();
    tracer.record_dotdot_miss(&missing, Access::Look);
    fs::remove_file(shadow.join("appeared")).unwrap();
    assert_eq!(
        tracer.t.unit_refusals,
        [format!(
            "it saw {} appear during the run",
            missing.display()
        )]
    );

    tracer.t.unit_refusals.clear();
    let output = shadow.join("x/../output");
    tracer.record_dotdot_miss(&output, Access::Look);
    tracer.t.written.insert(output.clone());
    fs::write(shadow.join("output"), b"unit writer").unwrap();
    tracer.record_dotdot_miss(&output, Access::Look);
    assert!(tracer.t.unit_refusals.is_empty());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unit_floor_rejects_non_utf8_dotdot_misses_before_interning() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-dotdot-nonutf8-{}", std::process::id()));
    let root = base.join("repo");
    let shadow = base.join("shadow");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(shadow.join("x")).unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    let bad = std::ffi::OsString::from_vec(vec![b'n', 0xff]);
    tracer.record_dotdot_miss(&shadow.join("x/..").join(bad), Access::Look);
    assert!(tracer.t.dotdot_misses.is_empty());
    assert_eq!(tracer.t.unit_refusals, ["a traced path is not valid UTF-8"]);
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unit_floor_non_utf8_dotdot_does_not_match_lossy_ignore() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-dotdot-ignore-{}", std::process::id()));
    let root = base.join("repo");
    let shadow = base.join("shadow");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(shadow.join("x")).unwrap();
    let path = shadow
        .join("x/..")
        .join(std::ffi::OsString::from_vec(vec![b'n', 0xff]));
    let fake_ignore = path.to_string_lossy().into_owned();
    let ignore = Ignore::new(&[fake_ignore], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    tracer.record_dotdot_miss(&path, Access::Look);
    assert_eq!(tracer.t.unit_refusals, ["a traced path is not valid UTF-8"]);
    assert!(tracer.t.dotdot_misses.is_empty());
    let ancestor_ignore = Ignore::new(&[shadow.to_str().unwrap().to_owned()], None, &[]);
    let mut rec = rec_for(&root, &ancestor_ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    tracer.record_dotdot_miss(&path, Access::Look);
    assert!(
        tracer.t.unit_refusals.is_empty(),
        "a proven ignored ancestor is excluded"
    );
    assert!(tracer.t.dotdot_misses.is_empty());
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unit_floor_non_utf8_link_target_does_not_match_lossy_ignore() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-link-ignore-{}", std::process::id()));
    let root = base.join("repo");
    let shadow = base.join("shadow");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&shadow).unwrap();
    let target = shadow.join(std::ffi::OsString::from_vec(vec![b'n', 0xff]));
    let link = shadow.join("link");
    symlink(&target, &link).unwrap();
    let ignore = Ignore::new(&[target.to_string_lossy().into_owned()], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    tracer
        .map_magic_path(std::process::id() as i32, link.clone(), Access::Look, false)
        .unwrap();
    assert_eq!(tracer.t.link_misses.get(&target), Some(&link));
    let ancestor_ignore = Ignore::new(&[shadow.to_str().unwrap().to_owned()], None, &[]);
    let mut rec = rec_for(&root, &ancestor_ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    tracer
        .map_magic_path(std::process::id() as i32, link, Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "a proven ignored ancestor is excluded"
    );
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn unit_floor_marks_an_unreadable_name_that_later_appears() {
    let root = scratch("unreadable-appeared");
    let path = root.join("input");
    fs::write(&path, "now present").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut trace = Trace {
        seen: Some(HashMap::from([(
            path.clone(),
            identity::Observation {
                seen: Seen::Unreadable,
                route_physical: true,
                appeared: false,
            },
        )])),
        ..Trace::default()
    };
    record_touch(
        &mut trace,
        Some(&mut rec),
        path.clone(),
        true,
        false,
        false,
        true,
        true,
    );
    assert!(trace.seen.as_ref().unwrap()[&path].appeared);
    trace
        .seen
        .as_mut()
        .unwrap()
        .get_mut(&path)
        .unwrap()
        .appeared = false;
    rec.unit_floor = false;
    record_touch(
        &mut trace,
        Some(&mut rec),
        path.clone(),
        true,
        false,
        false,
        true,
        true,
    );
    assert!(!trace.seen.as_ref().unwrap()[&path].appeared);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unit_floor_tracks_only_missing_final_link_targets() {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target/tmp")
        .join(format!("stoop-link-misses-{}", std::process::id()));
    let root = base.join("repo");
    let outside = base.join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(&root, &ignore);
    rec.unit_floor = true;
    let mut tracer = tracer_for(rec);
    let pid = std::process::id() as i32;
    let link = outside.join("link");
    let missing = outside.join("missing");
    symlink(&missing, &link).unwrap();
    tracer
        .map_magic_path(pid, link.clone(), Access::Look, false)
        .unwrap();
    assert_eq!(tracer.t.link_misses.get(&missing), Some(&link));

    tracer.t.link_misses.clear();
    tracer
        .map_magic_path(pid, link.clone(), Access::Modify, false)
        .unwrap();
    assert!(tracer.t.link_misses.is_empty(), "writes are excluded");

    let existing = outside.join("existing");
    fs::write(&existing, "present").unwrap();
    let good_link = outside.join("good");
    symlink(&existing, &good_link).unwrap();
    tracer
        .map_magic_path(pid, good_link, Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "existing targets are excluded"
    );

    let parent = outside.join("parent");
    symlink(&outside, &parent).unwrap();
    tracer
        .map_magic_path(pid, parent.join("absent-child"), Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "parent links use ordinary misses"
    );

    let inside = outside.join("inside");
    symlink(root.join("missing"), &inside).unwrap();
    tracer
        .map_magic_path(pid, inside, Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "repository targets use normal inputs"
    );

    let ignored = outside.join("ignored");
    symlink(std::env::temp_dir().join("stoop-ignored-target"), &ignored).unwrap();
    tracer
        .map_magic_path(pid, ignored, Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "ignored targets are excluded"
    );

    let complex = outside.join("complex");
    symlink("missing-parent/../later", &complex).unwrap();
    tracer
        .map_magic_path(pid, complex.clone(), Access::Look, false)
        .unwrap();
    assert_eq!(
        tracer.t.link_misses.get(&outside.join("missing-parent")),
        Some(&complex),
        "the first missing component controls kernel resolution"
    );

    tracer.t.link_misses.clear();
    tracer.rec.as_mut().unwrap().unit_floor = false;
    tracer
        .map_magic_path(pid, link, Access::Look, false)
        .unwrap();
    assert!(
        tracer.t.link_misses.is_empty(),
        "whole launches are unchanged"
    );
    fs::remove_dir_all(base).unwrap();
}

/// Argument registers for a call whose path argument is `path` at index 1 and no dirfd.
fn path_args(path: &CString) -> [u64; 6] {
    let mut args = [0u64; 6];
    args[1] = path.as_ptr() as u64;
    args
}

/// Issue #255: an unnamed inode does not change a filesystem name, even on a failed open.
#[test]
fn anonymous_tmpfile_opens_add_nothing_to_the_write_footprint() {
    let root = scratch("tmpfile-footprint");
    let dir = root.join("dir");
    let file = root.join("file");
    let missing = root.join("missing");
    fs::create_dir(&dir).unwrap();
    fs::write(&file, b"existing").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let pid = std::process::id() as i32;

    for (path, flags) in [
        (
            &dir,
            libc::O_TMPFILE | libc::O_RDWR | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        ),
        (&dir, libc::O_TMPFILE | libc::O_WRONLY),
        (&missing, libc::O_TMPFILE | libc::O_WRONLY),
        (&file, libc::O_TMPFILE | libc::O_WRONLY),
        (&dir, libc::O_TMPFILE | libc::O_RDONLY),
    ] {
        let mut tracer = tracer_for(rec_for(&root, &ignore));
        let spelling = CString::new(path.as_os_str().as_bytes()).unwrap();
        let mut args = path_args(&spelling);
        args[2] = flags as u64;
        tracer.open(pid, &args, None, 1, Some(2));

        let footprint = &tracer.t.footprint;
        assert!(!footprint.unknown, "{path:?}, flags {flags:#x}");
        assert!(footprint.entries.is_empty(), "{path:?}, flags {flags:#x}");
        assert!(
            footprint.parent_inodes.is_empty() && footprint.inodes.is_empty(),
            "{path:?}, flags {flags:#x}"
        );
        assert!(
            !footprint.access_changed
                && !footprint.link_with_live_task
                && !footprint.dir_swap_seen
                && !footprint.received_descriptors,
            "{path:?}, flags {flags:#x}"
        );
        assert!(tracer.t.written.is_empty(), "{path:?}, flags {flags:#x}");
        assert!(
            tracer.t.file_command_writes.is_empty() && tracer.t.unsound.is_empty(),
            "{path:?}, flags {flags:#x}"
        );
        assert!(
            tracer.t.touched.contains_key(path),
            "directory lookup was lost for {path:?}, flags {flags:#x}"
        );
    }

    let created = dir.join("created");
    let spelling = CString::new(created.as_os_str().as_bytes()).unwrap();
    let mut args = path_args(&spelling);
    args[2] = (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL) as u64;
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    tracer.open(pid, &args, None, 1, Some(2));
    assert!(tracer.t.footprint.entries.contains(&created));
    assert!(tracer.t.written.contains(&created));
    assert!(tracer.t.file_command_writes.contains(&created));
    fs::remove_dir_all(root).unwrap();
}

/// Finding P2-3: withdrawing the landings under `d` must reach `d/f` even when `d.old` sorts
/// between `d` and `d/f`, and must keep `d.old`, `d0` and `e/f`, which are not descendants.
#[test]
fn descendant_landings_are_withdrawn_past_interleaved_sibling_names() {
    let root = Path::new("/repo");
    let mut trace = Trace::default();
    let mut inodes = HashMap::new();
    for (key, ino) in [("d.old", 2), ("d/f", 3), ("d0", 4), ("e/f", 5)] {
        trace
            .atomic_landings
            .insert(key.to_string(), landing(ino, 0o100644));
        inodes.insert((1, ino), key.to_string());
    }
    invalidate_landing_path(&mut trace, &mut inodes, root, &root.join("d"));
    let kept: Vec<&str> = trace.atomic_landings.keys().map(String::as_str).collect();
    assert_eq!(
        kept,
        ["d.old", "d0", "e/f"],
        "P2-3: a chmod of d must withdraw d/f past the sibling d.old"
    );
    assert!(
        !inodes.contains_key(&(1, 3)),
        "P2-3: the withdrawn inode is still mapped"
    );
}

/// Whether a prior bound to `phys` verifies when the pathname stat that chose its prefix is
/// `pathname`.
fn prior_verifies(root: &Path, phys: &Path, pathname: &fs::Metadata) -> bool {
    let ignore = Ignore::new(&[], None, &[]);
    let mut rec = rec_for(root, &ignore);
    rec.prior_binding = Some(PriorBinding {
        key: "f".into(),
        seen: Seen::File(stat_of(phys), identity::ReadHash::NotNeeded),
        verified: false,
    });
    let mut t = Trace::default();
    let _ = rec.prior_content_id(&mut t, phys, "f", pathname);
    rec.prior_binding.as_ref().unwrap().verified
}

/// Finding P2-4: the `f:`/`x:` prefix of a bound prior comes from the pathname stat, and the
/// witness must not verify when that stat disagrees with the bound descriptor, in either
/// direction. Both files hold the same bytes, so only the execute bit differs.
#[test]
fn a_bound_prior_needs_the_pathname_stat_that_chose_its_prefix() {
    let root = scratch("prior-bound");
    let f = root.join("f");
    let x = root.join("x");
    fs::write(&f, b"same\n").unwrap();
    fs::write(&x, b"same\n").unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(&x, fs::Permissions::from_mode(0o755)).unwrap();
    let f_meta = fs::symlink_metadata(&f).unwrap();
    let x_meta = fs::symlink_metadata(&x).unwrap();
    assert!(
        prior_verifies(&root, &f, &f_meta),
        "control: a pathname stat that agrees with the descriptor verifies"
    );
    assert!(
        !prior_verifies(&root, &f, &x_meta),
        "P2-4: an executable pathname stat must not verify a non-executable descriptor"
    );
    assert!(
        !prior_verifies(&root, &x, &f_meta),
        "P2-4: a non-executable pathname stat must not verify an executable descriptor"
    );
    fs::remove_dir_all(root).unwrap();
}

/// Finding P2-5: a witness lookup must not fill the legacy parent cache. Here the parent is
/// redirected after the lookup. The legacy writer must name the redirected parent, as it does
/// with no witness lookup at all.
#[test]
fn a_witness_lookup_leaves_the_legacy_parent_cache_as_it_was() {
    let build = |root: &Path| {
        fs::create_dir_all(root.join("d")).unwrap();
        fs::create_dir_all(root.join("d2")).unwrap();
        fs::write(root.join("d/f"), b"x").unwrap();
        fs::write(root.join("d2/f"), b"x").unwrap();
    };
    let redirect = |root: &Path| {
        fs::rename(root.join("d"), root.join("d-moved")).unwrap();
        symlink(root.join("d2"), root.join("d")).unwrap();
    };

    let control_root = scratch("parent-cache-control");
    build(&control_root);
    let ignore = Ignore::new(&[], None, &[]);
    let mut legacy = rec_for(&control_root, &ignore);
    redirect(&control_root);
    let mut t = Trace::default();
    assert_eq!(
        legacy
            .write(&mut t, &control_root.join("d/f"), false)
            .as_deref(),
        Some("d2/f"),
        "control: the legacy writer names the redirected parent"
    );

    let witness_root = scratch("parent-cache-witness");
    build(&witness_root);
    let mut tracer = tracer_for(rec_for(&witness_root, &ignore));
    tracer.topology_changed(0);
    assert_eq!(
        tracer.exact_key(&witness_root.join("d/f")).as_deref(),
        Some("d/f"),
        "control: the witness lookup names the parent before the redirect"
    );
    redirect(&witness_root);
    let rec = tracer.rec.as_mut().unwrap();
    assert_eq!(
        rec.write(&mut tracer.t, &witness_root.join("d/f"), false)
            .as_deref(),
        Some("d2/f"),
        "P2-5: a witness lookup refilled the legacy parent cache with the stale parent"
    );
    fs::remove_dir_all(control_root).unwrap();
    fs::remove_dir_all(witness_root).unwrap();
}

/// Finding P2-2: a read witness must name only an ordinary spelling. A `/proc` route and a
/// symlink that leads into `/proc` must not produce a candidate even though the resolver maps
/// both to the ordinary file. The ordinary absolute spelling is the control.
#[test]
fn a_read_witness_names_only_an_ordinary_spelling() {
    let root = scratch("route");
    let f = root.join("f");
    fs::write(&f, b"x").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    tracer.t.seen = Some(HashMap::from([(
        f.clone(),
        identity::Observation {
            seen: Seen::File(stat_of(&f), identity::ReadHash::NotNeeded),
            route_physical: true,
            appeared: false,
        },
    )]));
    let pid = std::process::id() as i32;

    let ordinary = CString::new(f.as_os_str().as_bytes()).unwrap();
    assert!(
        tracer
            .read_candidate(pid, &path_args(&ordinary), None, 1, &f)
            .is_some(),
        "control: an ordinary absolute spelling yields a candidate"
    );

    let proc_route = CString::new("/proc/self/cwd/f").unwrap();
    assert!(
        tracer
            .read_candidate(pid, &path_args(&proc_route), None, 1, &f)
            .is_none(),
        "P2-2: a /proc route must not yield a read witness"
    );

    let fd = fs::File::open(&f).unwrap();
    let alias = root.join("alias");
    symlink(format!("/proc/self/fd/{}", fd.as_raw_fd()), &alias).unwrap();
    let alias_spelling = CString::new(alias.as_os_str().as_bytes()).unwrap();
    assert!(
        tracer
            .read_candidate(pid, &path_args(&alias_spelling), None, 1, &f)
            .is_none(),
        "P2-2: a symlink into /proc must not yield a read witness under the ordinary name"
    );
    drop(fd);

    let other = root.join("g");
    fs::write(&other, b"y").unwrap();
    let other_spelling = CString::new(other.as_os_str().as_bytes()).unwrap();
    assert!(
        tracer
            .read_candidate(pid, &path_args(&other_spelling), None, 1, &f)
            .is_none(),
        "P2-2: a call that names another file than the witness path must not yield a candidate"
    );
    fs::remove_dir_all(root).unwrap();
}

/// Whether `rename_candidate` offers a rename witness for these operands and spellings.
fn rename_offered(
    tracer: &mut Tracer<'_>,
    pid: i32,
    args: &[u64; 6],
    source: &Path,
    target: &Path,
    metas: (&fs::Metadata, &fs::Metadata),
) -> bool {
    tracer
        .rename_candidate(
            pid,
            args,
            RenameOperation {
                from: (None, 1),
                to: (None, 2),
                flags: None,
                a: source,
                b: target,
                a_meta: Some(metas.0),
                b_meta: Some(metas.1),
            },
        )
        .is_some()
}

/// Finding P2-2 on the rename side: an operand named through a `/proc` route must not yield a
/// rename witness, while the ordinary spelling of the same rename does. The source is the
/// command's own temporary file, which the rename witness requires.
#[test]
fn a_rename_witness_names_only_ordinary_operands() {
    let root = scratch("rename-route");
    let temp = root.join("t");
    let target = root.join("f");
    fs::write(&temp, b"new\n").unwrap();
    fs::write(&target, b"old\n").unwrap();
    let metas = (
        fs::symlink_metadata(&temp).unwrap(),
        fs::symlink_metadata(&target).unwrap(),
    );
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let pid = std::process::id() as i32;
    tracer.live_tasks.insert(pid);
    tracer.t.keys.insert(temp.clone(), "t".into());
    tracer.t.priors.insert("t".into(), "a".into());
    let seen = Seen::File(stat_of(&target), identity::ReadHash::NotNeeded);
    tracer.confirmed_reads.insert(target.clone(), seen.clone());
    tracer.t.seen = Some(HashMap::from([(
        target.clone(),
        identity::Observation {
            seen,
            route_physical: true,
            appeared: false,
        },
    )]));

    let source_spelling = CString::new(temp.as_os_str().as_bytes()).unwrap();
    let target_spelling = CString::new(target.as_os_str().as_bytes()).unwrap();
    let mut args = [0u64; 6];
    args[1] = source_spelling.as_ptr() as u64;
    args[2] = target_spelling.as_ptr() as u64;
    let proc_spelling = CString::new("/proc/self/cwd/t").unwrap();
    let mut proc_args = args;
    proc_args[1] = proc_spelling.as_ptr() as u64;

    assert!(
        rename_offered(
            &mut tracer,
            pid,
            &args,
            &temp,
            &target,
            (&metas.0, &metas.1)
        ),
        "control: the ordinary spelling of the rename yields a rename witness"
    );
    assert!(
        !rename_offered(
            &mut tracer,
            pid,
            &proc_args,
            &temp,
            &target,
            (&metas.0, &metas.1)
        ),
        "P2-2: a /proc route as the rename source must not yield a rename witness"
    );
    fs::remove_dir_all(root).unwrap();
}

fn with_ordinary_rename(
    name: &str,
    check: impl FnOnce(&mut Tracer<'_>, i32, &[u64; 6], &Path, &Path, (&fs::Metadata, &fs::Metadata)),
) {
    let root = scratch(name);
    let temp = root.join("t");
    let target = root.join("f");
    fs::write(&temp, b"new\n").unwrap();
    fs::write(&target, b"old\n").unwrap();
    let metas = (
        fs::symlink_metadata(&temp).unwrap(),
        fs::symlink_metadata(&target).unwrap(),
    );
    let ignore = Ignore::new(&[], None, &[]);
    let mut tracer = tracer_for(rec_for(&root, &ignore));
    let pid = std::process::id() as i32;
    tracer.live_tasks.insert(pid);
    tracer.t.keys.insert(temp.clone(), "t".into());
    tracer.t.priors.insert("t".into(), "a".into());
    let seen = Seen::File(stat_of(&target), identity::ReadHash::NotNeeded);
    tracer.confirmed_reads.insert(target.clone(), seen.clone());
    tracer.t.seen = Some(HashMap::from([(
        target.clone(),
        identity::Observation {
            seen,
            route_physical: true,
            appeared: false,
        },
    )]));
    let source = CString::new(temp.as_os_str().as_bytes()).unwrap();
    let destination = CString::new(target.as_os_str().as_bytes()).unwrap();
    let mut args = [0u64; 6];
    args[1] = source.as_ptr() as u64;
    args[2] = destination.as_ptr() as u64;
    check(
        &mut tracer,
        pid,
        &args,
        &temp,
        &target,
        (&metas.0, &metas.1),
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_rename_witness_never_opens_its_source() {
    with_ordinary_rename(
        "source-never-opened",
        |tracer, pid, args, temp, target, metas| {
            let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
            assert!(fd >= 0, "{}", io::Error::last_os_error());
            let watch = unsafe { OwnedFd::from_raw_fd(fd) };
            let path = CString::new(temp.as_os_str().as_bytes()).unwrap();
            assert!(
                unsafe { libc::inotify_add_watch(watch.as_raw_fd(), path.as_ptr(), libc::IN_OPEN) }
                    >= 0,
                "{}",
                io::Error::last_os_error()
            );
            assert!(rename_offered(tracer, pid, args, temp, target, metas));
            let mut events = [0u8; 1024];
            let count =
                unsafe { libc::read(watch.as_raw_fd(), events.as_mut_ptr().cast(), events.len()) };
            assert_eq!(count, -1, "rename witness opened its source");
            assert_eq!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::EAGAIN)
            );
        },
    );
}

#[test]
fn a_landing_needs_the_entry_stat_except_its_ctime() {
    let before = landing(42, 0o100644).stat;
    assert!(same_renamed_file(
        &before,
        &identity::FileStat {
            ctime_ns: before.ctime_ns + 1,
            ..before
        }
    ));
    for after in [
        identity::FileStat { dev: 2, ..before },
        identity::FileStat { ino: 43, ..before },
        identity::FileStat { size: 2, ..before },
        identity::FileStat {
            mode: 0o100755,
            ..before
        },
        identity::FileStat {
            mode: 0o120644,
            ..before
        },
        identity::FileStat {
            mtime_ns: 2,
            ..before
        },
    ] {
        assert!(!same_renamed_file(&before, &after), "{after:?}");
    }
}

#[test]
fn a_source_changed_after_entry_does_not_match_its_landing() {
    let root = scratch("changed-source");
    let source = root.join("t");
    let destination = root.join("f");
    fs::write(&source, b"old\n").unwrap();
    fs::write(&destination, b"previous\n").unwrap();
    let entry = stat_of(&source);
    fs::write(&source, b"new contents\n").unwrap();
    fs::rename(&source, &destination).unwrap();
    let landing = stat_of(&destination);
    assert!(
        !same_renamed_file(&entry, &landing),
        "a changed source must not produce a verified landing"
    );
    fs::remove_dir_all(root).unwrap();
}

fn recorded_input_bytes(tracer: &Tracer<'_>, root: &Path, ignore: &Ignore) -> Vec<u8> {
    let mut physical = Physical::new(root, root);
    let inputs = crate::run::build_inputs(
        root,
        &mut physical,
        &tracer.t,
        ignore,
        &std::collections::BTreeSet::new(),
    )
    .unwrap();
    serde_json::to_vec(&(inputs, crate::run::build_priors(&tracer.t))).unwrap()
}

#[test]
fn disabled_read_witness_requests_no_stop_and_preserves_legacy_inputs() {
    let root = scratch("disabled-read-witness");
    let path = root.join("f");
    fs::write(&path, b"unchanged\n").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut legacy = tracer_for(rec_for(&root, &ignore));
    legacy.t.seen = Some(HashMap::new());
    legacy.touch(path.clone(), true, true);

    let mut disabled = tracer_for(rec_for(&root, &ignore));
    disabled.t.seen = Some(HashMap::new());
    disabled.mark_shared_context();
    let pid = std::process::id() as i32;
    let spelling = CString::new(path.as_os_str().as_bytes()).unwrap();
    let args = path_args(&spelling);
    let before = READ_WITNESS_STOPS.with(|count| count.get());
    disabled.open(pid, &args, None, 1, Some(2));
    assert_eq!(
        READ_WITNESS_STOPS.with(|count| count.get()),
        before,
        "a disabled witness must request zero extra read stops"
    );
    assert!(!disabled.pending_witness.contains_key(&pid));
    assert_eq!(
        recorded_input_bytes(&disabled, &root, &ignore),
        recorded_input_bytes(&legacy, &root, &ignore),
        "the serialized legacy input and prior records must be byte-identical"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn exhausted_read_budget_requests_no_stops_and_preserves_legacy_inputs() {
    let root = scratch("disabled-read-conditions");
    let path = root.join("f");
    fs::write(&path, b"unchanged\n").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let mut legacy = tracer_for(rec_for(&root, &ignore));
    legacy.t.seen = Some(HashMap::new());
    legacy.touch(path.clone(), true, true);
    let expected = recorded_input_bytes(&legacy, &root, &ignore);
    let pid = std::process::id() as i32;
    let spelling = CString::new(path.as_os_str().as_bytes()).unwrap();
    let args = path_args(&spelling);

    let mut enabled = tracer_for(rec_for(&root, &ignore));
    enabled.t.seen = Some(HashMap::new());
    let before = READ_WITNESS_STOPS.with(|count| count.get());
    enabled.open(pid, &args, None, 1, Some(2));
    assert_eq!(READ_WITNESS_STOPS.with(|count| count.get()), before + 1);

    let mut disabled = tracer_for(rec_for(&root, &ignore));
    disabled.t.seen = Some(HashMap::new());
    // Preserve an eligible observation before exhausting the budget, so this exercises the
    // run-wide stop gate rather than only the fallback for a newly unhashable racy read.
    disabled.touch(path.clone(), true, true);
    disabled.rec.as_mut().unwrap().read_budget.hashed = identity::READ_HASH_BUDGET;
    let before = READ_WITNESS_STOPS.with(|count| count.get());
    disabled.open(pid, &args, None, 1, Some(2));
    assert_eq!(READ_WITNESS_STOPS.with(|count| count.get()), before);
    assert!(!disabled.pending_witness.contains_key(&pid));
    assert_eq!(recorded_input_bytes(&disabled, &root, &ignore), expected);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn direct_writable_opens_bind_confirmed_reads_without_exit_stops() {
    let root = scratch("direct-write-no-stop");
    let path = root.join("f");
    fs::write(&path, b"before\n").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let pid = std::process::id() as i32;
    let spelling = CString::new(path.as_os_str().as_bytes()).unwrap();
    for flags in [
        None,
        Some(libc::O_WRONLY),
        Some(libc::O_WRONLY | libc::O_APPEND),
        Some(libc::O_WRONLY | libc::O_TRUNC),
        Some(libc::O_RDWR),
    ] {
        let mut tracer = tracer_for(rec_for(&root, &ignore));
        tracer.confirmed_reads.insert(
            path.clone(),
            Seen::File(stat_of(&path), identity::ReadHash::NotNeeded),
        );
        let mut args = path_args(&spelling);
        args[2] = flags.unwrap_or_default() as u64;
        let before = READ_WITNESS_STOPS.with(|count| count.get());
        tracer.open(pid, &args, None, 1, flags.map(|_| 2));
        assert!(tracer.t.bound_priors.contains("f"), "{flags:?}");
        assert!(tracer.pending_witness.is_empty(), "{flags:?}");
        assert_eq!(READ_WITNESS_STOPS.with(|count| count.get()), before);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn direct_write_binding_requires_the_witness_and_plain_spelling() {
    let root = scratch("direct-write-conditions");
    let path = root.join("f");
    fs::write(&path, b"before\n").unwrap();
    let ignore = Ignore::new(&[], None, &[]);
    let pid = std::process::id() as i32;
    let ordinary = CString::new(path.as_os_str().as_bytes()).unwrap();
    let proc_route = CString::new("/proc/self/cwd/f").unwrap();
    for (witness, spelling) in [(false, &ordinary), (true, &proc_route)] {
        let mut tracer = tracer_for(rec_for(&root, &ignore));
        if witness {
            tracer.confirmed_reads.insert(
                path.clone(),
                Seen::File(stat_of(&path), identity::ReadHash::NotNeeded),
            );
        }
        let args = path_args(spelling);
        tracer.write_open(pid, &args, None, 1, &path, true);
        assert!(tracer.t.bound_priors.is_empty());
        assert!(tracer.pending_witness.is_empty());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unit_floor_non_utf8_lossy_ignore_reaches_judge() {
    const CHILD: &str = "STOOP_TEST_NONUTF_IGNORE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "trace::linux::witness_tests::unit_floor_non_utf8_lossy_ignore_reaches_judge",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("stoop-trace-nonutf-{}", std::process::id()));
    let root = base.join("repo");
    let outside = base.join("outside");
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(root.join("tests/a.t"), "unit").unwrap();
    let raw = outside.join(std::ffi::OsString::from_vec(b"missing-\xff".to_vec()));
    let ignore = Ignore::new(&[raw.to_string_lossy().into_owned()], None, &[]);
    let before = crate::run::units::launch::root_names(&root);
    let argv = [
        OsString::from("/usr/bin/python3"),
        OsString::from("-c"),
        OsString::from(
            "import os,sys\nopen(sys.argv[1],'rb').read()\nassert not os.path.exists(sys.argv[2])",
        ),
        root.join("tests/a.t").into_os_string(),
        raw.clone().into_os_string(),
    ];
    let scope = Scope {
        root: &root,
        real_root: root.clone(),
        ignore: &ignore,
        oid_epoch: None,
        observe_reads: false,
        consumption_candidates: None,
        unit_floor: true,
    };
    let trace = run(&argv, &root, false, Some(&scope), false).unwrap();
    assert_eq!(trace.status, 0);
    assert!(
        trace.touched.contains_key(&raw),
        "the tracer must touch the raw name"
    );
    assert!(
        trace.seen.as_ref().unwrap().contains_key(&raw),
        "a lossy replacement-character ignore must not suppress the raw observation"
    );
    let members = vec!["tests/a.t".to_owned()];
    let roster = crate::run::units::independence::Roster::new(&members);
    let written = crate::run::units::independence::Written::default();
    let named = crate::run::units::independence::Named::default();
    let observed = crate::run::units::launch::Observed::of(&trace, &root, &root, &ignore);
    let context = crate::run::units::launch::Context {
        root: &root,
        real_root: &root,
        ignore: &ignore,
        roster: &roster,
        members: &members,
        written: &written,
        named: &named,
        root_before: &before,
    };
    assert!(matches!(
        crate::run::units::launch::judge(&context, &trace, &observed),
        crate::run::units::launch::Verdict::Unrecorded(reason) if reason.contains("not valid UTF-8")
    ));
    fs::remove_dir_all(base).unwrap();
}

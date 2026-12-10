//! Linux tracer: ptrace plus a seccomp-bpf filter.
//!
//! The filter stops on file operations and selected descriptor lifetime calls.
//! It does not stop on data reads. Legacy input observations still use path operations.
//!
//! Paths are read from the tracee at syscall entry, before the call runs. Whether a
//! path existed is decided later, by looking at the tree after the command exits,
//! except for priors: what a path held before the run first wrote it is read at the
//! same stop, because the write is about to change it.

use super::identity::{self, Observation, ReadBudget, Seen};
use super::{AtomicLanding, ExecEvent, ExitKind, Scope, ShimActivity, Trace};
use crate::ignore::Ignore;
use crate::input::{file_id, hash_file, hash_file_with_identity, hash_file_with_oid};
use crate::oid_attrs::is_absent;
use crate::pathutil::{absolutize, to_key, without_dots, Physical};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
thread_local! {
    static NODE_PROBE_CURRENT: std::cell::RefCell<Option<(i32, i64, [u64; 6])>> = const { std::cell::RefCell::new(None) };
    static NODE_PROBE_PENDING: std::cell::RefCell<HashSet<i32>> = std::cell::RefCell::new(HashSet::new());
}

fn node_probe_touch(path: &Path) {
    if std::env::var_os("MATRIX_NODE_PROBE").is_none()
        || !path
            .as_os_str()
            .as_bytes()
            .windows(14)
            .any(|w| w == b"node:internal/")
    {
        return;
    }
    NODE_PROBE_CURRENT.with(|context| {
        if let Some((pid, nr, args)) = *context.borrow() {
            let fd = args[0] as i32;
            let raw0 = read_cstr(pid, args[0]).map(OsString::from_vec);
            let raw1 = read_cstr(pid, args[1]).map(OsString::from_vec);
            let cwd = fs::read_link(format!("/proc/{pid}/cwd"));
            let fd_path = fs::read_link(format!("/proc/{pid}/fd/{fd}"));
            eprintln!("NODE_PROBE_ENTRY pid={pid} nr={nr} fd={fd} fd_path={fd_path:?} cwd={cwd:?} raw0={raw0:?} raw1={raw1:?} path={}", path.display());
            NODE_PROBE_PENDING.with(|pending| { pending.borrow_mut().insert(pid); });
        } else {
            eprintln!("NODE_PROBE_TOUCH_NO_SYSCALL path={}", path.display());
        }
    });
}

fn node_probe_waiting(pid: i32) -> bool {
    NODE_PROBE_PENDING.with(|pending| pending.borrow().contains(&pid))
}

fn node_probe_finish(pid: i32) {
    if NODE_PROBE_PENDING.with(|pending| pending.borrow_mut().remove(&pid)) {
        eprintln!(
            "NODE_PROBE_EXIT pid={pid} result={:?}",
            syscall_exit_result(pid)
        );
    }
}

use std::time::{Duration, Instant};

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

const PR_SET_SECCOMP: libc::c_int = 22;
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const NT_PRSTATUS: usize = 1;
const AT_FDCWD: i32 = -100;
const PATH_MAX: usize = 4096;

/// Linux ABI flags, the same on every architecture.
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const AT_REMOVEDIR: i32 = 0x200;
const AT_EMPTY_PATH: i32 = 0x1000;
const RENAME_EXCHANGE: u32 = 2;
const RESOLVE_NO_XDEV: u64 = 0x01;
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_IN_ROOT: u64 = 0x10;
const RESOLVE_CACHED: u64 = 0x20;
const SUPPORTED_RESOLVE: u64 = RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH;

fn resolve_flag_names(flags: u64) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (RESOLVE_NO_XDEV, "RESOLVE_NO_XDEV"),
        (RESOLVE_NO_MAGICLINKS, "RESOLVE_NO_MAGICLINKS"),
        (RESOLVE_NO_SYMLINKS, "RESOLVE_NO_SYMLINKS"),
        (RESOLVE_BENEATH, "RESOLVE_BENEATH"),
        (RESOLVE_IN_ROOT, "RESOLVE_IN_ROOT"),
        (RESOLVE_CACHED, "RESOLVE_CACHED"),
    ] {
        if flags & bit != 0 {
            names.push(name.to_string());
        }
    }
    let unknown = flags & !(SUPPORTED_RESOLVE | RESOLVE_NO_XDEV | RESOLVE_IN_ROOT | RESOLVE_CACHED);
    if unknown != 0 {
        names.push(format!("{unknown:#x}"));
    }
    names.join("|")
}

fn executable_name(pid: i32) -> String {
    fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "an unknown program".to_string())
}

struct Openat2Walk {
    components: Vec<(PathBuf, u64, u64)>,
    missing: Option<PathBuf>,
    final_symlink: bool,
}

fn walk_openat2(base: &Path, path: &Path, nofollow: bool) -> Result<Openat2Walk, String> {
    if path.is_absolute() {
        return Err("and an absolute path".to_string());
    }
    if path
        .components()
        .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return Err("and a .. component".to_string());
    }
    let canonical =
        fs::canonicalize(base).map_err(|error| format!("with an uninspectable base ({error})"))?;
    if canonical.starts_with("/proc") {
        return Err("beneath /proc".to_string());
    }
    let parts: Vec<_> = path
        .components()
        .filter_map(|part| match part {
            std::path::Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect();
    let mut current = base.to_path_buf();
    let mut components = Vec::new();
    let mut missing = None;
    let mut final_symlink = false;
    for (index, part) in parts.iter().enumerate() {
        current.push(part);
        let last = index + 1 == parts.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if !last
                        || !nofollow
                        || path.as_os_str().as_bytes().ends_with(b"/")
                        || path.as_os_str().as_bytes().ends_with(b"/.")
                    {
                        return Err(format!("through the symbolic link {}", current.display()));
                    }
                    final_symlink = true;
                }
                components.push((current.clone(), meta.dev(), meta.ino()));
                if !last && !meta.is_dir() {
                    break;
                }
            }
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
                missing = Some(current.clone());
                break;
            }
            Err(error) => {
                return Err(format!(
                    "with an uninspectable component {} ({error})",
                    current.display()
                ))
            }
        }
    }
    Ok(Openat2Walk {
        components,
        missing,
        final_symlink,
    })
}

fn openat2_walk_unchanged(walk: &Openat2Walk) -> bool {
    walk.components.iter().all(|(path, dev, ino)| {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.dev() == *dev && meta.ino() == *ino)
    }) && walk.missing.as_ref().is_none_or(|path| {
        fs::symlink_metadata(path)
            .is_err_and(|error| matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)))
    })
}

struct PendingOpenat2 {
    walk: Openat2Walk,
    exe: String,
    create_final: bool,
}

/// `fchmodat2` is missing from the libc crate on these targets; the number is 452 on both.
const SYS_FCHMODAT2: i64 = 452;

/// Prior content is hashed up to this size per file, and this total per run.
const MAX_FILE_BYTES: u64 = 8 << 20;
const MAX_RUN_BYTES: u64 = 256 << 20;
/// Same cap as the tracer's other reasons.
const MAX_REASONS: usize = 16;
// Keep one beyond the bundle's limit so its caller can refuse an overflow.
const MAX_UNIT_DOTDOT_MISSES: usize = 1025;

// Observation is informational, so an unreadable or oversized chain is discarded without
// affecting the legacy trace or the command. Bounds include live tasks as well as execs.
const MAX_EXEC_EVENTS: usize = 1024;
const MAX_EXEC_TASKS: usize = 1024;
const MAX_EXEC_ARGS: usize = 128;
const MAX_EXEC_ARG_BYTES: usize = 16 * 1024;
const MAX_EXEC_HOLD: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Look,
    Content,
    Modify,
    Socket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    /// open-family call. `flags` is the open-flags argument; None is `creat`.
    Open {
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
    },
    /// openat2 with a readable, ordinary open_how structure.
    OpenAt2,
    /// stat, access, readlink, link source: a look at the name.
    Look {
        dirfd: Option<usize>,
        path: usize,
    },
    Exec {
        dirfd: Option<usize>,
        path: usize,
    },
    /// getdents on an fd: the directory's entries were listed.
    List,
    #[cfg(feature = "fault-injection")]
    CoverageWrite,
    /// Descriptor operations used only by the whole-command cache guard.
    CloseFd,
    SeekFd,
    /// Refuse userfaultfd ioctls even when the descriptor was inherited or opened through an alias.
    UserfaultfdIoctl,
    ReplaceFd,
    ForgetDescriptors,
    Chdir {
        path: usize,
    },
    Fchdir,
    /// mkdir, symlink, link: creates a name (`dir` for mkdir).
    Create {
        dirfd: Option<usize>,
        path: usize,
        dir: bool,
    },
    /// unlink, unlinkat, rmdir: removes a name. `flags` carries AT_REMOVEDIR for unlinkat;
    /// `dir` marks rmdir.
    Remove {
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
        dir: bool,
    },
    /// rename family. `flags` carries RENAME_EXCHANGE for renameat2.
    Rename {
        from_dirfd: Option<usize>,
        from: usize,
        to_dirfd: Option<usize>,
        to: usize,
        flags: Option<usize>,
    },
    /// truncate.
    Truncate {
        path: usize,
    },
    /// ftruncate on a descriptor, observed only for an active shim session.
    Ftruncate {
        fd: usize,
    },
    /// chmod family. Calls follow links unless `flags` carries AT_SYMLINK_NOFOLLOW.
    Chmod {
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
    },
    /// fchmod: the file is named by its fd.
    Fchmod {
        fd: usize,
    },
    /// symlink, symlinkat: a new name, and the argument that holds its target path.
    Symlink {
        dirfd: Option<usize>,
        path: usize,
        target: usize,
    },
    /// link, linkat: the existing file the new name refers to. `flags` may carry AT_EMPTY_PATH,
    /// which names that file by descriptor instead.
    LinkSource {
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
    },
    /// chown, lchown, fchownat: an owner change named by path. `flags` may carry
    /// AT_SYMLINK_NOFOLLOW or AT_EMPTY_PATH; `nofollow` is set for lchown.
    Owner {
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
        nofollow: bool,
    },
    /// fchown: an owner change named by descriptor.
    OwnerFd {
        fd: usize,
    },
    /// The operation may change attribute sources without a known pathname.
    UncertainOidState,
    /// A received descriptor can name a file without a traced open.
    ReceivedDescriptors,
    /// A nested seccomp filter can outrank tracer stops.
    ShimSeccomp,
    /// Something this tracer cannot see through.
    Unsound(&'static str),
    /// clone-family calls are unsound only when they create a namespace.
    Clone {
        modern: bool,
    },
    /// A connection: what is on the other side is not a file.
    Connect,
    /// Observe accepted sockets so outside peers cannot feed a recorded run.
    Accept,
    UnitSendTo,
    UnitSendMsg,
    UnitSendMmsg,
    UnitBind,
    UnitKeyedIpc,
    UnitRefusal(&'static str),
}

#[allow(clippy::unnecessary_cast)] // c_long is i64 on the supported arches, but not everywhere
fn table(observe_reads: bool, unit_floor: bool) -> Vec<(i64, Vec<Op>)> {
    use Op::*;
    let s = |n: libc::c_long| n as i64;
    let mut t: Vec<(i64, Vec<Op>)> = vec![
        (
            s(libc::SYS_openat),
            vec![Open {
                dirfd: Some(0),
                path: 1,
                flags: Some(2),
            }],
        ),
        (s(libc::SYS_openat2), vec![OpenAt2]),
        (
            s(libc::SYS_open_by_handle_at),
            vec![Unsound(
                "it opened a file by handle, which the tracer cannot follow",
            )],
        ),
        (
            s(libc::SYS_execve),
            vec![Exec {
                dirfd: None,
                path: 0,
            }],
        ),
        (
            s(libc::SYS_execveat),
            vec![Exec {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (
            s(libc::SYS_newfstatat),
            vec![Look {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (
            s(libc::SYS_statx),
            vec![Look {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (
            s(libc::SYS_faccessat),
            vec![Look {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (
            s(libc::SYS_faccessat2),
            vec![Look {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (
            s(libc::SYS_readlinkat),
            vec![Look {
                dirfd: Some(0),
                path: 1,
            }],
        ),
        (s(libc::SYS_getdents64), vec![List]),
        (s(libc::SYS_chdir), vec![Chdir { path: 0 }]),
        (s(libc::SYS_fchdir), vec![Fchdir]),
        (
            s(libc::SYS_unlinkat),
            vec![Remove {
                dirfd: Some(0),
                path: 1,
                flags: Some(2),
                dir: false,
            }],
        ),
        (
            s(libc::SYS_mkdirat),
            vec![Create {
                dirfd: Some(0),
                path: 1,
                dir: true,
            }],
        ),
        (
            s(libc::SYS_renameat2),
            vec![Rename {
                from_dirfd: Some(0),
                from: 1,
                to_dirfd: Some(2),
                to: 3,
                flags: Some(4),
            }],
        ),
        (
            s(libc::SYS_symlinkat),
            vec![Symlink {
                dirfd: Some(1),
                path: 2,
                target: 0,
            }],
        ),
        (
            s(libc::SYS_linkat),
            vec![
                LinkSource {
                    dirfd: Some(0),
                    path: 1,
                    flags: Some(4),
                },
                Create {
                    dirfd: Some(2),
                    path: 3,
                    dir: false,
                },
            ],
        ),
        (s(libc::SYS_truncate), vec![Truncate { path: 0 }]),
        (s(libc::SYS_recvmsg), vec![ReceivedDescriptors]),
        (s(libc::SYS_recvmmsg), vec![ReceivedDescriptors]),
        (s(libc::SYS_pidfd_getfd), vec![UncertainOidState]),
        (
            s(libc::SYS_process_vm_writev),
            vec![Unsound("it wrote another process's memory")],
        ),
        (
            s(libc::SYS_ptrace),
            vec![Unsound("it traced another process")],
        ),
        (s(libc::SYS_fchown), vec![OwnerFd { fd: 0 }]),
        (
            s(libc::SYS_fchownat),
            vec![Owner {
                dirfd: Some(0),
                path: 1,
                flags: Some(4),
                nofollow: false,
            }],
        ),
        (
            s(libc::SYS_mknodat),
            vec![Create {
                dirfd: Some(0),
                path: 1,
                dir: false,
            }],
        ),
        (s(libc::SYS_connect), vec![Connect]),
        (s(libc::SYS_accept), vec![Accept]),
        (s(libc::SYS_accept4), vec![Accept]),
        (s(libc::SYS_clone), vec![Clone { modern: false }]),
        (s(libc::SYS_clone3), vec![Clone { modern: true }]),
        (
            s(libc::SYS_open_tree),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_move_mount),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_fsopen),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_fsconfig),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_fsmount),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_fspick),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_mount_setattr),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_mount),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_umount2),
            vec![Unsound("it attempted to change mount topology")],
        ),
        (
            s(libc::SYS_unshare),
            vec![Unsound("it attempted to change namespaces")],
        ),
        (
            s(libc::SYS_chroot),
            vec![Unsound("it attempted to change its filesystem root")],
        ),
        (
            s(libc::SYS_pivot_root),
            vec![Unsound("it attempted to change its filesystem root")],
        ),
        (
            s(libc::SYS_setns),
            vec![Unsound("it attempted to change namespaces")],
        ),
        (
            s(libc::SYS_fchmodat),
            vec![Chmod {
                dirfd: Some(0),
                path: 1,
                flags: None,
            }],
        ),
        (
            SYS_FCHMODAT2,
            vec![Chmod {
                dirfd: Some(0),
                path: 1,
                flags: Some(3),
            }],
        ),
        (s(libc::SYS_fchmod), vec![Fchmod { fd: 0 }]),
    ];
    if observe_reads {
        t.extend([
            (s(libc::SYS_close), vec![CloseFd]),
            (s(libc::SYS_lseek), vec![SeekFd]),
            (s(libc::SYS_dup3), vec![ReplaceFd]),
            (s(libc::SYS_close_range), vec![ForgetDescriptors]),
            (s(libc::SYS_sendmsg), vec![ForgetDescriptors]),
            (s(libc::SYS_sendmmsg), vec![ForgetDescriptors]),
            (s(libc::SYS_ioctl), vec![SeekFd]),
        ]);
        for (nr, ops) in &mut t {
            if *nr == s(libc::SYS_recvmsg)
                || *nr == s(libc::SYS_recvmmsg)
                || *nr == s(libc::SYS_pidfd_getfd)
            {
                ops.push(ForgetDescriptors);
            }
        }
        #[cfg(target_arch = "x86_64")]
        t.push((s(libc::SYS_dup2), vec![ReplaceFd]));
    }
    if let Some((_, ops)) = t.iter_mut().find(|(nr, _)| *nr == s(libc::SYS_ioctl)) {
        ops.push(UserfaultfdIoctl);
    } else {
        t.push((s(libc::SYS_ioctl), vec![UserfaultfdIoctl]));
    }
    #[cfg(target_arch = "x86_64")]
    t.extend([
        (
            s(libc::SYS_chown),
            vec![Owner {
                dirfd: None,
                path: 0,
                flags: None,
                nofollow: false,
            }],
        ),
        (
            s(libc::SYS_lchown),
            vec![Owner {
                dirfd: None,
                path: 0,
                flags: None,
                nofollow: true,
            }],
        ),
        (
            s(libc::SYS_mknod),
            vec![Create {
                dirfd: None,
                path: 0,
                dir: false,
            }],
        ),
        (
            s(libc::SYS_open),
            vec![Open {
                dirfd: None,
                path: 0,
                flags: Some(1),
            }],
        ),
        (
            s(libc::SYS_creat),
            vec![Open {
                dirfd: None,
                path: 0,
                flags: None,
            }],
        ),
        (
            s(libc::SYS_stat),
            vec![Look {
                dirfd: None,
                path: 0,
            }],
        ),
        (
            s(libc::SYS_lstat),
            vec![Look {
                dirfd: None,
                path: 0,
            }],
        ),
        (
            s(libc::SYS_access),
            vec![Look {
                dirfd: None,
                path: 0,
            }],
        ),
        (
            s(libc::SYS_readlink),
            vec![Look {
                dirfd: None,
                path: 0,
            }],
        ),
        (s(libc::SYS_getdents), vec![List]),
        (
            s(libc::SYS_unlink),
            vec![Remove {
                dirfd: None,
                path: 0,
                flags: None,
                dir: false,
            }],
        ),
        (
            s(libc::SYS_mkdir),
            vec![Create {
                dirfd: None,
                path: 0,
                dir: true,
            }],
        ),
        (
            s(libc::SYS_rmdir),
            vec![Remove {
                dirfd: None,
                path: 0,
                flags: None,
                dir: true,
            }],
        ),
        (
            s(libc::SYS_rename),
            vec![Rename {
                from_dirfd: None,
                from: 0,
                to_dirfd: None,
                to: 1,
                flags: None,
            }],
        ),
        (
            s(libc::SYS_symlink),
            vec![Symlink {
                dirfd: None,
                path: 1,
                target: 0,
            }],
        ),
        (
            s(libc::SYS_link),
            vec![
                LinkSource {
                    dirfd: None,
                    path: 0,
                    flags: None,
                },
                Create {
                    dirfd: None,
                    path: 1,
                    dir: false,
                },
            ],
        ),
        (
            s(libc::SYS_chmod),
            vec![Chmod {
                dirfd: None,
                path: 0,
                flags: None,
            }],
        ),
    ]);
    // renameat (no flags) exists on both; it takes the same argument positions.
    t.push((
        s(libc::SYS_renameat),
        vec![Rename {
            from_dirfd: Some(0),
            from: 1,
            to_dirfd: Some(2),
            to: 3,
            flags: None,
        }],
    ));
    if unit_floor {
        for (nr, op) in [
            (s(libc::SYS_sendto), UnitSendTo),
            (s(libc::SYS_sendmsg), UnitSendMsg),
            (s(libc::SYS_sendmmsg), UnitSendMmsg),
            (s(libc::SYS_bind), UnitBind),
            (s(libc::SYS_shmget), UnitKeyedIpc),
            (s(libc::SYS_msgget), UnitKeyedIpc),
            (s(libc::SYS_semget), UnitKeyedIpc),
            (
                s(libc::SYS_mq_open),
                UnitRefusal(
                    "it opened a POSIX message queue that a process outside the trace can share",
                ),
            ),
            (
                s(libc::SYS_process_vm_readv),
                UnitRefusal("it read another process's memory"),
            ),
            (
                s(libc::SYS_ptrace),
                UnitRefusal("it traced another process"),
            ),
            (
                s(libc::SYS_pidfd_getfd),
                UnitRefusal("it took a descriptor from another process"),
            ),
        ] {
            if let Some((_, ops)) = t.iter_mut().find(|(existing, _)| *existing == nr) {
                ops.push(op);
            } else {
                t.push((nr, vec![op]));
            }
        }
    }
    t
}

/// Syscalls refused with ENOSYS for traced processes: io_uring can hide file operations, and
/// userfaultfd can change syscall arguments after they have been inspected.
#[allow(clippy::unnecessary_cast)] // c_long is i64 on the supported arches, but not everywhere
fn denied() -> Vec<i64> {
    vec![
        libc::SYS_io_uring_setup as i64,
        libc::SYS_userfaultfd as i64,
    ]
}

fn bpf_filter(nrs: &[i64], deny: &[i64]) -> Vec<libc::sock_filter> {
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    let (n, d) = (nrs.len(), deny.len());
    let head = 8 + usize::from(cfg!(target_arch = "x86_64"));
    let l_allow = head + n + d;
    let l_trace = l_allow + 1;
    let l_errno = l_allow + 2;
    let mut f = Vec::with_capacity(l_errno + 1);
    let ins = |code, jt, jf, k| libc::sock_filter { code, jt, jf, k };
    debug_assert!(u8::try_from(l_trace - 2).is_ok());
    f.push(ins(LD_W_ABS, 0, 0, 4)); // arch
    f.push(ins(JEQ_K, 0, (l_trace - 2) as u8, AUDIT_ARCH));
    f.push(ins(LD_W_ABS, 0, 0, 0)); // syscall number
    #[cfg(target_arch = "x86_64")]
    {
        // x32 has the x86-64 audit architecture but a distinct syscall-number bit.
        debug_assert!(u8::try_from(l_errno - 4).is_ok());
        f.push(ins(0x45, (l_errno - 4) as u8, 0, 0x4000_0000)); // JSET
    }
    // Only userfaultfd ioctls need a stop when descriptor-consumption tracing is off.
    f.push(ins(JEQ_K, 0, 4, libc::SYS_ioctl as u32));
    f.push(ins(LD_W_ABS, 0, 0, 24)); // low word of argument 1
    f.push(ins(0x54, 0, 0, 0xff00)); // AND
    let ioctl_check = f.len();
    debug_assert!(u8::try_from(l_trace - ioctl_check - 1).is_ok());
    f.push(ins(JEQ_K, (l_trace - ioctl_check - 1) as u8, 0, 0xaa00));
    f.push(ins(LD_W_ABS, 0, 0, 0)); // restore syscall number
    for (i, nr) in nrs.iter().enumerate() {
        let idx = head + i;
        debug_assert!(u8::try_from(l_trace - idx - 1).is_ok());
        f.push(ins(JEQ_K, (l_trace - idx - 1) as u8, 0, *nr as u32));
    }
    for (i, nr) in deny.iter().enumerate() {
        let idx = head + n + i;
        debug_assert!(u8::try_from(l_errno - idx - 1).is_ok());
        f.push(ins(JEQ_K, (l_errno - idx - 1) as u8, 0, *nr as u32));
    }
    f.push(ins(RET_K, 0, 0, SECCOMP_RET_ALLOW));
    f.push(ins(RET_K, 0, 0, SECCOMP_RET_TRACE));
    f.push(ins(RET_K, 0, 0, SECCOMP_RET_ERRNO | libc::ENOSYS as u32));
    f
}

struct PriorBinding {
    key: String,
    seen: Seen,
    verified: bool,
}

struct ReadCandidate {
    path: PathBuf,
    seen: Seen,
}

struct RenameCandidate {
    from: PathBuf,
    to: PathBuf,
    key: String,
    source: identity::FileStat,
    parent: (u64, u64),
}

struct RenameOperation<'a> {
    from: (Option<usize>, usize),
    to: (Option<usize>, usize),
    flags: Option<usize>,
    a: &'a Path,
    b: &'a Path,
    a_meta: Option<&'a fs::Metadata>,
    b_meta: Option<&'a fs::Metadata>,
}

enum PendingWitness {
    Read(ReadCandidate),
    Rename(RenameCandidate),
}

struct PendingConnect {
    path: PathBuf,
    what: String,
    address: u64,
    bytes: Vec<u8>,
    cwd: Option<PathBuf>,
}

struct ShimScope {
    run: PathBuf,
    real_run: PathBuf,
    events: PathBuf,
    real_events: PathBuf,
}

impl ShimScope {
    fn capture(events: &Path) -> io::Result<Self> {
        let run = events
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "events has no run"))?
            .to_path_buf();
        Ok(Self {
            real_run: fs::canonicalize(&run)?,
            real_events: fs::canonicalize(events)?,
            run,
            events: events.to_path_buf(),
        })
    }

    fn matches(path: &Path, named: &Path, real: &Path) -> bool {
        path.starts_with(named)
            || path.starts_with(real)
            || path
                .parent()
                .and_then(|parent| fs::canonicalize(parent).ok())
                .and_then(|parent| path.file_name().map(|name| parent.join(name)))
                .is_some_and(|resolved| resolved.starts_with(real))
    }

    fn contains(&self, path: &Path) -> bool {
        Self::matches(path, &self.run, &self.real_run)
    }

    fn event_name(&self, path: &Path) -> Option<OsString> {
        let name = path.file_name()?;
        let parent = path.parent()?;
        if parent == self.events
            || parent == self.real_events
            || fs::canonicalize(parent).is_ok_and(|parent| parent == self.real_events)
        {
            Some(name.to_os_string())
        } else {
            None
        }
    }
}

fn connect_address_unchanged(
    pending: &PendingConnect,
    address: Option<&[u8]>,
    cwd: Option<&Path>,
) -> bool {
    address == Some(pending.bytes.as_slice()) && pending.cwd.as_deref() == cwd
}

/// What priors need beyond the trace: where paths live, what is excluded, and how much
/// content has been read so far.
struct Rec<'a> {
    phys: Physical,
    /// Capture uses its own path cache so it cannot change v9 path resolution.
    footprint_phys: Physical,
    ignore: &'a Ignore,
    /// The root as the user spelled it; keys in reasons are relative to it.
    root: PathBuf,
    unit_floor: bool,
    hashed: u64,
    read_budget: ReadBudget,
    prior_binding: Option<PriorBinding>,
    oid_epoch: Option<Arc<crate::oid_attrs::Epoch>>,
    link_walks: BTreeMap<PathBuf, Vec<PathBuf>>,
    redirected_reads: HashSet<String>,
}

struct Tracer<'a> {
    ops: HashMap<i64, Vec<Op>>,
    cwds: HashMap<i32, PathBuf>,
    magic_epoch: u64,
    magic_cache: HashMap<PathBuf, (u64, bool)>,
    pending_topology: HashSet<i32>,
    pending_witness: HashMap<i32, PendingWitness>,
    pending_consumption: HashSet<i32>,
    pending_connect: HashMap<i32, PendingConnect>,
    pending_openat2: HashMap<i32, PendingOpenat2>,
    pending_shim_open: HashMap<i32, OsString>,
    shim_scope: Option<ShimScope>,
    pending_accept: HashSet<i32>,
    pending_listener: HashSet<i32>,
    consumption_fds: HashMap<(i32, i32), identity::FileStat>,
    observe_consumption: bool,
    consumption_candidates: Option<&'a HashSet<String>>,
    shared_fds: bool,
    confirmed_reads: HashMap<PathBuf, Seen>,
    landing_inodes: HashMap<(u64, u64), String>,
    shared_context: bool,
    shared_vm_tasks: HashSet<i32>,
    shared_path_tasks: HashSet<i32>,
    pending_path_shares: HashMap<i32, bool>,
    vfork_parents: HashMap<i32, (i32, bool)>,
    pending_shared_clone: HashSet<i32>,
    live_tasks: HashSet<i32>,
    syscall: i64,
    allow_network: bool,
    /// Present when priors are recorded (not with `--no-record`).
    rec: Option<Rec<'a>>,
    execs: Option<ExecObserver>,
    t: Trace,
}

/// An error is returned only before the command can start. After it starts, tracing faults
/// are returned in `Trace::unsound` and must never trigger an untraced rerun.
pub fn run<'a>(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'a>>,
    observe_execs: bool,
) -> io::Result<Trace> {
    run_inner(argv, cwd, allow_network, scope, observe_execs, None)
}

pub(crate) fn run_with_shim<'a>(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'a>>,
    observe_execs: bool,
    events: &Path,
) -> io::Result<Trace> {
    run_inner(argv, cwd, allow_network, scope, observe_execs, Some(events))
}

fn run_inner<'a>(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'a>>,
    observe_execs: bool,
    events: Option<&Path>,
) -> io::Result<Trace> {
    if argv.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty command"));
    }
    let observe_reads = scope.is_some_and(|s| s.observe_reads);
    let mut tbl = table(observe_reads, scope.is_some_and(|s| s.unit_floor));
    if events.is_some() {
        tbl.push((libc::SYS_seccomp, vec![Op::ShimSeccomp]));
        tbl.push((libc::SYS_ftruncate, vec![Op::Ftruncate { fd: 0 }]));
    }
    #[cfg(feature = "fault-injection")]
    if coverage_tap::requested() {
        for nr in [
            libc::SYS_write,
            libc::SYS_writev,
            libc::SYS_pwrite64,
            libc::SYS_pwritev,
            libc::SYS_pwritev2,
        ] {
            tbl.push((nr, vec![Op::CoverageWrite]));
        }
    }

    let shim_scope = events.and_then(|events| ShimScope::capture(events).ok());
    let shim_activity = events.map(|_| ShimActivity {
        uncertain: shim_scope.is_none(),
        ..ShimActivity::default()
    });
    let nrs: Vec<i64> = tbl
        .iter()
        .filter(|(_, ops)| ops.as_slice() != [Op::UserfaultfdIoctl])
        .map(|(n, _)| *n)
        .collect();
    let filter = bpf_filter(&nrs, &denied());
    let prog = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    // Everything the child needs is built before fork: no allocation after it.
    let cargs: Vec<CString> = argv
        .iter()
        .map(|a| {
            CString::new(a.as_encoded_bytes())
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
        })
        .collect::<io::Result<_>>()?;
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        unsafe {
            if libc::ptrace(libc::PTRACE_TRACEME as _, 0, 0, 0) < 0 {
                libc::_exit(126);
            }
            libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            if libc::prctl(
                PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog as *const _ as libc::c_ulong,
                0,
                0,
            ) != 0
            {
                libc::_exit(126);
            }
            libc::kill(libc::getpid(), libc::SIGSTOP);
            libc::execvp(ptrs[0], ptrs.as_ptr());
            libc::_exit(127);
        }
    }
    #[cfg(feature = "fault-injection")]
    let _coverage_capture = coverage_tap::start(pid, events);

    let mut tr = Tracer {
        ops: tbl.into_iter().collect(),
        cwds: HashMap::new(),
        allow_network,
        magic_epoch: 0,
        magic_cache: HashMap::new(),
        pending_topology: HashSet::new(),
        pending_witness: HashMap::new(),
        pending_consumption: HashSet::new(),
        pending_connect: HashMap::new(),
        pending_openat2: HashMap::new(),
        pending_shim_open: HashMap::new(),
        shim_scope,
        pending_accept: HashSet::new(),
        pending_listener: HashSet::new(),
        consumption_fds: HashMap::new(),
        observe_consumption: observe_reads,
        consumption_candidates: scope.and_then(|scope| scope.consumption_candidates),
        shared_fds: false,
        confirmed_reads: HashMap::new(),
        landing_inodes: HashMap::new(),
        shared_context: false,
        shared_vm_tasks: HashSet::new(),
        shared_path_tasks: HashSet::new(),
        pending_path_shares: HashMap::new(),
        vfork_parents: HashMap::new(),
        pending_shared_clone: HashSet::new(),
        live_tasks: HashSet::from([pid]),
        syscall: 0,
        execs: observe_execs.then(|| ExecObserver::new(pid)),
        rec: scope.map(|s| Rec {
            phys: Physical::new(s.root, &s.real_root),
            footprint_phys: Physical::new(s.root, &s.real_root),
            ignore: s.ignore,
            root: s.root.to_path_buf(),
            unit_floor: s.unit_floor,
            oid_epoch: s.oid_epoch.clone(),
            hashed: 0,
            read_budget: ReadBudget::default(),
            prior_binding: None,
            link_walks: BTreeMap::new(),
            redirected_reads: HashSet::new(),
        }),
        t: Trace {
            status: 1,
            shim_activity,
            seen: scope.map(|_| HashMap::new()),
            oid_epoch: scope.and_then(|s| s.oid_epoch.clone()),
            #[cfg(test)]
            oid_epoch_captured: scope.is_some(),
            ..Trace::default()
        },
    };
    tr.cwds.insert(pid, cwd.to_path_buf());

    let mut st: libc::c_int = 0;
    loop {
        if unsafe { libc::waitpid(pid, &mut st, libc::__WALL) } >= 0 {
            break;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        let _ = kill_and_reap(pid);
        return Err(err);
    }
    if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
        // The child died before exec (seccomp refused, for instance).
        return Err(io::Error::other("could not start the traced command"));
    }
    tr.inspect_inherited_fds(pid);
    tr.inspect_footprint_fds(pid);
    let opts = libc::PTRACE_O_TRACESECCOMP
        | libc::PTRACE_O_TRACEFORK
        | libc::PTRACE_O_TRACEVFORK
        | libc::PTRACE_O_TRACECLONE
        | libc::PTRACE_O_TRACEEXEC
        | libc::PTRACE_O_TRACESYSGOOD
        | libc::PTRACE_O_EXITKILL;
    if unsafe { libc::ptrace(libc::PTRACE_SETOPTIONS as _, pid, 0, opts as libc::c_long) } < 0 {
        let e = io::Error::last_os_error();
        let _ = kill_and_reap(pid);
        return Err(e);
    }
    crate::run::tracer_armed();
    cont(pid, 0);
    let mut root_finished = false;
    let mut wait_failed = false;
    let mut root_execed = false;

    loop {
        // A missing parent notification must not leave a child stopped forever.
        // Poll only while a child is held, and discard the diagnostic on expiry.
        let remaining = tr
            .execs
            .as_ref()
            .and_then(|execs| execs.hold_remaining(Instant::now()));
        if remaining.is_some_and(|duration| duration.is_zero()) {
            if let Some(execs) = &mut tr.execs {
                execs.invalidate();
            }
        }
        let polling = remaining.is_some_and(|duration| !duration.is_zero());
        let options = libc::__WALL | if polling { libc::WNOHANG } else { 0 };
        let p = unsafe { libc::waitpid(-1, &mut st, options) };
        if p == 0 {
            if let Some(remaining) = remaining {
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
            continue;
        }
        if p < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ECHILD) => {
                    if !root_finished {
                        tr.flag("tracer wait ended before the command exit status was observed");
                        if let Some(execs) = &mut tr.execs {
                            execs.invalidate();
                        }
                    }
                    break;
                }
                Some(libc::EINTR) => continue,
                _ => {
                    tr.flag(&format!("tracer wait failed: {err}"));
                    if let Some(execs) = &mut tr.execs {
                        execs.invalidate();
                    }
                    if wait_failed {
                        if !root_finished {
                            tr.t.status = kill_and_reap(pid).unwrap_or(1);
                        }
                        break;
                    }
                    wait_failed = true;
                    continue;
                }
            }
        }
        #[cfg(feature = "fault-injection")]
        coverage_tap::current(p);

        if tr.rec.is_some() {
            if tr.live_tasks.len() < MAX_EXEC_TASKS {
                if tr.live_tasks.insert(p) {
                    // A child's stop can arrive before its parent's fork event.
                    // Its memory relationship is unknown until it executes a new image.
                    tr.shared_vm_tasks.insert(p);
                }
            } else if !tr.live_tasks.contains(&p) {
                tr.t.footprint.unknown = true;
            }
        }
        wait_failed = false;
        if tr.pending_connect.contains_key(&p) {
            let result = syscall_exit_result_if_stopped(p, st);
            tr.finish_connect(p, result);
        }
        if tr.pending_openat2.contains_key(&p) {
            if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
                tr.pending_openat2.remove(&p);
            } else {
                tr.finish_openat2(p, syscall_exit_result_if_stopped(p, st));
            }
        }
        if tr.pending_accept.remove(&p) {
            tr.finish_accept(syscall_exit_result_if_stopped(p, st));
        }
        if tr.pending_listener.remove(&p) {
            tr.finish_listener(syscall_exit_result_if_stopped(p, st));
        }
        if tr.pending_shim_open.contains_key(&p) {
            tr.finish_shim_open(p, syscall_exit_result_if_stopped(p, st));
        }
        // Topology syscalls resume with PTRACE_SYSCALL, so their next syscall
        // stop occurs after the kernel has applied or rejected the mutation.
        let syscall_exit = libc::WIFSTOPPED(st) && libc::WSTOPSIG(st) == (libc::SIGTRAP | 0x80);
        if syscall_exit {
            node_probe_finish(p);
            tr.after_witness_stop(p);
            tr.after_consumption_stop(p);
        } else {
            tr.pending_witness.remove(&p);
            tr.pending_consumption.remove(&p);
        }
        if syscall_exit || libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
            tr.after_topology_stop(p);
        }
        #[cfg(feature = "fault-injection")]
        if libc::WIFEXITED(st) || libc::WIFSIGNALED(st) {
            coverage_tap::exit(p);
        }

        if libc::WIFEXITED(st) {
            tr.consumption_fds.retain(|(owner, _), _| *owner != p);
            tr.live_tasks.remove(&p);
            tr.shared_vm_tasks.remove(&p);
            tr.release_shared_task(p, true);
            tr.pending_shared_clone.remove(&p);
            if p == pid {
                tr.t.status = libc::WEXITSTATUS(st);
                tr.t.exit_kind = if root_execed {
                    ExitKind::Exited
                } else {
                    ExitKind::Unknown
                };
                root_finished = true;
            }
            tr.cwds.remove(&p);
            if let Some(execs) = &mut tr.execs {
                execs.exit(p);
            }
            continue;
        }
        if libc::WIFSIGNALED(st) {
            tr.consumption_fds.retain(|(owner, _), _| *owner != p);
            tr.live_tasks.remove(&p);
            tr.shared_vm_tasks.remove(&p);
            tr.release_shared_task(p, true);
            tr.pending_shared_clone.remove(&p);
            if p == pid {
                tr.t.status = 128 + libc::WTERMSIG(st);
                tr.t.exit_kind = ExitKind::Signaled;
                root_finished = true;
            }
            tr.cwds.remove(&p);
            if let Some(execs) = &mut tr.execs {
                execs.exit(p);
            }
            continue;
        }
        if !libc::WIFSTOPPED(st) {
            continue;
        }
        let sig = libc::WSTOPSIG(st);
        match (st >> 16) & 0xff {
            0 => {
                // A child can report its initial stop before waitpid delivers its
                // parent's fork event. Hold that already-stopped child until its
                // inherited image is known; it has not executed user code yet.
                if sig == libc::SIGSTOP
                    && tr
                        .execs
                        .as_mut()
                        .is_some_and(|execs| execs.defer(p, Instant::now()))
                {
                    continue;
                }
                // A fresh tracee announces itself with SIGSTOP; swallow that one.
                let pass = if sig == libc::SIGSTOP || sig == libc::SIGTRAP || syscall_exit {
                    0
                } else {
                    sig
                };
                resume(
                    p,
                    pass,
                    tr.pending_topology.contains(&p)
                        || tr.pending_witness.contains_key(&p)
                        || tr.pending_consumption.contains(&p)
                        || tr.pending_connect.contains_key(&p)
                        || tr.pending_openat2.contains_key(&p)
                        || tr.pending_shim_open.contains_key(&p)
                        || tr.pending_accept.contains(&p)
                        || tr.pending_listener.contains(&p)
                        || node_probe_waiting(p),
                );
            }
            e if e == libc::PTRACE_EVENT_SECCOMP => {
                tr.on_syscall(p);
                NODE_PROBE_CURRENT.with(|context| *context.borrow_mut() = None);
                resume(
                    p,
                    0,
                    tr.pending_topology.contains(&p)
                        || tr.pending_witness.contains_key(&p)
                        || tr.pending_consumption.contains(&p)
                        || tr.pending_connect.contains_key(&p)
                        || tr.pending_openat2.contains_key(&p)
                        || tr.pending_shim_open.contains_key(&p)
                        || tr.pending_accept.contains(&p)
                        || tr.pending_listener.contains(&p)
                        || node_probe_waiting(p),
                );
            }
            event @ (libc::PTRACE_EVENT_FORK
            | libc::PTRACE_EVENT_VFORK
            | libc::PTRACE_EVENT_CLONE) => {
                // A fork can share open file descriptions even without sharing the table.
                tr.consumption_fds.clear();
                tr.pending_consumption.clear();
                if event == libc::PTRACE_EVENT_VFORK {
                    tr.mark_shared_context();
                }
                let child = event_message(p);
                #[cfg(feature = "fault-injection")]
                coverage_tap::fork(p, child);

                tr.note_vm_fork(p, child, event == libc::PTRACE_EVENT_VFORK);
                if tr.rec.is_some() {
                    match child {
                        Some(child) if tr.live_tasks.len() < MAX_EXEC_TASKS => {
                            tr.live_tasks.insert(child);
                        }
                        _ => tr.t.footprint.unknown = true,
                    }
                }
                if let Some(execs) = &mut tr.execs {
                    execs.fork(p);
                }
                cont(p, 0);
            }
            e if e == libc::PTRACE_EVENT_EXEC => {
                #[cfg(feature = "fault-injection")]
                coverage_tap::exec(p, event_message(p));

                tr.consumption_fds.retain(|(owner, _), _| *owner != p);
                tr.pending_consumption.remove(&p);
                tr.shared_vm_tasks.remove(&p);
                tr.release_shared_task(p, false);
                tr.pending_shared_clone.remove(&p);
                if p == pid {
                    root_execed = true;
                }
                if let Some(execs) = &mut tr.execs {
                    execs.exec(p);
                }
                cont(p, 0);
            }
            _ => cont(p, 0),
        }
    }
    Ok(tr.finish())
}

/// Stop a child and reap it after an unrecoverable tracer failure.
fn kill_and_reap(pid: i32) -> Option<i32> {
    unsafe { libc::kill(pid, libc::SIGKILL) };
    loop {
        let mut st = 0;
        if unsafe { libc::waitpid(pid, &mut st, libc::__WALL) } < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return None;
        }
        if libc::WIFEXITED(st) {
            return Some(libc::WEXITSTATUS(st));
        }
        if libc::WIFSIGNALED(st) {
            return Some(128 + libc::WTERMSIG(st));
        }
        if libc::WIFSTOPPED(st) {
            cont(pid, libc::SIGKILL);
        }
    }
}

fn cont(pid: i32, sig: libc::c_int) {
    unsafe {
        libc::ptrace(libc::PTRACE_CONT as _, pid, 0, sig as libc::c_long);
    }
}

fn resume(pid: i32, sig: libc::c_int, syscall_exit: bool) {
    if syscall_exit {
        unsafe {
            libc::ptrace(libc::PTRACE_SYSCALL as _, pid, 0, sig as libc::c_long);
        }
    } else {
        cont(pid, sig);
    }
}

fn get_regs(pid: i32) -> Option<libc::user_regs_struct> {
    let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
    let mut iov = libc::iovec {
        iov_base: &mut regs as *mut _ as *mut libc::c_void,
        iov_len: std::mem::size_of::<libc::user_regs_struct>(),
    };
    let r = unsafe {
        libc::ptrace(
            libc::PTRACE_GETREGSET as _,
            pid,
            NT_PRSTATUS,
            &mut iov as *mut _,
        )
    };
    (r >= 0).then_some(regs)
}

/// Read the seccomp event's ABI, syscall number, and arguments from the kernel.
fn syscall_entry_info(pid: i32) -> Option<(u32, i64, [u64; 6])> {
    #[repr(C)]
    struct SyscallInfo {
        op: u8,
        reserved: [u8; 3],
        arch: u32,
        ip: u64,
        sp: u64,
        payload: [u64; 8],
    }
    let mut info: SyscallInfo = unsafe { std::mem::zeroed() };
    let count = unsafe {
        libc::ptrace(
            0x420e as _,
            pid,
            std::mem::size_of::<SyscallInfo>(),
            &mut info as *mut _,
        )
    };
    if count < 80 || info.op != 3 {
        return None;
    }
    Some((
        info.arch,
        info.payload[0] as i64,
        [
            info.payload[1],
            info.payload[2],
            info.payload[3],
            info.payload[4],
            info.payload[5],
            info.payload[6],
        ],
    ))
}

fn private_open_how(status: &str, maps: &str, address: u64, length: u64) -> bool {
    if status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse::<u64>().ok())
        != Some(1)
    {
        return false;
    }
    let Some(end) = address.checked_add(length).filter(|_| length != 0) else {
        return false;
    };
    maps.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let Some((start, stop)) = fields.next().and_then(|range| range.split_once('-')) else {
            return false;
        };
        let (Ok(start), Ok(stop)) = (
            u64::from_str_radix(start, 16),
            u64::from_str_radix(stop, 16),
        ) else {
            return false;
        };
        let Some(perms) = fields.next() else {
            return false;
        };
        let (_offset, _device, inode) = (fields.next(), fields.next(), fields.next());
        let name = fields.next();
        address >= start
            && end <= stop
            && perms.as_bytes().first() == Some(&b'r')
            && perms.as_bytes().get(3) == Some(&b'p')
            && inode == Some("0")
            && name.is_none_or(|name| {
                name == "[heap]" || name == "[stack]" || name.starts_with("[anon:")
            })
    })
}

fn open_how_is_private(pid: i32, address: u64, length: u64) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    let Ok(maps) = fs::read_to_string(format!("/proc/{pid}/maps")) else {
        return false;
    };
    private_open_how(&status, &maps, address, length)
}

fn is_proc_memory_path(path: &Path) -> bool {
    path.starts_with("/proc") && path.file_name() == Some(OsStr::new("mem"))
}

/// Read a paired exit result and reject truncated or mismatched ptrace payloads.
fn syscall_exit_info(pid: i32) -> Option<(u32, i64)> {
    #[repr(C)]
    struct SyscallInfo {
        op: u8,
        reserved: [u8; 3],
        arch: u32,
        ip: u64,
        sp: u64,
        payload: [u64; 8],
    }
    let mut info: SyscallInfo = unsafe { std::mem::zeroed() };
    let count = unsafe {
        libc::ptrace(
            0x420e as _,
            pid,
            std::mem::size_of::<SyscallInfo>(),
            &mut info as *mut _,
        )
    };
    if count < 33 || info.op != 2 {
        return None;
    }
    let result = info.payload[0] as i64;
    let regs = get_regs(pid)?;
    #[cfg(target_arch = "x86_64")]
    let register = regs.rax as i64;
    #[cfg(target_arch = "aarch64")]
    let register = regs.regs[0] as i64;
    (register == result).then_some((info.arch, result))
}

fn syscall_exit_result(pid: i32) -> Option<i64> {
    syscall_exit_info(pid).map(|(_, result)| result)
}

fn syscall_exit_result_if_stopped(pid: i32, status: i32) -> Option<i64> {
    (libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == (libc::SIGTRAP | 0x80))
        .then(|| syscall_exit_info(pid))
        .flatten()
        .filter(|(arch, _)| *arch == AUDIT_ARCH)
        .map(|(_, result)| result)
}

fn fd_position(pid: i32, fd: i32) -> Option<u64> {
    let info = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).ok()?;
    info.lines()
        .find_map(|line| line.strip_prefix("pos:"))
        .and_then(|position| position.trim().parse().ok())
}

fn consumption_candidate(candidates: &HashSet<String>, root: &Path, physical: &Path) -> bool {
    physical
        .strip_prefix(root)
        .ok()
        .and_then(Path::to_str)
        .is_some_and(|key| candidates.contains(key))
}

/// Read up to the buffer length from the tracee; fewer bytes may be available.
fn read_mem_into(pid: i32, addr: u64, buf: &mut [u8]) -> Option<usize> {
    let len = buf.len();
    let local = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: len,
    };
    let remote = libc::iovec {
        iov_base: addr as *mut _,
        iov_len: len,
    };
    let mut n = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
    if n <= 0 {
        // Some sandboxes block process_vm_readv; /proc/pid/mem is the fallback.
        use std::os::unix::fs::FileExt;
        let f = std::fs::File::open(format!("/proc/{pid}/mem")).ok()?;
        n = f.read_at(buf, addr).ok()? as isize;
        if n <= 0 {
            return None;
        }
    }
    Some(n as usize)
}

/// Read up to `len` bytes of the tracee's memory; fewer if the range ends early.
fn read_mem(pid: i32, addr: u64, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = read_mem_into(pid, addr, &mut buf)?;
    buf.truncate(n);
    Some(buf)
}

fn read_cstr(pid: i32, addr: u64) -> Option<Vec<u8>> {
    let mut buf = read_mem(pid, addr, PATH_MAX)?;
    let end = buf.iter().position(|&b| b == 0)?;
    buf.truncate(end);
    Some(buf)
}
struct PendingExec {
    requested: PathBuf,
    argv: Vec<OsString>,
}

struct ExecObserver {
    // The current image for each traced task; a fork inherits its parent's image.
    tasks: HashMap<i32, Option<usize>>,
    pending: HashMap<i32, Option<PendingExec>>,
    deferred: HashMap<i32, Instant>,
    events: Vec<ExecEvent>,
    valid: bool,
    collecting: bool,
}

impl ExecObserver {
    fn new(root: i32) -> Self {
        Self {
            tasks: HashMap::from([(root, None)]),
            deferred: HashMap::new(),
            pending: HashMap::new(),
            events: Vec::new(),
            valid: true,
            collecting: true,
        }
    }

    fn stop_collecting(&mut self) {
        self.collecting = false;
        self.tasks.clear();
        self.pending.clear();
        // Never leave a tracee stopped solely for diagnostic collection.
        for (pid, _) in self.deferred.drain() {
            cont(pid, 0);
        }
    }

    fn invalidate(&mut self) {
        self.stop_collecting();
        self.valid = false;
        self.events.clear();
    }

    fn defer(&mut self, pid: i32, now: Instant) -> bool {
        if !self.collecting || self.tasks.contains_key(&pid) {
            return false;
        }
        if self.deferred.len() >= MAX_EXEC_TASKS {
            self.stop_collecting();
            return false;
        }
        self.deferred.entry(pid).or_insert(now);
        true
    }

    fn hold_remaining(&self, now: Instant) -> Option<Duration> {
        self.deferred
            .values()
            .min()
            .map(|oldest| MAX_EXEC_HOLD.saturating_sub(now.saturating_duration_since(*oldest)))
    }

    fn enter(&mut self, pid: i32, nr: i64, args: &[u64; 6]) {
        if !self.collecting {
            return;
        }
        if !self.tasks.contains_key(&pid) {
            self.stop_collecting();
            return;
        }
        let (path, argv) = if nr == libc::SYS_execve {
            (args[0], args[1])
        } else {
            (args[1], args[2])
        };
        let raw_path = if path == 0 {
            Some(Vec::new())
        } else {
            read_cstr(pid, path)
        };
        let candidate = raw_path.and_then(|path| {
            let requested = if nr == libc::SYS_execveat
                && args[4] as i32 & AT_EMPTY_PATH != 0
                && path.is_empty()
            {
                fs::read_link(format!("/proc/{pid}/fd/{}", args[0] as i32)).ok()?
            } else {
                PathBuf::from(OsString::from_vec(path))
            };
            read_exec_argv(pid, argv).map(|argv| PendingExec { requested, argv })
        });
        // A failed PATH lookup never gets an exec event. Only the candidate associated
        // with a successful PTRACE_EVENT_EXEC is promoted into the observation.
        self.pending.insert(pid, candidate);
    }

    fn fork(&mut self, parent: i32) {
        if !self.collecting {
            return;
        }
        let Some(child) = event_message(parent) else {
            self.stop_collecting();
            return;
        };
        if self.register_child(parent, child) {
            cont(child, 0);
        }
    }

    // Returns whether this child stopped before the fork event and must now resume.
    fn register_child(&mut self, parent: i32, child: i32) -> bool {
        let Some(image) = self.tasks.get(&parent).copied() else {
            self.stop_collecting();
            return false;
        };
        if self.tasks.len() >= MAX_EXEC_TASKS {
            self.stop_collecting();
            return false;
        }
        self.tasks.insert(child, image);
        self.pending.remove(&child);
        self.deferred.remove(&child).is_some()
    }

    fn exec(&mut self, pid: i32) {
        if !self.collecting {
            return;
        }
        // A non-leader thread takes the leader's TID at exec. Linux reports its former
        // TID in the event message, which identifies the pending entry and ancestry.
        let Some(former) = event_message(pid) else {
            self.stop_collecting();
            return;
        };
        let Some(parent) = self.tasks.remove(&former) else {
            self.stop_collecting();
            return;
        };
        let Some(Some(pending)) = self.pending.remove(&former) else {
            self.stop_collecting();
            return;
        };
        if former != pid {
            self.tasks.remove(&pid);
            self.pending.remove(&pid);
        }
        let Some((executable, effective_argv, cwd)) = exec_image(pid) else {
            self.stop_collecting();
            return;
        };
        if !self.reserve_event() {
            return;
        }
        let index = self.events.len();
        self.events.push(ExecEvent {
            parent,
            requested: pending.requested,
            argv: pending.argv,
            executable,
            effective_argv,
            cwd,
        });
        self.tasks.insert(pid, Some(index));
    }

    fn reserve_event(&mut self) -> bool {
        if self.events.len() >= MAX_EXEC_EVENTS {
            self.stop_collecting();
            return false;
        }
        true
    }

    fn exit(&mut self, pid: i32) {
        self.tasks.remove(&pid);
        self.pending.remove(&pid);
        self.deferred.remove(&pid);
    }

    fn finish(self) -> Option<Vec<ExecEvent>> {
        self.valid.then_some(self.events)
    }
}

fn event_message(pid: i32) -> Option<i32> {
    let mut value = 0u64;
    let result = unsafe {
        libc::ptrace(
            libc::PTRACE_GETEVENTMSG as _,
            pid,
            0,
            &mut value as *mut u64,
        )
    };
    if result < 0 {
        None
    } else {
        i32::try_from(value).ok()
    }
}

fn read_exec_argv(pid: i32, address: u64) -> Option<Vec<OsString>> {
    if address == 0 {
        return Some(Vec::new());
    }
    let pointers = read_mem(pid, address, (MAX_EXEC_ARGS + 1) * 8)?;
    let mut argv = Vec::new();
    let mut bytes = 0;
    let mut mem = None;
    for raw in pointers.as_chunks::<8>().0.iter().take(MAX_EXEC_ARGS + 1) {
        let pointer = u64::from_ne_bytes(*raw);
        if pointer == 0 {
            return Some(argv);
        }
        if argv.len() == MAX_EXEC_ARGS {
            return None;
        }
        let arg = read_exec_arg(
            pid,
            pointer,
            MAX_EXEC_ARG_BYTES.checked_sub(bytes)?,
            &mut mem,
        )?;
        bytes += arg.len() + 1;
        argv.push(OsString::from_vec(arg));
    }
    None
}

// Read short arguments into a stack buffer instead of allocating and copying the
// entire remaining argv budget for each one.
fn read_exec_arg(
    pid: i32,
    mut address: u64,
    mut remaining: usize,
    mem: &mut Option<fs::File>,
) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;

    let mut arg = Vec::new();
    let mut buffer = [0u8; 256];
    while remaining > 0 {
        let len = remaining.min(buffer.len());
        let local = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: len,
        };
        let remote = libc::iovec {
            iov_base: address as *mut libc::c_void,
            iov_len: len,
        };
        let result = unsafe { libc::process_vm_readv(pid, &local, 1, &remote, 1, 0) };
        let n = if result > 0 {
            result as usize
        } else {
            if mem.is_none() {
                *mem = Some(fs::File::open(format!("/proc/{pid}/mem")).ok()?);
            }
            mem.as_ref()?.read_at(&mut buffer[..len], address).ok()?
        };
        if n == 0 {
            return None;
        }
        if let Some(end) = buffer[..n].iter().position(|byte| *byte == 0) {
            arg.extend_from_slice(&buffer[..end]);
            return Some(arg);
        }
        arg.extend_from_slice(&buffer[..n]);
        remaining -= n;
        address = address.checked_add(n as u64)?;
    }
    None
}

fn exec_image(pid: i32) -> Option<(PathBuf, Vec<OsString>, PathBuf)> {
    use std::io::Read;

    let proc = format!("/proc/{pid}");
    let executable = fs::read_link(format!("{proc}/exe")).ok()?;
    let cwd = fs::read_link(format!("{proc}/cwd")).ok()?;
    let mut raw = Vec::new();
    fs::File::open(format!("{proc}/cmdline"))
        .ok()?
        .take((MAX_EXEC_ARG_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() > MAX_EXEC_ARG_BYTES || raw.last() != Some(&0) {
        return None;
    }
    raw.pop();
    let argv: Vec<OsString> = raw
        .split(|byte| *byte == 0)
        .map(|arg| OsString::from_vec(arg.to_vec()))
        .collect();
    (argv.len() <= MAX_EXEC_ARGS).then_some((executable, argv, cwd))
}

/// Format the address portion of a network refusal.
fn describe_address(sa: &[u8]) -> String {
    let family = u16::from_ne_bytes([sa[0], sa[1]]) as i32;
    let port = |i: usize| sa.get(i..i + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    match family {
        libc::AF_INET => match (port(2), sa.get(4..8)) {
            (Some(p), Some(a)) => format!("{}.{}.{}.{}:{p}", a[0], a[1], a[2], a[3]),
            _ => "an IPv4 address".to_string(),
        },
        libc::AF_INET6 => match (port(2), sa.get(8..24)) {
            (Some(p), Some(a)) => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(a);
                format!("[{}]:{p}", std::net::Ipv6Addr::from(octets))
            }
            _ => "an IPv6 address".to_string(),
        },
        _ => "a vsock peer".to_string(),
    }
}

enum Peer {
    Network(String),
    Local { what: String, name_service: bool },
    Other,
}

fn classify_peer(sa: &[u8]) -> Peer {
    const NAME_SERVICE_SOCKETS: &[&[u8]] = &[
        b"/var/run/nscd/socket",
        b"/run/nscd/socket",
        b"/run/systemd/resolve/io.systemd.Resolve",
        b"/run/systemd/userdb/io.systemd.DynamicUser",
        b"/run/systemd/userdb/io.systemd.Multiplexer",
        b"/run/systemd/userdb/io.systemd.NameServiceSwitch",
    ];
    match u16::from_ne_bytes([sa[0], sa[1]]) as i32 {
        libc::AF_INET | libc::AF_INET6 | libc::AF_VSOCK => Peer::Network(describe_address(sa)),
        libc::AF_UNIX => {
            let rest = &sa[2..];
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            let what = if end == 0 {
                "an abstract socket".to_string()
            } else {
                String::from_utf8_lossy(&rest[..end]).into_owned()
            };
            Peer::Local {
                what,
                name_service: end != 0 && NAME_SERVICE_SOCKETS.contains(&&rest[..end]),
            }
        }
        _ => Peer::Other,
    }
}

fn push_unit_refusal(refusals: &mut Vec<String>, reason: String) {
    if refusals.len() < MAX_REASONS && !refusals.contains(&reason) {
        refusals.push(reason);
    }
}

fn named_pipe_reason(rec: &Rec<'_>, path: &Path) -> Option<String> {
    if !rec.unit_floor
        || ["/proc", "/sys", "/dev"]
            .iter()
            .any(|prefix| path.starts_with(prefix))
        || rec.ignore.is_ignored(&to_key(&rec.root, path))
        || !fs::metadata(path).is_ok_and(|metadata| metadata.file_type().is_fifo())
    {
        return None;
    }
    Some(format!(
        "it read the named pipe {}, whose writer a file trace cannot see",
        to_key(&rec.root, path)
    ))
}

fn is_dir(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
}

/// Read an ELF PT_INTERP pathname without loading the executable into memory.
fn elf_interpreter(file: &mut fs::File, header: &[u8]) -> io::Result<Option<PathBuf>> {
    use std::io::{Read, Seek, SeekFrom};
    if !header.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid ELF header");
    if header.len() < 64 || !matches!(header[4], 1 | 2) || !matches!(header[5], 1 | 2) {
        return Err(invalid());
    }
    let little = header[5] == 1;
    let u16_at = |b: &[u8], i| {
        let x: [u8; 2] = b[i..i + 2].try_into().unwrap();
        if little {
            u16::from_le_bytes(x)
        } else {
            u16::from_be_bytes(x)
        }
    };
    let u32_at = |b: &[u8], i| {
        let x: [u8; 4] = b[i..i + 4].try_into().unwrap();
        if little {
            u32::from_le_bytes(x)
        } else {
            u32::from_be_bytes(x)
        }
    };
    let u64_at = |b: &[u8], i| {
        let x: [u8; 8] = b[i..i + 8].try_into().unwrap();
        if little {
            u64::from_le_bytes(x)
        } else {
            u64::from_be_bytes(x)
        }
    };
    let wide = header[4] == 2;
    let (phoff, entsize, count, need) = if wide {
        (
            u64_at(header, 32),
            u16_at(header, 54) as u64,
            u16_at(header, 56) as u64,
            56usize,
        )
    } else {
        (
            u32_at(header, 28) as u64,
            u16_at(header, 42) as u64,
            u16_at(header, 44) as u64,
            32usize,
        )
    };
    if count == 0 {
        return Ok(None);
    }
    let length = file.metadata()?.len();
    let total = entsize.checked_mul(count).ok_or_else(invalid)?;
    if entsize < need as u64
        || total > 65536
        || phoff.checked_add(total).is_none_or(|end| end > length)
    {
        return Err(invalid());
    }
    let mut program = [0u8; 56];
    for i in 0..count {
        file.seek(SeekFrom::Start(phoff + i * entsize))?;
        file.read_exact(&mut program[..need])?;
        if u32_at(&program, 0) != 3 {
            continue;
        }
        let (offset, size) = if wide {
            (u64_at(&program, 8), u64_at(&program, 32))
        } else {
            (u32_at(&program, 4) as u64, u32_at(&program, 16) as u64)
        };
        if size < 2
            || size > PATH_MAX as u64
            || offset.checked_add(size).is_none_or(|end| end > length)
        {
            return Err(invalid());
        }
        let mut target = [0u8; PATH_MAX];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut target[..size as usize])?;
        if target[size as usize - 1] != 0 || target[..size as usize - 1].contains(&0) {
            return Err(invalid());
        }
        return Ok(Some(PathBuf::from(OsString::from_vec(
            target[..size as usize - 1].to_vec(),
        ))));
    }
    Ok(None)
}

fn proc_magic_link(path: &Path) -> bool {
    let parts: Vec<&str> = path.iter().filter_map(|part| part.to_str()).collect();
    if parts.len() < 4 || parts[1] != "proc" || !parts[2].bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut index = 3;
    if parts.get(index) == Some(&"task") {
        if !parts
            .get(index + 1)
            .is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        index += 2;
    }
    match parts.get(index) {
        Some(&"cwd" | &"root" | &"exe") => parts.len() == index + 1,
        Some(&"fd" | &"map_files") => parts.len() == index + 2,
        _ => false,
    }
}

/// A reason the planner cannot replay the run. The first one also stops content hashing.
fn push_reason(t: &mut Trace, why: String) {
    if t.unplannable.len() < MAX_REASONS && !t.unplannable.contains(&why) {
        t.unplannable.push(why);
    }
}

/// A missing name is comparable only when its nearest extant ancestor is a directory.
fn physical_missing_parent(path: &Path) -> bool {
    for ancestor in path.ancestors().skip(1) {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => return metadata.file_type().is_dir(),
            Err(error) if is_absent(&error) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Only the verified null and controlling-terminal devices are harmless to covered paths.
fn harmless_device(path: &Path, metadata: &fs::Metadata) -> bool {
    let device = match path.to_str() {
        Some("/dev/null") => libc::makedev(1, 3),
        Some("/dev/tty") => libc::makedev(5, 0),
        _ => return false,
    };
    metadata.file_type().is_char_device() && metadata.rdev() == device
}

fn is_harmless_device(path: &Path) -> bool {
    (path == Path::new("/dev/null") || path == Path::new("/dev/tty"))
        && fs::metadata(path).is_ok_and(|metadata| harmless_device(path, &metadata))
}

fn footprint_inode(t: &mut Trace, metadata: io::Result<fs::Metadata>) {
    match metadata {
        Ok(metadata) => {
            t.footprint.inodes.insert((metadata.dev(), metadata.ino()));
        }
        Err(_) => t.footprint.unknown = true,
    }
}

fn note_symlink_write(t: &mut Trace, symlink_route: bool, live_tasks: usize) {
    if symlink_route && live_tasks > 1 {
        t.footprint.unknown = true;
    }
}

/// A link whose source is relative to an explicit directory descriptor. Another task that shares
/// the descriptor table can rebind that descriptor between the tracer's read of it and the
/// kernel's lookup, so the link can take a different inode. Path-named sources are not affected.
fn source_named_by_descriptor(olddirfd: Option<i32>, source: &[u8]) -> bool {
    olddirfd.is_some_and(|fd| fd != AT_FDCWD) && source.first().is_some_and(|byte| *byte != b'/')
}

/// Capture first observations without changing the existing touched-path bookkeeping.
#[allow(clippy::too_many_arguments)]
fn record_touch(
    t: &mut Trace,
    rec: Option<&mut Rec<'_>>,
    path: PathBuf,
    read: bool,
    listed: bool,
    content: bool,
    route_physical: bool,
    fifo_allowed: bool,
) {
    #[cfg(feature = "fault-injection")]
    coverage_tap::observation(
        &path,
        read,
        listed,
        content,
        rec.as_ref().map(|rec| (rec.ignore, rec.root.as_path())),
    );

    node_probe_touch(&path);
    let entry = t.touched.entry(path);
    let path = entry.key();
    if let (Some(rec), Some(seen)) = (rec, t.seen.as_mut()) {
        let eligible = !path
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
            && !["/proc", "/sys", "/dev"]
                .iter()
                .any(|prefix| path.starts_with(prefix))
            && !t.written.contains(path)
            && !path.strip_prefix(&rec.root).ok().is_some_and(|relative| {
                relative.components().any(|part| part.as_os_str() == ".git")
            })
            && if rec.unit_floor && path.to_str().is_none() {
                !rec.ignore.ignores_utf8_ancestor(&rec.root, path)
            } else {
                !rec.ignore.is_ignored(&to_key(&rec.root, path))
            };
        if eligible {
            if !seen.contains_key(path) {
                let first = identity::observe(path);
                let route = route_physical
                    && (!matches!(first, Seen::Absent) || physical_missing_parent(path));
                seen.insert(
                    path.to_path_buf(),
                    Observation {
                        seen: first,
                        route_physical: route,
                        appeared: false,
                    },
                );
            }
            if let Some(observation) = seen.get_mut(path) {
                if rec.unit_floor
                    && content
                    && fifo_allowed
                    && matches!(observation.seen, Seen::Special | Seen::Symlink(_))
                {
                    if let Some(reason) = named_pipe_reason(rec, path) {
                        push_unit_refusal(&mut t.unit_refusals, reason);
                    }
                }
                if (matches!(observation.seen, Seen::Absent)
                    || (rec.unit_floor && matches!(observation.seen, Seen::Unreadable)))
                    && fs::symlink_metadata(path).is_ok()
                {
                    observation.appeared = true;
                }
                if content
                    && identity::hash_racy_at_read(
                        &mut observation.seen,
                        path,
                        identity::now_ns(),
                        &mut rec.read_budget,
                    )
                    && rec.read_budget.logged < 32
                    && std::env::var_os("STOOP_DEBUG").is_some()
                {
                    eprintln!(
                        "stoop: debug: hashed {} at the read",
                        to_key(&rec.root, path)
                    );
                    rec.read_budget.logged += 1;
                }
            }
            if listed && !t.listings.contains_key(path) {
                if let Ok(metadata) = fs::symlink_metadata(path) {
                    if metadata.is_dir() {
                        let stat = identity::dir_stat(&metadata);
                        let names =
                            identity::racy(stat.mtime_ns, stat.ctime_ns, identity::now_ns())
                                .then(|| {
                                    identity::read_names_quiet(
                                        path,
                                        &stat,
                                        identity::MAX_LISTED_NAMES,
                                    )
                                })
                                .flatten();
                        t.listings
                            .insert(path.to_path_buf(), identity::ListSeen { stat, names });
                    }
                }
            }
        }
    }
    let touch = entry.or_default();
    touch.read |= read;
    touch.listed |= listed;
    touch.content |= content;
}

impl Rec<'_> {
    /// Whether a write, a namespace change or an owner change at `raw` can change what Git reads
    /// for attributes or configuration. The watched set names those files (see `oid_attrs`), so
    /// writes to other paths keep the run's blob ids. Inside the repository, the git directory
    /// counts by the same names, and a file with a second name, an attribute file or a nested
    /// `.git` counts too. Physical paths that cannot be placed count.
    fn invalidates_oids(&mut self, raw: &Path, follows: bool) -> bool {
        let Some(epoch) = self.oid_epoch.clone() else {
            return false;
        };
        let link_meta = fs::symlink_metadata(raw);
        let metadata = if follows {
            fs::metadata(raw)
        } else {
            fs::symlink_metadata(raw)
        };
        if metadata.as_ref().is_err_and(|e| !is_absent(e)) {
            return true;
        }
        if metadata.as_ref().is_ok_and(|m| {
            let kind = m.file_type();
            kind.is_char_device() || kind.is_block_device() || kind.is_fifo() || kind.is_socket()
        }) {
            return false;
        }
        let physical = if follows && link_meta.as_ref().is_ok_and(|m| m.file_type().is_symlink()) {
            fs::canonicalize(raw).ok()
        } else {
            self.phys.locate(raw).map(|location| location.path)
        };
        let Some(physical) = physical else {
            return true;
        };
        let watched = epoch.watch.names_contain(&physical)
            || metadata
                .as_ref()
                .is_ok_and(|m| epoch.watch.is_watched_file(m));
        if !physical.starts_with(self.phys.real()) {
            return watched;
        }
        if physical.starts_with(&epoch.git_dir) || physical.starts_with(&epoch.common_dir) {
            return watched;
        }
        watched
            || physical
                .file_name()
                .is_some_and(|name| name == ".gitattributes")
            || physical
                .components()
                .any(|component| component.as_os_str() == ".git")
            // An attribute file or a config file may share an inode with another name.
            || metadata.is_ok_and(|m| m.is_file() && m.nlink() > 1)
    }

    /// Whether the name `raw` lies in the repository, or cannot be placed at all.
    fn in_repo(&mut self, raw: &Path) -> bool {
        let real = self.phys.real().to_path_buf();
        self.phys
            .locate(raw)
            .is_none_or(|location| location.path.starts_with(&real))
    }

    /// Whether the name `raw` is a watched name, or cannot be placed at all.
    fn watched_name(&mut self, raw: &Path) -> bool {
        let Some(epoch) = self.oid_epoch.clone() else {
            return false;
        };
        self.phys
            .locate(raw)
            .is_none_or(|location| epoch.watch.names_contain(&location.path))
    }

    fn key_text(&self, lex: &Path) -> String {
        to_key(&self.root, lex)
    }

    /// The repository key of a physical path, when the path is recordable: inside the
    /// root, not under `.git`, not ignored. A non-UTF-8 name is refused with a reason.
    fn key_of(&self, phys: &Path, t: &mut Trace) -> Option<String> {
        let rel = self.phys.repo_rel(phys)?;
        if rel.components().any(|c| c.as_os_str() == ".git") {
            return None;
        }
        let Some(key) = rel.to_str() else {
            if t.unsound.len() < 16 {
                t.unsound
                    .push("it used a path in the repository that is not valid UTF-8".into());
            }
            return None;
        };
        if self.ignore.is_ignored(key) {
            return None;
        }
        Some(key.to_string())
    }

    /// Follow each parent component in kernel order. A preceding outside alias may enter
    /// the repository before another symlink is encountered; `..` follows link targets.
    fn links_below_root(&mut self, raw: &Path) -> Option<Vec<PathBuf>> {
        use std::collections::VecDeque;
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStrExt;
        let parent = raw.parent()?.to_path_buf();
        if let Some(cached) = self.link_walks.get(&parent) {
            return Some(cached.clone());
        }
        let mut parts: VecDeque<OsString> = raw
            .parent()?
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .filter(|p| !p.is_empty() && *p != b".")
            .map(|p| OsString::from_vec(p.to_vec()))
            .collect();
        let mut current = PathBuf::from("/");
        let mut links = 0;
        let mut found = Vec::new();
        while let Some(part) = parts.pop_front() {
            if part.as_bytes() == b".." {
                current.pop();
                continue;
            }
            current.push(part);
            if fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) {
                if current.starts_with(self.phys.real()) {
                    found.push(current.clone());
                }
                links += 1;
                if links > 40 {
                    return None;
                }
                let target = fs::read_link(&current).ok()?;
                current.pop();
                if target.is_absolute() {
                    current = PathBuf::from("/");
                }
                let expanded: Vec<OsString> = target
                    .as_os_str()
                    .as_bytes()
                    .split(|b| *b == b'/')
                    .filter(|p| !p.is_empty() && *p != b".")
                    .map(|p| OsString::from_vec(p.to_vec()))
                    .collect();
                for part in expanded.into_iter().rev() {
                    parts.push_front(part);
                }
            }
        }
        self.link_walks.insert(parent, found.clone());
        Some(found)
    }

    fn forget_walks(&mut self, path: &Path) {
        let keys: Vec<PathBuf> = self
            .link_walks
            .range(path.to_path_buf()..)
            .take_while(|(key, _)| key.starts_with(path))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            self.link_walks.remove(&key);
        }
    }

    /// Record a write to `raw` (absolute, possibly with `..`). `follows` indicates
    /// whether a symlink at `raw` is followed. Returns the key when in scope.
    fn write(&mut self, t: &mut Trace, raw: &Path, follows: bool) -> Option<String> {
        let lex = absolutize(Path::new("/"), raw);
        self.forget_walks(&lex);
        self.forget_walks(raw);
        self.phys.forget(&lex);
        self.phys.forget(raw);
        let mut target = raw.to_path_buf();
        if follows && fs::symlink_metadata(raw).is_ok_and(|m| m.file_type().is_symlink()) {
            // The write lands on the link's target, which is not named here. A link whose
            // link and target are both outside the repository is nothing to record.
            let resolved = fs::canonicalize(raw).ok();
            let link_path = self.phys.locate(raw)?.path;
            let link_in_scope = self.key_of(&link_path, t).is_some();
            let target_in_scope = match &resolved {
                Some(r) => {
                    let target_path = self.phys.locate(r)?.path;
                    self.key_of(&target_path, t).is_some()
                }
                None => false,
            };
            if !link_in_scope && !target_in_scope {
                return None;
            }
            let link = self.key_text(&lex);
            push_reason(t, format!("it wrote through the symlink {link}"));
            target = resolved?;
        }
        let loc = self.phys.locate(&target)?;
        self.forget_walks(&loc.path);
        self.phys.forget(&loc.path);
        let key = self.key_of(&loc.path, t)?;
        for link in self.links_below_root(raw).unwrap_or_default() {
            let name = to_key(self.phys.real(), &link);
            record_touch(t, Some(self), link, true, false, false, true, true);
            push_reason(t, format!("it wrote through the symlink {name}"));
        }
        if !t.priors.contains_key(&key) {
            // A create fails when its parent is missing or is not a directory. A later commit
            // that adds the parent would change that outcome, so the parent's state is recorded.
            self.parent_prior(t, &loc.path);
            if let Some(id) = self.prior_id(t, &loc.path, &key) {
                t.priors.insert(key.clone(), id);
            }
        }
        t.keys.insert(loc.path, key.clone());
        Some(key)
    }

    fn parent_prior(&mut self, t: &mut Trace, phys: &Path) {
        let Some(parent) = phys.parent() else { return };
        let Some(pkey) = self.key_of(parent, t) else {
            return;
        };
        if t.priors.contains_key(&pkey) {
            return;
        }
        match fs::symlink_metadata(parent) {
            Err(e) if is_absent(&e) => {
                t.priors.insert(pkey, "a".to_string());
            }
            Ok(m) if m.is_file() => {
                if let Some(id) = self.prior_id(t, parent, &pkey) {
                    t.priors.insert(pkey, id);
                }
            }
            _ => {}
        }
    }

    /// What `phys` holds right now, in the id form a proof uses. `None` when it cannot be
    /// stated (and the run is then unplannable with a reason).
    fn prior_id(&mut self, t: &mut Trace, phys: &Path, key: &str) -> Option<String> {
        let m = match fs::symlink_metadata(phys) {
            Ok(m) => m,
            Err(e) if is_absent(&e) => return Some("a".to_string()),
            Err(_) => {
                push_reason(
                    t,
                    format!("could not read what {key} held before the run wrote it"),
                );
                return None;
            }
        };
        let ft = m.file_type();
        if ft.is_symlink() {
            return match fs::read_link(phys)
                .ok()
                .and_then(|p| p.into_os_string().into_string().ok())
            {
                Some(target) => Some(format!("l:{target}")),
                None => {
                    t.unsound.push(format!(
                        "the link {key} has an unreadable or non-UTF-8 target"
                    ));
                    None
                }
            };
        }
        if ft.is_dir() {
            return Some("d".to_string());
        }
        if !ft.is_file() {
            push_reason(t, format!("{key} is a special file"));
            return None;
        }
        self.prior_content_id(t, phys, key, &m)
    }

    fn prior_content_id(
        &mut self,
        t: &mut Trace,
        phys: &Path,
        key: &str,
        m: &fs::Metadata,
    ) -> Option<String> {
        let exec = m.mode() & 0o111 != 0;
        let size = m.len();
        if size > MAX_FILE_BYTES || self.hashed + size > MAX_RUN_BYTES {
            push_reason(
                t,
                format!("{key} is too large to record before the run wrote it ({size} bytes)"),
            );
            return None;
        }
        if !t.unplannable.is_empty() {
            // Once replay is already impossible, avoid hashing more content.
            return None;
        }
        let basis = (!t.oid_attrs_changed)
            .then(|| {
                self.oid_epoch
                    .as_ref()
                    .and_then(|epoch| epoch.basis.get(key))
            })
            .flatten()
            .cloned();
        let with_oid = basis.as_ref().is_some_and(|basis| basis.allows_oid());
        let hash = if self
            .prior_binding
            .as_ref()
            .is_some_and(|binding| binding.key == key)
        {
            hash_file_with_identity(phys, with_oid).map(|(hash, oid, bound)| {
                if let (Some(binding), Some(bound)) = (&mut self.prior_binding, bound) {
                    // The pathname stat chose this prefix, so it must be the descriptor's stat.
                    binding.verified = identity::matches_prior(&binding.seen, &bound, &hash)
                        && identity::file_stat(m) == bound.before;
                }
                (hash, oid)
            })
        } else if with_oid {
            hash_file_with_oid(phys)
        } else {
            hash_file(phys).map(|hash| (hash, None))
        };
        match hash {
            Ok((h, oid)) => {
                if let Some(basis) = basis {
                    if let Some(oid) = oid {
                        t.prior_oids.insert(key.to_owned(), oid);
                    }
                    t.prior_oid_bases.insert(key.to_owned(), basis);
                }
                self.hashed += size;
                Some(file_id(exec, &h))
            }
            Err(_) => {
                push_reason(t, format!("could not read {key} before the run wrote it"));
                None
            }
        }
    }
}

fn plain_argument(pid: i32, args: &[u64; 6], dirfd: Option<usize>, path: usize) -> bool {
    if dirfd.is_some_and(|index| args[index] as i32 != AT_FDCWD) {
        return false;
    }
    let Some(raw) = read_cstr(pid, args[path]) else {
        return false;
    };
    !raw.is_empty()
        && std::str::from_utf8(&raw).is_ok()
        && !raw.split(|byte| *byte == b'/').any(|part| part == b"..")
}
fn successful_rename(result: i64) -> bool {
    result == 0
}

// Rename can change ctime; the full landing stat, including exit ctime, is checked later.
fn same_renamed_file(before: &identity::FileStat, after: &identity::FileStat) -> bool {
    before.dev == after.dev
        && before.ino == after.ino
        && before.size == after.size
        && before.mode == after.mode
        && before.mtime_ns == after.mtime_ns
}

fn prior_or_ancestor_exists(trace: &Trace, key: &str) -> bool {
    Path::new(key)
        .ancestors()
        .take_while(|part| !part.as_os_str().is_empty())
        .filter_map(Path::to_str)
        .any(|part| trace.priors.contains_key(part))
}

fn invalidate_landing_inode(
    trace: &mut Trace,
    inodes: &mut HashMap<(u64, u64), String>,
    metadata: &fs::Metadata,
) {
    if let Some(key) = inodes.remove(&(metadata.dev(), metadata.ino())) {
        trace.atomic_landings.remove(&key);
    }
}

fn invalidate_landing_path(
    trace: &mut Trace,
    inodes: &mut HashMap<(u64, u64), String>,
    root: &Path,
    path: &Path,
) {
    if trace.atomic_landings.is_empty() {
        return;
    }
    if root.starts_with(path) {
        trace.atomic_landings.clear();
        inodes.clear();
        return;
    }
    let Ok(relative) = path.strip_prefix(root) else {
        return;
    };
    let Some(key) = relative.to_str() else {
        trace.atomic_landings.clear();
        inodes.clear();
        return;
    };
    if key.is_empty() {
        trace.atomic_landings.clear();
        inodes.clear();
        return;
    }
    // Descendants of `key` are the names under `key/`, which sort together. A sibling such as
    // `key.old` sorts between `key` and `key/f`, so the scan starts at the prefix, not at `key`.
    let prefix = format!("{key}/");
    let mut names: Vec<String> = trace
        .atomic_landings
        .range(prefix.clone()..)
        .take_while(|(name, _)| name.starts_with(&prefix))
        .map(|(name, _)| name.clone())
        .collect();
    names.push(key.to_owned());
    for name in names {
        if let Some(landing) = trace.atomic_landings.remove(&name) {
            inodes.remove(&(landing.stat.dev, landing.stat.ino));
        }
    }
}

/// A witness names a file by an ordinary spelling only. Below the canonical root, no component may
/// be a symbolic link, because resolving one would name a different file than the spelling does.
/// A path outside the root, such as a `/proc` route, is refused.
fn plain_route(real: &Path, lexical: &Path) -> bool {
    let Ok(below) = lexical.strip_prefix(real) else {
        return false;
    };
    let mut at = real.to_path_buf();
    for part in below.components() {
        at.push(part);
        if fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
thread_local! {
    static READ_WITNESS_STOPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CONSUMPTION_OPEN_STOPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Tracer<'_> {
    /// Match raw candidate names, including a physical target reached through an alias.
    fn request_consumption_candidate(&mut self, pid: i32, path: &Path) {
        if !self.observe_consumption || self.shared_fds {
            return;
        }
        let Some(candidates) = self.consumption_candidates else {
            return;
        };
        let Some(rec) = self.rec.as_mut() else { return };
        let direct = consumption_candidate(candidates, rec.phys.real(), path);
        let seen = self.t.seen.as_ref();
        let ordinary = seen
            .and_then(|observations| observations.get(path))
            .is_some_and(|observation| !matches!(observation.seen, Seen::Symlink(_)));
        let matched = if direct {
            true
        } else if ordinary {
            false
        } else {
            let Some(location) = rec.phys.locate(path) else {
                return;
            };
            if consumption_candidate(candidates, rec.phys.real(), &location.path) {
                true
            } else {
                let link = seen
                    .and_then(|observations| observations.get(&location.path))
                    .is_some_and(|observation| matches!(observation.seen, Seen::Symlink(_)));
                link && fs::canonicalize(&location.path)
                    .is_ok_and(|target| consumption_candidate(candidates, rec.phys.real(), &target))
            }
        };
        if matched {
            #[cfg(test)]
            CONSUMPTION_OPEN_STOPS.with(|count| count.set(count.get() + 1));
            self.pending_consumption.insert(pid);
        }
    }

    /// Initial and final offsets are inspected only for descriptors opened by this tracee.
    /// Seeking, rebinding or sharing makes the inference unavailable rather than guessing.
    fn after_consumption_stop(&mut self, pid: i32) {
        if !self.pending_consumption.remove(&pid) || self.shared_fds {
            return;
        }
        let Some((arch, result)) = syscall_exit_info(pid) else {
            return;
        };
        #[cfg(feature = "fault-injection")]
        coverage_tap::outcome(pid, "consumption", Some(result));

        let Ok(fd) = i32::try_from(result) else {
            return;
        };
        if arch != AUDIT_ARCH || fd < 0 {
            return;
        }
        let Some(rec) = &self.rec else { return };
        let proc_path = format!("/proc/{pid}/fd/{fd}");
        let Ok(metadata) = fs::metadata(&proc_path) else {
            return;
        };
        if !metadata.is_file() || metadata.len() == 0 || fd_position(pid, fd) != Some(0) {
            return;
        }
        let Ok(path) = fs::read_link(&proc_path) else {
            return;
        };
        if path.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
            return;
        }
        let Ok(relative) = path.strip_prefix(rec.phys.real()) else {
            return;
        };
        let Some(key) = relative.to_str() else { return };
        if rec.ignore.is_ignored(key) {
            return;
        }
        self.consumption_fds
            .insert((pid, fd), identity::file_stat(&metadata));
    }

    fn close_consumed(&mut self, pid: i32, fd: i32) {
        let Some(before) = self.consumption_fds.remove(&(pid, fd)) else {
            return;
        };
        if self.shared_fds || fd_position(pid, fd).is_none_or(|pos| pos < before.size) {
            return;
        }
        let Ok(metadata) = fs::metadata(format!("/proc/{pid}/fd/{fd}")) else {
            return;
        };
        if metadata.is_file() && identity::file_stat(&metadata) == before {
            self.t.consumed.insert(before);
        }
    }

    fn invalidate_consumption_inode(&mut self, pid: i32, fd: i32) {
        if self.consumption_fds.is_empty() {
            return;
        }
        match fs::metadata(format!("/proc/{pid}/fd/{fd}")) {
            Ok(metadata) => self
                .consumption_fds
                .retain(|_, stat| stat.dev != metadata.dev() || stat.ino != metadata.ino()),
            Err(_) => self.consumption_fds.clear(),
        }
    }

    fn mark_shared_context(&mut self) {
        self.shared_context = true;
        self.pending_witness.clear();
        self.confirmed_reads.clear();
        self.t.atomic_landings.clear();
        self.landing_inodes.clear();
    }
    fn release_shared_task(&mut self, task: i32, exited: bool) {
        // CLONE_FS can survive exec. Retain the combined sharing mark there;
        // this also conservatively retains CLONE_FILES until task exit.
        if exited {
            self.shared_path_tasks.remove(&task);
        }
        self.pending_path_shares.remove(&task);
        if let Some((parent, was_shared)) = self.vfork_parents.remove(&task) {
            // A vfork parent is suspended until its child execs or exits. Keep
            // its marker if any other marked task could still share its VM.
            if !was_shared && self.shared_vm_tasks.iter().all(|other| *other == parent) {
                self.shared_vm_tasks.remove(&parent);
            }
        }
    }

    fn note_vm_fork(&mut self, parent: i32, child: Option<i32>, vfork: bool) {
        let path_shared = self.pending_path_shares.remove(&parent).unwrap_or(false);
        if path_shared {
            self.shared_path_tasks.insert(parent);
            if let Some(child) = child {
                self.shared_path_tasks.insert(child);
            }
        }
        if vfork {
            if let Some(child) = child {
                self.vfork_parents
                    .insert(child, (parent, self.shared_vm_tasks.contains(&parent)));
            }
        }
        let shared = self.pending_shared_clone.remove(&parent);
        if vfork || shared {
            self.shared_vm_tasks.insert(parent);
            if let Some(child) = child {
                self.shared_vm_tasks.insert(child);
            }
        }
    }

    /// The spelling a call names, joined onto its directory and not yet mapped through a proc
    /// magic link. `resolve` maps the same join, so a witness compares the two.
    fn lexical_path(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        path: usize,
    ) -> Option<PathBuf> {
        let raw = read_cstr(pid, args[path])?;
        let p = PathBuf::from(OsString::from_vec(raw));
        if p.is_absolute() {
            return Some(without_dots(&p));
        }
        let base = match dirfd.map(|i| args[i] as i32) {
            None | Some(AT_FDCWD) => self.cwd(pid),
            Some(fd) => fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok(),
        }?;
        Some(without_dots(&base.join(&p)))
    }

    /// Return a key only for an exact, unredirected repository path.
    fn exact_key(&mut self, path: &Path) -> Option<String> {
        let rec = self.rec.as_mut()?;
        if !path.starts_with(rec.phys.real()) {
            return None;
        }
        // A witness lookup must not fill the parent cache that the legacy writer reads (P2-5).
        let loc = rec.phys.locate_uncached(path)?;
        if loc.redirected || loc.path != path {
            return None;
        }
        let rel = rec.phys.repo_rel(path)?;
        if rel.components().any(|part| part.as_os_str() == ".git") {
            return None;
        }
        let key = rel.to_str()?;
        if rec.ignore.is_ignored(key) {
            return None;
        }
        Some(key.to_owned())
    }

    fn eligible_observation(&self, path: &Path, seen: &Seen) -> bool {
        let Seen::File(first, hash) = seen else {
            return false;
        };
        if matches!(hash, identity::ReadHash::StatOnly) {
            return false;
        }
        let Some(observation) = self.t.seen.as_ref().and_then(|seen| seen.get(path)) else {
            return false;
        };
        if !matches!(&observation.seen, Seen::File(stat, _) if stat == first) {
            return false;
        }
        identity::skip(
            &self.t.footprint,
            Some(observation),
            path,
            false,
            &identity::Post::FileStat(*first),
        )
        .is_none()
    }

    fn request_read_witness(&mut self, pid: i32, candidate: ReadCandidate) {
        #[cfg(test)]
        READ_WITNESS_STOPS.with(|count| count.set(count.get() + 1));
        self.pending_witness
            .insert(pid, PendingWitness::Read(candidate));
    }

    fn read_candidate(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        argument: usize,
        path: &Path,
    ) -> Option<ReadCandidate> {
        if self.shared_context
            || self.confirmed_reads.contains_key(path)
            || self.rec.as_ref().is_none_or(|rec| {
                !path.starts_with(rec.phys.real())
                    || rec.read_budget.hashed >= identity::READ_HASH_BUDGET
            })
            || !plain_argument(pid, args, dirfd, argument)
        {
            return None;
        }
        let lexical = self.lexical_path(pid, args, dirfd, argument)?;
        // The witness names the ordinary spelling only: a /proc route or a symlink on the way
        // would name a different file from the one the call resolved (P2-2).
        if lexical.as_path() != path
            || !self
                .rec
                .as_ref()
                .is_some_and(|rec| plain_route(rec.phys.real(), &lexical))
        {
            return None;
        }
        let key = self.exact_key(path)?;
        if prior_or_ancestor_exists(&self.t, &key) {
            return None;
        }
        let seen = self.t.seen.as_ref()?.get(path)?.seen.clone();
        let Seen::File(stat, _) = &seen else {
            return None;
        };
        let metadata = fs::symlink_metadata(path).ok()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || identity::file_stat(&metadata) != *stat
            || !self.eligible_observation(path, &seen)
        {
            return None;
        }
        Some(ReadCandidate {
            path: path.to_path_buf(),
            seen,
        })
    }

    fn after_witness_stop(&mut self, pid: i32) {
        let Some(pending) = self.pending_witness.remove(&pid) else {
            return;
        };
        let Some(result) = syscall_exit_result(pid) else {
            return;
        };
        #[cfg(feature = "fault-injection")]
        coverage_tap::outcome(pid, "witness", Some(result));

        if self.shared_context {
            return;
        }
        match pending {
            PendingWitness::Read(candidate) => {
                let Ok(fd) = i32::try_from(result) else {
                    return;
                };
                if fd < 0 {
                    return;
                }
                let proc_path = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
                let Ok(name) = fs::read_link(&proc_path) else {
                    return;
                };
                let Ok(metadata) = fs::metadata(&proc_path) else {
                    return;
                };
                let Seen::File(first, _) = &candidate.seen else {
                    return;
                };
                let Some(key) = self.exact_key(&candidate.path) else {
                    return;
                };
                if name != candidate.path
                    || !metadata.is_file()
                    || metadata.nlink() != 1
                    || identity::file_stat(&metadata) != *first
                    || prior_or_ancestor_exists(&self.t, &key)
                    || !self.eligible_observation(&candidate.path, &candidate.seen)
                {
                    return;
                }
                self.confirmed_reads.insert(candidate.path, candidate.seen);
            }
            PendingWitness::Rename(candidate) => {
                if !successful_rename(result)
                    || self.live_tasks.len() != 1
                    || self.t.footprint.writes_unknown()
                    || identity::link_route_unknown(&self.t.footprint)
                {
                    return;
                }
                if !matches!(fs::symlink_metadata(&candidate.from), Err(error) if is_absent(&error))
                {
                    return;
                }
                let Some(parent) = candidate
                    .to
                    .parent()
                    .and_then(|path| fs::metadata(path).ok())
                else {
                    return;
                };
                let Ok(metadata) = fs::symlink_metadata(&candidate.to) else {
                    return;
                };
                let stat = identity::file_stat(&metadata);
                if !parent.is_dir()
                    || (parent.dev(), parent.ino()) != candidate.parent
                    || !metadata.is_file()
                    || metadata.nlink() != 1
                    || !same_renamed_file(&candidate.source, &stat)
                    || self.exact_key(&candidate.to).as_deref() != Some(candidate.key.as_str())
                {
                    return;
                }
                let inode = (stat.dev, stat.ino);
                if let Some(previous) = self
                    .t
                    .atomic_landings
                    .insert(candidate.key.clone(), AtomicLanding { stat })
                {
                    self.landing_inodes
                        .remove(&(previous.stat.dev, previous.stat.ino));
                }
                self.landing_inodes.insert(inode, candidate.key);
            }
        }
    }

    fn rename_candidate(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        operation: RenameOperation<'_>,
    ) -> Option<(RenameCandidate, Seen)> {
        let RenameOperation {
            from,
            to,
            flags,
            a,
            b,
            a_meta,
            b_meta,
        } = operation;
        if self.rec.is_none()
            || self.shared_context
            || self.live_tasks.len() != 1
            || flags.is_some_and(|index| args[index] != 0)
            || !plain_argument(pid, args, from.0, from.1)
            || !plain_argument(pid, args, to.0, to.1)
            || a == b
            || a.parent() != b.parent()
        {
            return None;
        }
        let source = a_meta?;
        let destination = b_meta?;
        if !source.is_file()
            || !destination.is_file()
            || source.nlink() != 1
            || destination.nlink() != 1
            || (source.dev(), source.ino()) == (destination.dev(), destination.ino())
        {
            return None;
        }
        let (Some(lex_a), Some(lex_b)) = (
            self.lexical_path(pid, args, from.0, from.1),
            self.lexical_path(pid, args, to.0, to.1),
        ) else {
            return None;
        };
        // Both operands must be ordinary spellings, as for a read witness (P2-2).
        if lex_a.as_path() != a
            || lex_b.as_path() != b
            || !self.rec.as_ref().is_some_and(|rec| {
                plain_route(rec.phys.real(), &lex_a) && plain_route(rec.phys.real(), &lex_b)
            })
        {
            return None;
        }
        let source_key = self.exact_key(a)?;
        let key = self.exact_key(b)?;
        if self.t.keys.get(a) != Some(&source_key)
            || self.t.priors.get(&source_key).map(String::as_str) != Some("a")
            || prior_or_ancestor_exists(&self.t, &key)
        {
            return None;
        }
        let seen = self.confirmed_reads.get(b)?.clone();
        let Seen::File(first, _) = &seen else {
            return None;
        };
        if identity::file_stat(destination) != *first || !self.eligible_observation(b, &seen) {
            return None;
        }
        let parent = fs::metadata(a.parent()?).ok()?;
        if !parent.is_dir() {
            return None;
        }
        let source_stat = identity::file_stat(source);
        Some((
            RenameCandidate {
                from: a.to_path_buf(),
                to: b.to_path_buf(),
                key,
                source: source_stat,
                parent: (parent.dev(), parent.ino()),
            },
            seen,
        ))
    }

    /// Capture writable inherited descriptors even when no Git OID epoch exists.
    fn inspect_footprint_fds(&mut self, pid: i32) {
        if self.rec.is_none() {
            return;
        }
        let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            self.t.footprint.unknown = true;
            return;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.t.footprint.unknown = true;
                continue;
            };
            let info = PathBuf::from(format!("/proc/{pid}/fdinfo")).join(entry.file_name());
            let flags = fs::read_to_string(info).ok().and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("flags:"))
                    .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            });
            let Some(flags) = flags else {
                self.t.footprint.unknown = true;
                continue;
            };
            if flags & libc::O_CLOEXEC as u32 != 0
                || flags & libc::O_ACCMODE as u32 == libc::O_RDONLY as u32
            {
                continue;
            }
            footprint_inode(&mut self.t, fs::metadata(entry.path()));
        }
    }

    /// Attribute every potential write at entry, without deciding whether it succeeds.
    fn footprint_write(&mut self, raw: &Path, follows: bool) {
        let Some(rec) = self.rec.as_mut() else { return };
        if follows && is_harmless_device(raw) {
            return;
        }
        rec.footprint_phys.clear();
        let location = rec.footprint_phys.locate(raw);
        if let Some(location) = &location {
            invalidate_landing_path(
                &mut self.t,
                &mut self.landing_inodes,
                rec.phys.real(),
                &location.path,
            );
        }
        let final_link = follows
            && fs::symlink_metadata(raw).is_ok_and(|metadata| metadata.file_type().is_symlink());
        let symlink_route = final_link
            || location
                .as_ref()
                .is_some_and(|location| location.redirected);
        note_symlink_write(&mut self.t, symlink_route, self.live_tasks.len());
        match location {
            Some(location) => {
                match location.path.parent().map(fs::metadata) {
                    Some(Ok(metadata)) if metadata.is_dir() => {
                        self.t
                            .footprint
                            .parent_inodes
                            .insert((metadata.dev(), metadata.ino()));
                    }
                    Some(Err(error)) if is_absent(&error) => {}
                    _ => self.t.footprint.unknown = true,
                }
                self.t.footprint.entries.insert(location.path);
            }
            None => self.t.footprint.unknown = true,
        }
        if final_link {
            match fs::canonicalize(raw) {
                Ok(target) => {
                    invalidate_landing_path(
                        &mut self.t,
                        &mut self.landing_inodes,
                        rec.phys.real(),
                        &target,
                    );
                    self.t.footprint.entries.insert(target);
                }
                Err(_) => self.t.footprint.unknown = true,
            }
        }
        let metadata = if follows {
            fs::metadata(raw)
        } else {
            fs::symlink_metadata(raw)
        };
        match metadata {
            Ok(metadata) => {
                invalidate_landing_inode(&mut self.t, &mut self.landing_inodes, &metadata);
                self.t
                    .footprint
                    .inodes
                    .insert((metadata.dev(), metadata.ino()));
            }
            Err(error) if is_absent(&error) => {}
            Err(_) => self.t.footprint.unknown = true,
        }
    }

    /// A tracee can write through an inherited descriptor without opening a path
    /// under ptrace. Inspect writable regular descriptors before its first exec.
    fn inspect_inherited_fds(&mut self, pid: i32) {
        let Some(rec) = self.rec.as_mut().filter(|rec| rec.oid_epoch.is_some()) else {
            return;
        };
        let Ok(entries) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            self.t.oid_attrs_changed = true;
            return;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                self.t.oid_attrs_changed = true;
                return;
            };
            let Ok(metadata) = fs::metadata(entry.path()) else {
                self.t.oid_attrs_changed = true;
                return;
            };
            if !metadata.is_file() {
                continue;
            }
            let info = PathBuf::from(format!("/proc/{pid}/fdinfo")).join(entry.file_name());
            let flags = fs::read_to_string(info).ok().and_then(|text| {
                text.lines()
                    .find_map(|line| line.strip_prefix("flags:"))
                    .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
            });
            let Some(flags) = flags else {
                self.t.oid_attrs_changed = true;
                return;
            };
            if flags & libc::O_ACCMODE as u32 == libc::O_RDONLY as u32
                || flags & libc::O_CLOEXEC as u32 != 0
            {
                continue;
            }
            let Ok(path) = fs::read_link(entry.path()) else {
                self.t.oid_attrs_changed = true;
                return;
            };
            // The descriptor's identity counts even when its name is gone: a hard link may have
            // given the watched file a name outside the watched set.
            let watched = rec
                .oid_epoch
                .as_ref()
                .is_some_and(|epoch| epoch.watch.is_watched_file(&metadata));
            if !path.is_absolute() || watched || rec.invalidates_oids(&path, true) {
                self.t.oid_attrs_changed = true;
                return;
            }
        }
    }

    fn flag(&mut self, why: &str) {
        #[cfg(feature = "fault-injection")]
        coverage_tap::tracer_flag(why);

        if self.t.unsound.len() < 16 && !self.t.unsound.iter().any(|u| u == why) {
            self.t.unsound.push(why.to_string());
        }
    }

    fn shim_destructive(&mut self, path: &Path, follows: bool) {
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let inside = scope.contains(path)
            || follows && fs::canonicalize(path).is_ok_and(|resolved| scope.contains(&resolved));
        let metadata = if follows {
            fs::metadata(path)
        } else {
            fs::symlink_metadata(path)
        };
        let Some(activity) = &mut self.t.shim_activity else {
            return;
        };
        if inside {
            activity.destructive_paths.insert(path.to_path_buf());
        }
        if let Ok(metadata) = metadata {
            activity
                .destructive_inodes
                .insert((metadata.dev(), metadata.ino()));
        }
    }

    fn shim_open(&mut self, pid: i32, path: &Path, flags: Option<i32>) {
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let inside = scope.contains(path);
        let event_name = scope.event_name(path);
        let metadata = fs::metadata(path);
        let truncates = flags.is_none_or(|flags| flags & libc::O_TRUNC != 0);
        if truncates
            && metadata
                .as_ref()
                .is_ok_and(|m| !m.is_file() || m.len() != 0)
        {
            self.shim_destructive(path, true);
        } else if !inside && metadata.as_ref().is_ok_and(|m| m.nlink() > 1) {
            // A writable alias may change a stream even when its name is later removed.
            self.shim_destructive(path, true);
        }
        if let Some(name) = event_name {
            self.pending_shim_open.insert(pid, name);
        }
    }

    fn finish_shim_open(&mut self, pid: i32, result: Option<i64>) {
        #[cfg(feature = "fault-injection")]
        coverage_tap::outcome(pid, "shim-open", result);

        let Some(name) = self.pending_shim_open.remove(&pid) else {
            return;
        };
        let Some(activity) = &mut self.t.shim_activity else {
            return;
        };
        match result {
            Some(fd) if fd >= 0 => match fs::metadata(format!("/proc/{pid}/fd/{fd}")) {
                Ok(metadata) => {
                    activity
                        .event_writes
                        .entry(name)
                        .or_default()
                        .insert((metadata.dev(), metadata.ino()));
                }
                Err(_) => activity.uncertain = true,
            },
            Some(_) => {}
            None => activity.uncertain = true,
        }
    }

    fn shim_ftruncate(&mut self, pid: i32, fd: i32) {
        if self.shim_scope.is_none() {
            return;
        }
        let proc_path = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
        let metadata = fs::metadata(&proc_path);
        if let Ok(path) = fs::read_link(&proc_path) {
            self.shim_destructive(&path, true);
        }
        let Some(activity) = &mut self.t.shim_activity else {
            return;
        };
        match metadata {
            Ok(metadata) => {
                activity
                    .destructive_inodes
                    .insert((metadata.dev(), metadata.ino()));
            }
            Err(_) => activity.uncertain = true,
        }
    }

    fn cwd(&mut self, pid: i32) -> Option<PathBuf> {
        if let Some(c) = self.cwds.get(&pid) {
            return Some(c.clone());
        }
        let c = std::fs::read_link(format!("/proc/{pid}/cwd")).ok()?;
        self.cwds.insert(pid, c.clone());
        Some(c)
    }

    /// Resolve proc magic links in the tracee's namespace, not stoop's own `/proc/self`.
    /// Ordinary names remain as written so the regular link walker can track their links.
    fn map_magic_path(
        &mut self,
        pid: i32,
        raw: PathBuf,
        access: Access,
        nofollow: bool,
    ) -> Option<PathBuf> {
        use std::collections::VecDeque;
        use std::os::unix::ffi::OsStrExt;
        if self.rec.is_none() {
            return Some(raw);
        }
        let parent = raw.parent()?.to_path_buf();
        if access != Access::Socket
            && self.magic_cache.get(&parent) == Some(&(self.magic_epoch, false))
            && !fs::symlink_metadata(&raw).is_ok_and(|m| m.file_type().is_symlink())
        {
            return Some(raw);
        }
        let mut parts: VecDeque<OsString> = raw
            .as_os_str()
            .as_bytes()
            .split(|b| *b == b'/')
            .filter(|part| !part.is_empty() && *part != b".")
            .map(|part| OsString::from_vec(part.to_vec()))
            .collect();
        let unit_link_walk = !matches!(access, Access::Modify | Access::Socket)
            && self.rec.as_ref().is_some_and(|rec| rec.unit_floor);
        let mut raw_left = parts.len();
        let mut following_link = false;
        let mut missing_target = None;
        let mut inspected_final = false;
        let mut current = PathBuf::from("/");
        let mut magic = false;
        let mut links = 0;
        let mut repository_links = Vec::new();
        while let Some(part) = parts.pop_front() {
            let from_raw = unit_link_walk && parts.len() < raw_left;
            if from_raw {
                raw_left -= 1;
            }
            // An empty marker retains a followed target's trailing directory requirement.
            if part.is_empty() {
                continue;
            }
            if part.as_bytes() == b".." {
                current.pop();
                continue;
            }
            if current == Path::new("/proc")
                && (part.as_bytes() == b"self" || part.as_bytes() == b"thread-self")
            {
                // These names refer to the tracee, but a later stat would refer to
                // stoop itself or to a different process. They cannot form a socket fact.
                if access == Access::Socket {
                    return None;
                }
                current.push(pid.to_string());
            } else {
                current.push(part);
            }
            let special = proc_magic_link(&current);
            if special && access == Access::Socket {
                return None;
            }
            match fs::symlink_metadata(&current) {
                Ok(metadata) if metadata.file_type().is_symlink() => {}
                result => {
                    if special {
                        self.flag("could not resolve a process path alias");
                        return None;
                    }
                    if unit_link_walk && !from_raw && following_link && missing_target.is_none() {
                        match result {
                            Ok(metadata) if !metadata.is_dir() && !parts.is_empty() => {
                                missing_target = Some((current.clone(), true));
                            }
                            Err(error) => {
                                let unrepresentable = !parts.is_empty()
                                    || error.raw_os_error() == Some(libc::ENOTDIR)
                                    || !is_absent(&error);
                                missing_target = Some((current.clone(), unrepresentable));
                            }
                            _ => {}
                        }
                    }
                    continue;
                }
            }
            links += 1;
            if links > 40 {
                self.flag("too many links while resolving a path");
                return None;
            }
            if from_raw && !special {
                following_link = raw_left > 0 || !nofollow;
            }
            if special {
                magic = true;
                if access == Access::Modify {
                    note_symlink_write(&mut self.t, true, self.live_tasks.len());
                    if parts.is_empty() {
                        footprint_inode(&mut self.t, fs::metadata(&current));
                    }
                }
            } else if self
                .rec
                .as_ref()
                .is_some_and(|rec| current.starts_with(rec.phys.real()))
            {
                record_touch(
                    &mut self.t,
                    self.rec.as_mut(),
                    current.clone(),
                    true,
                    false,
                    false,
                    true,
                    true,
                );
                repository_links.push(current.clone());
            }
            if unit_link_walk && from_raw && raw_left == 0 && nofollow {
                inspected_final = true;
                break;
            }
            let target = match fs::read_link(&current) {
                Ok(target) => target,
                Err(_) if special => {
                    self.flag("could not resolve a process path alias");
                    return None;
                }
                Err(_) => {
                    if unit_link_walk && following_link {
                        push_unit_refusal(
                            &mut self.t.unit_refusals,
                            "it could not inspect a followed symbolic link".to_owned(),
                        );
                    }
                    return Some(raw);
                }
            };
            if special
                && (!target.is_absolute() || target.as_os_str().as_bytes().ends_with(b" (deleted)"))
            {
                if self.rec.is_some() {
                    self.t.oid_attrs_changed = true;
                }
                if matches!(self.syscall, libc::SYS_execve | libc::SYS_execveat) {
                    self.flag("it executed an unkeyable file descriptor");
                } else if self.syscall == libc::SYS_linkat
                    && target.as_os_str().as_bytes().ends_with(b" (deleted)")
                {
                    self.flag("it accessed an unkeyable descriptor alias");
                }
                return None;
            }
            current.pop();
            if target.is_absolute() {
                current = PathBuf::from("/");
            }
            let expanded: Vec<OsString> = target
                .as_os_str()
                .as_bytes()
                .split(|b| *b == b'/')
                .filter(|part| !part.is_empty() && *part != b".")
                .map(|part| OsString::from_vec(part.to_vec()))
                .collect();
            if unit_link_walk && following_link {
                let bytes = target.as_os_str().as_bytes();
                let requires_directory = bytes.ends_with(b"/")
                    || bytes
                        .rsplit(|byte| *byte == b'/')
                        .next()
                        .is_some_and(|last| last == b".");
                if requires_directory {
                    parts.push_front(OsString::new());
                }
            }
            for part in expanded.into_iter().rev() {
                parts.push_front(part);
            }
        }
        if !magic {
            if let Some((missing, unrepresentable)) = missing_target {
                self.record_unit_link_miss(&raw, missing, unrepresentable);
            }
        }
        // A final-component symlink can be retargeted or removed later in this run.
        // Preserve its call-time in-repository target instead of relying on the
        // post-run link lookup to recover what was actually read.
        if links > 0
            && self
                .rec
                .as_ref()
                .is_some_and(|r| r.phys.repo_rel(&current).is_some())
        {
            let fifo_allowed = self.rec.as_ref().is_none_or(|rec| {
                !rec.unit_floor
                    || access != Access::Content
                    || !rec.ignore.is_ignored(&to_key(&rec.root, &raw))
            });
            record_touch(
                &mut self.t,
                self.rec.as_mut(),
                current.clone(),
                true,
                false,
                access == Access::Content && !inspected_final,
                true,
                fifo_allowed,
            );
        }
        self.magic_cache.insert(parent, (self.magic_epoch, magic));
        if magic {
            self.t.magic_links.extend(repository_links);
            Some(current)
        } else {
            Some(raw)
        }
    }

    /// A unit cannot represent an incompletely inspected followed link.
    fn record_unit_link_miss(&mut self, link: &Path, missing: PathBuf, unrepresentable: bool) {
        let Some(rec) = self.rec.as_ref() else {
            return;
        };
        if (!unrepresentable
            && (missing.starts_with(&rec.root) || missing.starts_with(rec.phys.real())))
            || ["/proc", "/sys", "/dev"]
                .iter()
                .any(|prefix| missing.starts_with(prefix))
        {
            return;
        }
        let ignored = if missing.to_str().is_some() {
            rec.ignore.is_ignored(&to_key(&rec.root, &missing))
        } else {
            rec.ignore.ignores_utf8_ancestor(&rec.root, &missing)
        };
        if ignored {
            return;
        }
        if !self.t.link_misses.contains_key(&missing)
            && self.t.link_misses.len() >= MAX_UNIT_DOTDOT_MISSES
        {
            push_unit_refusal(
                &mut self.t.unit_refusals,
                "it looked for more than 1,024 missing paths outside the repository".to_owned(),
            );
            return;
        }
        self.t
            .link_misses
            .entry(missing)
            .or_insert_with(|| link.to_path_buf());
    }

    fn record_dotdot_miss(&mut self, path: &Path, access: Access) {
        let Some(rec) = self.rec.as_ref() else {
            return;
        };
        if !rec.unit_floor
            || access == Access::Modify
            || access == Access::Socket
            || !path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
            || ["/proc", "/sys", "/dev"]
                .iter()
                .any(|prefix| path.starts_with(prefix))
            || self.t.is_output(path)
        {
            return;
        }
        let Some(key) = path.to_str() else {
            if !rec.ignore.ignores_utf8_ancestor(&rec.root, path) {
                push_unit_refusal(
                    &mut self.t.unit_refusals,
                    "a traced path is not valid UTF-8".to_owned(),
                );
            }
            return;
        };
        if rec.ignore.is_ignored(&to_key(&rec.root, path)) {
            return;
        }
        let key = key.to_owned();
        let exists = fs::symlink_metadata(path).is_ok();
        // An unresolved parent may pass through a symlink or escape the root. Keep that
        // uncertain lookup: later lstat uses the original path, never a lexical collapse.
        let inside = (path.starts_with(&rec.root) || path.starts_with(rec.phys.real()))
            && path
                .parent()
                .and_then(|parent| fs::canonicalize(parent).ok())
                .is_some_and(|parent| parent.starts_with(rec.phys.real()));
        if exists {
            if self.t.dotdot_misses.contains(&key) {
                push_unit_refusal(
                    &mut self.t.unit_refusals,
                    format!("it saw {key} appear during the run"),
                );
            } else if !inside {
                push_unit_refusal(
                    &mut self.t.unit_refusals,
                    format!("it looked up the outside path {key} through .., which a file trace cannot track"),
                );
            }
            return;
        }
        if inside {
            return;
        }
        if !self.t.dotdot_misses.contains(&key) {
            if self.t.dotdot_misses.len() < MAX_UNIT_DOTDOT_MISSES {
                self.t.dotdot_misses.push(key);
            } else {
                push_unit_refusal(
                    &mut self.t.unit_refusals,
                    "it looked for more than 1,024 missing paths outside the repository"
                        .to_string(),
                );
            }
        }
    }

    /// The path a call names, joined onto its directory. Not normalized: the kernel
    /// resolves `..` through symlinks, and so must the physical lookups.
    fn resolve(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        path: usize,
        access: Access,
        nofollow: bool,
    ) -> Option<PathBuf> {
        if args[path] == 0 {
            return None; // statx(fd, NULL, AT_EMPTY_PATH): no name involved
        }
        let raw = match read_cstr(pid, args[path]) {
            Some(r) => r,
            None => {
                let why = if std::env::var_os("STOOP_DEBUG").is_some() {
                    format!("could not read a path from the traced process (pid {pid}, addr {:#x}, arg {path})", args[path])
                } else {
                    "could not read a path from the traced process".to_string()
                };
                self.flag(&why);
                return None;
            }
        };
        if raw.is_empty() {
            return None; // AT_EMPTY_PATH: the fd itself, which was opened by name earlier
        }
        self.resolve_raw(pid, raw, dirfd.map(|i| args[i] as i32), access, nofollow)
    }

    fn path_base(&mut self, pid: i32, dirfd: Option<i32>) -> Option<PathBuf> {
        let base = match dirfd {
            None | Some(AT_FDCWD) => self.cwd(pid),
            Some(fd) => fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok(),
        };
        match base {
            Some(b) if b.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") => {
                self.flag("it accessed a deleted directory through a file descriptor");
                None
            }
            Some(b) => Some(b),
            None => {
                self.flag("could not resolve a relative path");
                None
            }
        }
    }

    fn resolve_raw(
        &mut self,
        pid: i32,
        raw: Vec<u8>,
        dirfd: Option<i32>,
        access: Access,
        nofollow: bool,
    ) -> Option<PathBuf> {
        #[cfg(feature = "fault-injection")]
        coverage_tap::lexical(pid, &raw);

        let nofollow = nofollow
            && raw
                .rsplit(|byte| *byte == b'/')
                .next()
                .is_some_and(|last| !last.is_empty() && last != b".");
        let p = PathBuf::from(OsString::from_vec(raw));
        if p.is_absolute() {
            self.record_dotdot_miss(&p, access);
            return self.map_magic_path(pid, without_dots(&p), access, nofollow);
        }
        let base = self.path_base(pid, dirfd)?;
        let joined = base.join(&p);
        self.record_dotdot_miss(&joined, access);
        self.map_magic_path(pid, without_dots(&joined), access, nofollow)
    }

    fn touch(&mut self, lex: PathBuf, read: bool, content: bool) {
        let mut path = lex;
        let mut route_physical = false;
        let mut fifo_allowed = true;
        if let Some(rec) = &mut self.rec {
            for link in rec.links_below_root(&path).unwrap_or_default() {
                record_touch(&mut self.t, Some(rec), link, true, false, false, true, true);
            }
            // Record observations where the call resolved them, not after the run.
            if let Some(loc) = rec.phys.locate(&path) {
                route_physical = loc.path == path;
                if loc.path != path && rec.phys.repo_rel(&loc.path).is_some() {
                    if rec.unit_floor && content {
                        fifo_allowed = !rec.ignore.is_ignored(&to_key(&rec.root, &path));
                    }
                    if read && loc.redirected {
                        if let Some(key) = rec.key_of(&loc.path, &mut self.t) {
                            if self.t.keys.contains_key(&loc.path) {
                                push_reason(
                                    &mut self.t,
                                    format!(
                                        "it read {key} through a directory alias and also wrote it"
                                    ),
                                );
                            }
                            rec.redirected_reads.insert(key);
                        }
                    }
                    path = loc.path;
                    route_physical = true;
                }
            }
        }
        record_touch(
            &mut self.t,
            self.rec.as_mut(),
            path,
            read,
            false,
            content,
            route_physical,
            fifo_allowed,
        );
    }

    /// The kernel loads shebang and ELF interpreters without a traceable open syscall.
    fn exec_path(&mut self, pid: i32, mut path: PathBuf) {
        use std::io::Read;
        if self.rec.is_none() {
            return;
        }
        // Leave an incomplete chain uncacheable in unit mode.
        for _ in 0..=4 {
            self.touch(path.clone(), true, true);
            let mut bytes = [0u8; 256];
            let mut file = match fs::File::open(&path) {
                Ok(file) => file,
                Err(error) => {
                    if (error.raw_os_error() == Some(libc::ENOTDIR) || !is_absent(&error))
                        && self.rec.as_ref().is_some_and(|rec| rec.unit_floor)
                    {
                        push_unit_refusal(
                            &mut self.t.unit_refusals,
                            "it could not inspect an executable or interpreter".to_owned(),
                        );
                    }
                    return;
                }
            };
            let n = match file.read(&mut bytes) {
                Ok(n) => n,
                Err(_) => {
                    if self.rec.as_ref().is_some_and(|rec| rec.unit_floor) {
                        push_unit_refusal(
                            &mut self.t.unit_refusals,
                            "it could not inspect an executable or interpreter".to_owned(),
                        );
                    }
                    return;
                }
            };
            if let Some(rest) = bytes[..n].strip_prefix(b"#!") {
                let rest = rest.split(|b| *b == b'\n').next().unwrap_or_default();
                let Some(start) = rest.iter().position(|b| !matches!(*b, b' ' | b'\t')) else {
                    return;
                };
                let name = rest[start..]
                    .split(|b| matches!(*b, b' ' | b'\t'))
                    .next()
                    .unwrap_or_default();
                if name.is_empty() {
                    return;
                }
                let interpreter = PathBuf::from(OsString::from_vec(name.to_vec()));
                let absolute = if interpreter.is_absolute() {
                    interpreter
                } else if let Some(cwd) = self.cwd(pid) {
                    without_dots(&cwd.join(interpreter))
                } else {
                    self.flag("could not resolve a shebang interpreter");
                    return;
                };
                self.record_dotdot_miss(&absolute, Access::Content);
                let Some(next) = self.map_magic_path(pid, absolute, Access::Content, false) else {
                    return;
                };
                path = next;
                continue;
            }
            match elf_interpreter(&mut file, &bytes[..n]) {
                Ok(Some(interpreter)) => {
                    let absolute = if interpreter.is_absolute() {
                        interpreter
                    } else if let Some(cwd) = self.cwd(pid) {
                        without_dots(&cwd.join(interpreter))
                    } else {
                        self.flag("could not resolve an ELF interpreter");
                        return;
                    };
                    self.record_dotdot_miss(&absolute, Access::Content);
                    if let Some(interpreter) =
                        self.map_magic_path(pid, absolute, Access::Content, false)
                    {
                        self.touch(interpreter, true, true);
                    }
                }
                Ok(None) => {}
                Err(_) => self.flag("could not inspect an ELF interpreter"),
            }
            return;
        }
        if self.rec.as_ref().is_some_and(|rec| rec.unit_floor) {
            push_unit_refusal(
                &mut self.t.unit_refusals,
                "it followed an interpreter chain the tracer could not completely inspect"
                    .to_owned(),
            );
        }
    }

    /// Record a write, and what the path held before the first one. Returns the key when in scope.
    fn write(&mut self, raw: &Path, follows: bool) -> Option<String> {
        self.t.file_command_writes.insert(raw.to_path_buf());
        self.rec.as_ref()?;
        self.footprint_write(raw, follows);
        if !self.t.oid_attrs_changed
            && self
                .rec
                .as_mut()
                .is_some_and(|rec| rec.oid_epoch.is_some() && rec.invalidates_oids(raw, follows))
        {
            self.t.oid_attrs_changed = true;
        }
        // A write through a link changes what the link points to, not the link itself.
        let through_link =
            follows && fs::symlink_metadata(raw).is_ok_and(|m| m.file_type().is_symlink());
        if !through_link {
            self.t.written.insert(raw.to_path_buf());
        } else {
            self.touch(raw.to_path_buf(), true, false);
        }
        let rec = self.rec.as_mut()?;
        let key = rec.write(&mut self.t, raw, follows)?;
        if rec.redirected_reads.contains(&key) {
            push_reason(
                &mut self.t,
                format!("it read {key} through a directory alias and also wrote it"),
            );
        }
        Some(key)
    }

    /// An alias topology change invalidates cache entries under every spelling.
    fn clear_topology(&mut self) {
        self.magic_epoch = self.magic_epoch.wrapping_add(1);
        if let Some(rec) = &mut self.rec {
            rec.phys.clear();
            rec.link_walks.clear();
        }
    }

    fn topology_changed(&mut self, pid: i32) {
        if !self.pending_openat2.is_empty() {
            self.flag("openat2 path resolution overlapped a filesystem topology change");
        }
        self.clear_topology();
        self.pending_topology.insert(pid);
    }

    fn after_topology_stop(&mut self, pid: i32) {
        if self.pending_topology.remove(&pid) {
            self.clear_topology();
        }
    }

    fn refuse_local_connect(&mut self, what: &str) {
        self.flag(&format!(
            "it connected to a local service ({what}), whose behavior a file trace cannot see; pass --allow-network to record it anyway"
        ));
    }

    fn finish(mut self) -> Trace {
        self.drain_pending_connect();
        if !self.pending_openat2.is_empty() {
            self.flag("openat2 path resolution could not be checked after the call");
        }
        if !self.pending_accept.is_empty() {
            self.flag("it accepted a connection whose peer could not be inspected");
        }
        if !self.pending_listener.is_empty() {
            self.flag("a seccomp notification listener could not be inspected");
        }
        self.t.execs = self.execs.and_then(ExecObserver::finish);
        self.t
    }

    fn drain_pending_connect(&mut self) {
        for (_, pending) in std::mem::take(&mut self.pending_connect) {
            self.refuse_local_connect(&pending.what);
        }
    }

    fn finish_listener(&mut self, result: Option<i64>) {
        if result.is_none_or(|value| value >= 0) {
            self.flag(
                "it installed a seccomp notification listener, which can run system calls the tracer never sees",
            );
        }
    }

    fn finish_accept(&mut self, result: Option<i64>) {
        match result {
            Some(fd) if fd < 0 => {}
            Some(_) => self.flag(
                "it accepted a connection whose peer a file trace cannot see; pass --allow-network to record it anyway",
            ),
            None => self.flag("it accepted a connection whose peer could not be inspected"),
        }
    }

    fn finish_connect(&mut self, tid: i32, result: Option<i64>) {
        let Some(pending) = self.pending_connect.remove(&tid) else {
            return;
        };
        if result == Some(0) {
            self.refuse_local_connect(&pending.what);
            return;
        }
        if result != Some(-(libc::ENOENT as i64)) {
            self.refuse_local_connect(&pending.what);
            return;
        }
        let cwd = pending
            .cwd
            .as_ref()
            .and_then(|_| fs::read_link(format!("/proc/{tid}/cwd")).ok());
        let mut address_buf = [0u8; 128];
        let address = read_mem_into(
            tid,
            pending.address,
            &mut address_buf[..pending.bytes.len()],
        )
        .map(|n| &address_buf[..n]);
        let missing = |path: &Path| {
            path.is_absolute()
                && path.to_str().is_some()
                && fs::metadata(path).is_err_and(|error| error.raw_os_error() == Some(libc::ENOENT))
        };
        if connect_address_unchanged(&pending, address, cwd.as_deref())
            && crate::input::route_is_symlink_free(&pending.path)
        {
            self.touch(pending.path.clone(), true, false);
            if missing(&pending.path) {
                self.t.socket_absences.insert(pending.path);
                return;
            }
        }
        self.refuse_local_connect(&pending.what);
    }

    /// Name service sockets have the same exemption for connects and datagram sends.
    fn check_connect(&mut self, pid: i32, args: &[u64; 6]) {
        let blind = "pass --allow-network to record it anyway";
        let len = (args[2] as usize).clamp(2, 128);
        let Some(sa) = read_mem(pid, args[1], len).filter(|s| s.len() >= 2) else {
            self.flag(&format!(
                "it made a connection the tracer could not inspect; {blind}"
            ));
            return;
        };
        match classify_peer(&sa) {
            Peer::Network(dest) => {
                self.flag(&format!(
                    "it used the network (connect to {dest}), whose results a file trace cannot see; cover it with --probe, or {blind}"
                ));
            }
            Peer::Local {
                what,
                name_service: false,
            } => {
                let rest = &sa[2..];
                let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                if end == 0 || sa.len() != len || args[2] as usize != len {
                    self.refuse_local_connect(&what);
                    return;
                }
                let cwd = if Path::new(OsStr::from_bytes(&rest[..end])).is_relative() {
                    let Ok(cwd) = fs::read_link(format!("/proc/{pid}/cwd")) else {
                        self.refuse_local_connect(&what);
                        return;
                    };
                    self.cwds.insert(pid, cwd.clone());
                    Some(cwd)
                } else {
                    None
                };
                let Some(path) =
                    self.resolve_raw(pid, rest[..end].to_vec(), None, Access::Socket, false)
                else {
                    self.refuse_local_connect(&what);
                    return;
                };
                if let Some(previous) = self.pending_connect.insert(
                    pid,
                    PendingConnect {
                        path,
                        what,
                        address: args[1],
                        bytes: sa,
                        cwd,
                    },
                ) {
                    self.refuse_local_connect(&previous.what);
                }
            }
            Peer::Local { .. } | Peer::Other => {}
        }
    }

    fn unit_address(&mut self, pid: i32, address: u64, length: u64, bind: bool) {
        let len = length.min(128) as usize;
        let sa = (len >= 2)
            .then(|| read_mem(pid, address, len))
            .flatten()
            .filter(|bytes| bytes.len() == len);
        let Some(sa) = sa else {
            let reason = if bind {
                "it bound a socket the tracer could not inspect"
            } else {
                "it sent data the tracer could not inspect"
            };
            push_unit_refusal(&mut self.t.unit_refusals, reason.to_string());
            return;
        };
        let reason = match (bind, classify_peer(&sa)) {
            (true, Peer::Network(what) | Peer::Local { what, .. }) => Some(format!(
                "it bound a socket to {what}, which a process outside the trace can reach"
            )),
            (false, Peer::Network(what)) => Some(format!(
                "it sent a datagram to {what}, whose reply a file trace cannot see"
            )),
            (false, Peer::Local { what, name_service: false }) => Some(format!(
                "it sent a datagram to a local service ({what}), whose behavior a file trace cannot see"
            )),
            _ => None,
        };
        if let Some(reason) = reason {
            push_unit_refusal(&mut self.t.unit_refusals, reason);
        }
    }

    fn unit_message(&mut self, pid: i32, header: u64) {
        let Some(bytes) = read_mem(pid, header, 12).filter(|bytes| bytes.len() == 12) else {
            push_unit_refusal(
                &mut self.t.unit_refusals,
                "it sent data the tracer could not inspect".to_string(),
            );
            return;
        };
        let address = u64::from_ne_bytes(bytes[0..8].try_into().unwrap());
        let length = u32::from_ne_bytes(bytes[8..12].try_into().unwrap());
        if address != 0 && length != 0 {
            self.unit_address(pid, address, u64::from(length), false);
        }
    }

    fn unit_messages(&mut self, pid: i32, headers: u64, count: u64) {
        for index in 0..count.min(1024) {
            let Some(header) = headers.checked_add(index * 64) else {
                push_unit_refusal(
                    &mut self.t.unit_refusals,
                    "it sent data the tracer could not inspect".to_string(),
                );
                break;
            };
            self.unit_message(pid, header);
            if self.t.unit_refusals.len() == MAX_REASONS {
                break;
            }
        }
    }

    /// Bind a direct writable open's prior to an earlier confirmed content open.
    fn write_open(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        argument: usize,
        path: &Path,
        follows: bool,
    ) {
        let binding = self.confirmed_reads.get(path).cloned().and_then(|seen| {
            if !plain_argument(pid, args, dirfd, argument) {
                return None;
            }
            let lexical = self.lexical_path(pid, args, dirfd, argument)?;
            if lexical != path
                || !self
                    .rec
                    .as_ref()
                    .is_some_and(|rec| plain_route(rec.phys.real(), &lexical))
            {
                return None;
            }
            Some(PriorBinding {
                key: self.exact_key(path)?,
                seen,
                verified: false,
            })
        });
        if let Some(rec) = self.rec.as_mut() {
            rec.prior_binding = binding;
        }
        let key = self.write(path, follows);
        let binding = self.rec.as_mut().and_then(|rec| rec.prior_binding.take());
        if let Some(binding) = binding
            .filter(|binding| binding.verified && key.as_deref() == Some(binding.key.as_str()))
        {
            self.t.bound_priors.insert(binding.key);
        }
    }

    fn openat2(&mut self, pid: i32, args: &[u64; 6]) {
        // Another thread could change open_how after the entry stop. Refuse
        // while this task may still share its address space.
        if self.shared_vm_tasks.contains(&pid) || !self.pending_shared_clone.is_empty() {
            self.flag("it used openat2 with shared process memory");
            return;
        }
        if args[3] != 24 {
            self.flag("it used openat2 with an unsupported open_how size");
            return;
        }
        let mut how = [0u8; 24];
        if read_mem_into(pid, args[2], &mut how) != Some(how.len()) {
            self.flag("it used openat2 with an unreadable open_how");
            return;
        }
        if !open_how_is_private(pid, args[2], args[3]) {
            self.flag("it used openat2 with unverified or shared argument memory");
            return;
        }
        let flags = u64::from_ne_bytes(how[0..8].try_into().unwrap());
        let resolve = u64::from_ne_bytes(how[16..24].try_into().unwrap());
        let exe = executable_name(pid);
        if flags > u32::MAX as u64 {
            self.flag(&format!(
                "it used openat2 with open flags above 32 bits ({flags:#x}) in {exe}"
            ));
            return;
        }
        if resolve & !SUPPORTED_RESOLVE != 0 {
            self.flag(&format!(
                "it used openat2 with {} in {exe}, which the tracer cannot follow",
                resolve_flag_names(resolve)
            ));
            return;
        }
        if self.shared_path_tasks.contains(&pid)
            || self.pending_path_shares.values().any(|shared| *shared)
        {
            self.flag("it used openat2 with a shared file descriptor table or filesystem context");
            return;
        }
        if resolve != 0 {
            if !self.pending_topology.is_empty() {
                self.flag("openat2 path resolution overlapped a filesystem topology change");
            }
            let Some(raw) = read_cstr(pid, args[1]) else {
                self.flag("could not read a path from the traced process");
                return;
            };
            #[cfg(feature = "fault-injection")]
            coverage_tap::lexical(pid, &raw);

            if !open_how_is_private(pid, args[1], raw.len() as u64 + 1) {
                self.flag("it used openat2 with unverified or shared path memory");
                return;
            }
            let path = PathBuf::from(OsString::from_vec(raw));
            let Some(base) = self.path_base(pid, Some(args[0] as i32)) else {
                return;
            };
            let nofollow = flags as i32 & libc::O_NOFOLLOW != 0;
            let walk = match walk_openat2(&base, &path, nofollow) {
                Ok(walk) => walk,
                Err(reason) => {
                    self.flag(&format!(
                        "it used openat2 with {} {reason} in {exe}",
                        resolve_flag_names(resolve)
                    ));
                    return;
                }
            };
            let count = path
                .components()
                .filter(|part| matches!(part, std::path::Component::Normal(_)))
                .count();
            for (component, _, _) in walk.components.iter().take(count.saturating_sub(1)) {
                self.touch(component.clone(), true, false);
            }
            let create_final = flags as i32 & libc::O_CREAT != 0
                && walk
                    .missing
                    .as_ref()
                    .is_some_and(|missing| *missing == base.join(&path));
            // Without O_EXCL another process can create the name after the walk.
            // Matching the returned fd to the name cannot show whether the call
            // created it or opened an existing file whose contents may be read.
            if create_final && flags as i32 & libc::O_EXCL == 0 {
                self.flag("it used openat2 to create a missing file without O_EXCL");
                return;
            }
            if let Some(missing) = walk.missing.as_ref().filter(|_| !create_final) {
                self.touch(missing.clone(), true, false);
            }
            self.pending_openat2.insert(
                pid,
                PendingOpenat2 {
                    walk,
                    exe,
                    create_final,
                },
            );
        }
        let mut open_args = *args;
        open_args[2] = flags;
        self.open(pid, &open_args, Some(0), 1, Some(2));
    }

    fn finish_openat2(&mut self, pid: i32, result: Option<i64>) {
        #[cfg(feature = "fault-injection")]
        coverage_tap::outcome(pid, "openat2", result);

        let Some(pending) = self.pending_openat2.remove(&pid) else {
            return;
        };
        let created = result.filter(|fd| *fd >= 0).is_some_and(|fd| {
            pending.create_final && pending.walk.missing.as_ref().is_some_and(|path| {
                let entry = fs::symlink_metadata(path);
                let opened = fs::metadata(format!("/proc/{pid}/fd/{fd}"));
                matches!((entry, opened), (Ok(entry), Ok(opened))
                    if entry.is_file() && entry.dev() == opened.dev() && entry.ino() == opened.ino())
            })
        });
        let raced = match result {
            None => true,
            Some(result) => {
                result == -(libc::EXDEV as i64)
                    || result == -(libc::EAGAIN as i64)
                    || result == -(libc::ELOOP as i64) && !pending.walk.final_symlink
                    || result < 0 && pending.create_final
                    || result >= 0 && pending.walk.missing.is_some() && !created
                    || !pending.walk.components.iter().all(|(path, dev, ino)| {
                        fs::symlink_metadata(path)
                            .is_ok_and(|meta| meta.dev() == *dev && meta.ino() == *ino)
                    })
                    || !created && !openat2_walk_unchanged(&pending.walk)
            }
        };
        if raced {
            let detail = result.map_or_else(
                || "no syscall-exit stop".to_string(),
                |n| format!("result {n}"),
            );
            self.flag(&format!(
                "openat2 path resolution changed while it ran ({detail} in {})",
                pending.exe
            ));
        }
    }

    fn open(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
    ) {
        let writes = flags.is_none_or(|i| {
            args[i] as i32
                & (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC | libc::O_APPEND)
                != 0
        });
        let content = !writes && flags.is_some_and(|i| args[i] as i32 & libc::O_PATH == 0);
        let access = if writes {
            Access::Modify
        } else if content {
            Access::Content
        } else {
            Access::Look
        };
        let nofollow = flags.is_some_and(|i| args[i] as i32 & libc::O_NOFOLLOW != 0);
        let Some(p) = self.resolve(pid, args, dirfd, path, access, nofollow) else {
            return;
        };
        #[cfg(feature = "fault-injection")]
        if writes && p.extension().is_some_and(|extension| extension == "ndjson") {
            coverage_tap::stream_open(pid, &p);
        }

        if writes && self.shim_scope.is_some() {
            self.shim_open(pid, &p, flags.map(|index| args[index] as i32));
        }
        if writes
            && [
                "GITHUB_OUTPUT",
                "GITHUB_ENV",
                "GITHUB_PATH",
                "GITHUB_STATE",
                "GITHUB_STEP_SUMMARY",
            ]
            .iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .any(|target| {
                use std::os::unix::fs::MetadataExt;
                p == target
                    || match (fs::metadata(&p), fs::metadata(&target)) {
                        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
                        _ => false,
                    }
            })
        {
            self.flag("it wrote a GitHub Actions file command");
        }
        if content && p.starts_with("/proc") && p.file_name() == Some(OsStr::new("environ")) {
            self.t.reads_full_environment = true;
        }
        if p == Path::new("/dev/userfaultfd") {
            self.flag("it opened /dev/userfaultfd, which can alter traced memory");
        }
        if writes
            && (is_proc_memory_path(&p)
                || ((p.file_name() == Some(OsStr::new("mem"))
                    || fs::symlink_metadata(&p)
                        .is_ok_and(|metadata| metadata.file_type().is_symlink()))
                    && fs::canonicalize(&p).is_ok_and(|path| is_proc_memory_path(&path))))
        {
            self.flag("it opened a process memory file for writing");
        }
        if nofollow
            && self.rec.as_ref().is_some_and(|rec| rec.unit_floor)
            && fs::symlink_metadata(&p).is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            self.touch(p, true, false);
            return;
        }
        // `record_touch` deliberately excludes dotdot paths from legacy observations.
        if content
            && self.rec.as_ref().is_some_and(|rec| rec.unit_floor)
            && p.components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            if let Some(reason) = self.rec.as_ref().and_then(|rec| named_pipe_reason(rec, &p)) {
                push_unit_refusal(&mut self.t.unit_refusals, reason);
            }
        }
        match flags.map(|i| args[i] as i32) {
            // O_TMPFILE never creates a name, even on success. A later linkat records its
            // destination; retain the directory lookup without claiming a write footprint.
            Some(f) if f & libc::O_TMPFILE == libc::O_TMPFILE => self.touch(p, false, false),
            // creat truncates the named file.
            None => {
                self.write_open(pid, args, dirfd, path, &p, true);
            }
            Some(f) => {
                if writes {
                    if f & libc::O_ACCMODE != libc::O_WRONLY && f & libc::O_PATH == 0 {
                        if let Some(reason) =
                            self.rec.as_ref().and_then(|rec| named_pipe_reason(rec, &p))
                        {
                            push_unit_refusal(&mut self.t.unit_refusals, reason);
                        }
                    }
                    let creates_exclusively = f & libc::O_CREAT != 0 && f & libc::O_EXCL != 0;
                    let follows = f & libc::O_NOFOLLOW == 0 && !creates_exclusively;
                    self.write_open(pid, args, dirfd, path, &p, follows);
                } else if content
                    && self
                        .rec
                        .as_ref()
                        .is_some_and(|rec| p.starts_with(rec.phys.real()))
                {
                    self.touch(p.clone(), true, true);
                    if let Some(candidate) = self.read_candidate(pid, args, dirfd, path, &p) {
                        self.request_read_witness(pid, candidate);
                    }
                    self.request_consumption_candidate(pid, &p);
                } else if content
                    && self.observe_consumption
                    && self
                        .rec
                        .as_ref()
                        .is_some_and(|rec| p.starts_with(&rec.root))
                {
                    self.touch(p.clone(), true, true);
                    self.request_consumption_candidate(pid, &p);
                } else {
                    self.touch(p, true, content);
                }
            }
        }
    }

    fn create(&mut self, pid: i32, args: &[u64; 6], dirfd: Option<usize>, path: usize, dir: bool) {
        let Some(p) = self.resolve(pid, args, dirfd, path, Access::Modify, false) else {
            return;
        };
        let hard_link = self.syscall == libc::SYS_linkat;
        #[cfg(target_arch = "x86_64")]
        let hard_link = hard_link || self.syscall == libc::SYS_link;
        if self.shim_scope.is_some() && hard_link {
            self.shim_destructive(&p, false);
        }
        self.create_at(pid, p, dir);
    }

    /// A name the call creates: a directory, a symbolic link, a hard link or a node.
    fn create_at(&mut self, pid: i32, p: PathBuf, dir: bool) {
        if dir {
            // mkdir on a path that exists fails with EEXIST and creates nothing: `mkdir -p`
            // and `create_dir_all` do this for every ancestor. The existence is an input.
            if fs::symlink_metadata(&p).is_ok() {
                self.touch(p, false, false);
                return;
            }
        }
        if !dir {
            // A new link or node inside the repository can change how an attribute source is
            // reached. Outside it, only a watched name matters, and write() checks that.
            if self.rec.as_mut().is_some_and(|rec| rec.in_repo(&p)) {
                self.t.oid_attrs_changed = true;
            }
            self.topology_changed(pid);
        }
        self.write(&p, false);
        if dir {
            if let Some(loc) = self.rec.as_mut().and_then(|r| r.phys.locate(&p)) {
                self.t.created_dirs.push(loc.path);
            }
        }
    }

    fn remove(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
        dir: bool,
    ) {
        let Some(p) = self.resolve(pid, args, dirfd, path, Access::Modify, false) else {
            return;
        };
        self.shim_destructive(&p, false);
        let removes_dir = dir || flags.is_some_and(|i| args[i] as i32 & AT_REMOVEDIR != 0);
        // Inside the repository, a removed directory may hide attribute sources and a removed
        // symbolic link changes how they are reached. Outside it, the watched names decide.
        let inside = self.rec.as_mut().is_some_and(|rec| rec.in_repo(&p));
        if removes_dir && inside && crate::oid_attrs::directory_removal_invalidates(&p) {
            self.t.oid_attrs_changed = true;
        }
        if let Ok(metadata) = fs::symlink_metadata(&p) {
            if metadata.file_type().is_symlink() && inside {
                self.t.oid_attrs_changed = true;
            }
            if metadata.is_dir() || metadata.file_type().is_symlink() {
                self.topology_changed(pid);
            }
        }
        // Read the directory's contents before the call, while they are still there.
        let key = self.write(&p, false);
        if let Some(key) = key.filter(|_| removes_dir && is_dir(&p)) {
            if let Ok(mut entries) = fs::read_dir(&p) {
                if entries.next().is_some() {
                    push_reason(
                        &mut self.t,
                        format!("it removed the non-empty directory {key}"),
                    );
                }
            }
        }
    }

    fn rename(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        from: (Option<usize>, usize),
        to: (Option<usize>, usize),
        flags: Option<usize>,
    ) {
        let (Some(a), Some(b)) = (
            self.resolve(pid, args, from.0, from.1, Access::Modify, false),
            self.resolve(pid, args, to.0, to.1, Access::Modify, false),
        ) else {
            if self.rec.is_some() {
                self.t.footprint.dir_swap_seen = true;
            }
            return;
        };
        self.shim_destructive(&a, false);
        self.shim_destructive(&b, false);
        let exchange = flags.is_some_and(|i| args[i] as u32 & RENAME_EXCHANGE != 0);
        let a_meta = fs::symlink_metadata(&a).ok();
        let b_meta = fs::symlink_metadata(&b).ok();
        let a_dir = a_meta.as_ref().is_some_and(|m| m.is_dir());
        let b_dir = b_meta.as_ref().is_some_and(|m| m.is_dir());
        let symlink = a_meta.as_ref().is_some_and(|m| m.file_type().is_symlink())
            || b_meta.as_ref().is_some_and(|m| m.file_type().is_symlink());
        // A directory exchange or rename can move the inode a concurrent link resolves to. An
        // unclassifiable source counts, because it could be a directory.
        let swaps_dirs = exchange || a_meta.as_ref().is_none_or(|m| m.is_dir());
        if self.rec.is_some() && swaps_dirs {
            self.t.footprint.dir_swap_seen = true;
        }
        if self.rec.is_some() && symlink {
            note_symlink_write(&mut self.t, true, self.live_tasks.len());
        }
        let directory = a_dir || (exchange && b_dir);
        // A moved directory may contain attribute sources, and a symlink changes their
        // resolution, even when neither endpoint names an attribute file. Outside the repository
        // only a watched name matters, and write() checks each endpoint for it.
        if (directory || symlink)
            && self
                .rec
                .as_mut()
                .is_some_and(|rec| rec.in_repo(&a) || rec.in_repo(&b))
        {
            self.t.oid_attrs_changed = true;
        }
        if a_dir || b_dir || symlink {
            self.topology_changed(pid);
        }
        let mut candidate = self.rename_candidate(
            pid,
            args,
            RenameOperation {
                from,
                to,
                flags,
                a: &a,
                b: &b,
                a_meta: a_meta.as_ref(),
                b_meta: b_meta.as_ref(),
            },
        );
        let ka = self.write(&a, false);
        if candidate.as_ref().is_some_and(|(candidate, seen)| {
            prior_or_ancestor_exists(&self.t, &candidate.key)
                || !self.eligible_observation(&b, seen)
        }) {
            candidate = None;
        }
        if let (Some((candidate, seen)), Some(rec)) = (&candidate, &mut self.rec) {
            rec.prior_binding = Some(PriorBinding {
                key: candidate.key.clone(),
                seen: seen.clone(),
                verified: false,
            });
        }
        let kb = self.write(&b, false);
        let binding = self.rec.as_mut().and_then(|rec| rec.prior_binding.take());
        if let Some((candidate, _)) = candidate.filter(|(candidate, _)| {
            binding.as_ref().is_some_and(|binding| binding.verified)
                && kb.as_deref() == Some(candidate.key.as_str())
                && self.t.priors.contains_key(&candidate.key)
                && !self.t.footprint.writes_unknown()
        }) {
            self.pending_witness
                .insert(pid, PendingWitness::Rename(candidate));
        }
        if directory && (ka.is_some() || kb.is_some()) {
            let name = |k: Option<String>, p: &Path| {
                k.unwrap_or_else(|| absolutize(Path::new("/"), p).to_string_lossy().into_owned())
            };
            let (from_s, to_s) = (name(ka, &a), name(kb, &b));
            push_reason(
                &mut self.t,
                format!("it renamed the directory {from_s} to {to_s}"),
            );
        }
    }

    /// A chmod or fchmod. Mode changes are writes: the executable bit is part of a file's id.
    /// The bytes survive a mode change, so the content is recorded too.
    fn chmod(&mut self, raw: &Path, follows: bool) {
        if !raw.is_absolute() {
            if self.rec.is_some() {
                self.t.footprint.unknown = true;
                self.t.oid_attrs_changed = true;
            }
            return;
        }
        if self.rec.is_some() {
            let metadata = if follows {
                fs::metadata(raw)
            } else {
                fs::symlink_metadata(raw)
            };
            if !metadata.as_ref().is_ok_and(|metadata| !metadata.is_dir()) {
                self.t.footprint.access_changed = true;
            }
        }
        match fs::symlink_metadata(raw) {
            Ok(m) if m.is_dir() => {
                if self.rec.is_some() {
                    self.footprint_write(raw, follows);
                }
                // Directory permissions can change which attribute files Git can read.
                let inside = self.rec.as_mut().is_some_and(|rec| rec.in_repo(raw));
                if inside || self.oid_sensitive(raw, follows) {
                    self.t.oid_attrs_changed = true;
                }
                self.touch(raw.to_path_buf(), false, false);
            }
            Ok(_) => {
                self.write(raw, follows);
            }
            Err(error) if !is_absent(&error) && self.rec.is_some() => {
                self.t.footprint.unknown = true;
                self.t.oid_attrs_changed = true;
            }
            Err(_) => {
                if self.rec.is_some() {
                    self.t.footprint.unknown = true;
                }
            }
        }
    }

    /// Resolve descriptor-only chmods, including fchmodat2 with AT_EMPTY_PATH.
    fn chmod_fd(&mut self, pid: i32, fd: i32) {
        if self.rec.is_some() && fd != AT_FDCWD {
            let metadata = fs::metadata(format!("/proc/{pid}/fd/{fd}"));
            if !metadata.as_ref().is_ok_and(|metadata| !metadata.is_dir()) {
                self.t.footprint.access_changed = true;
            }
            footprint_inode(&mut self.t, metadata);
        }
        let path = if fd == AT_FDCWD {
            self.cwd(pid)
        } else {
            fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()
        };
        match path {
            Some(path)
                if path.is_absolute() && !path.as_os_str().as_bytes().ends_with(b" (deleted)") =>
            {
                self.chmod(&path, false);
            }
            _ if self.rec.is_some() => self.t.oid_attrs_changed = true,
            _ => {}
        }
    }

    /// Whether a call at `raw` changes what Git reads for attributes or configuration. Only a run
    /// that has an attribute snapshot can lose evidence this way.
    fn oid_sensitive(&mut self, raw: &Path, follows: bool) -> bool {
        self.rec
            .as_mut()
            .is_some_and(|rec| rec.oid_epoch.is_some() && rec.invalidates_oids(raw, follows))
    }

    /// A symbolic link whose target lies in the repository, or is a watched name, brings a source
    /// under another path, whatever the link's own name is. An unreadable target counts.
    fn symlink_target(&mut self, pid: i32, args: &[u64; 6], link: &Path, target: usize) {
        let Some(rec) = self.rec.as_mut() else {
            return;
        };
        let Some(bytes) = read_cstr(pid, args[target]) else {
            self.t.oid_attrs_changed = true;
            return;
        };
        let target = PathBuf::from(OsString::from_vec(bytes));
        let base = link.parent().unwrap_or(Path::new("/"));
        let joined = without_dots(&if target.is_absolute() {
            target
        } else {
            base.join(target)
        });
        if rec.in_repo(&joined) || rec.watched_name(&joined) {
            self.t.oid_attrs_changed = true;
        }
    }

    /// chown, lchown and fchownat. An owner change inside the repository counts, because a path's
    /// owner decides whether Git can read its attribute files. Outside it, the watched names do.
    fn owner(
        &mut self,
        pid: i32,
        args: &[u64; 6],
        dirfd: Option<usize>,
        path: usize,
        flags: Option<usize>,
        nofollow: bool,
    ) {
        let Some(p) = self.resolve(pid, args, dirfd, path, Access::Modify, false) else {
            // fchownat with AT_EMPTY_PATH names its descriptor, not a path.
            if let Some(fd) =
                dirfd.filter(|_| flags.is_some_and(|i| args[i] as i32 & AT_EMPTY_PATH != 0))
            {
                self.owner_fd(pid, args[fd] as i32);
            } else if self.rec.is_some() {
                self.t.footprint.unknown = true;
            }
            return;
        };
        let nofollow = nofollow || flags.is_some_and(|i| args[i] as i32 & AT_SYMLINK_NOFOLLOW != 0);
        if self.rec.is_some() {
            let metadata = if nofollow {
                fs::symlink_metadata(&p)
            } else {
                fs::metadata(&p)
            };
            if !metadata.as_ref().is_ok_and(|metadata| !metadata.is_dir()) {
                self.t.footprint.access_changed = true;
            }
        }
        if self.rec.is_some() {
            self.footprint_write(&p, !nofollow);
        }
        let inside = self.rec.as_mut().is_some_and(|rec| rec.in_repo(&p));
        if inside || self.oid_sensitive(&p, !nofollow) {
            self.t.oid_attrs_changed = true;
        }
    }

    /// fchown. The descriptor's name decides when it has one. A descriptor whose file is deleted
    /// counts only by identity, and an identity that cannot be read counts.
    fn owner_fd(&mut self, pid: i32, fd: i32) {
        let proc_path = PathBuf::from(format!("/proc/{pid}/fd/{fd}"));
        let identity = fs::metadata(&proc_path).ok();
        if self.rec.is_some() && identity.as_ref().is_none_or(|metadata| metadata.is_dir()) {
            self.t.footprint.access_changed = true;
        }
        let named = fs::read_link(&proc_path).ok().filter(|path| {
            path.is_absolute() && !path.as_os_str().as_bytes().ends_with(b" (deleted)")
        });
        if self.rec.is_some() && identity.as_ref().is_some_and(|metadata| metadata.is_dir()) {
            if let Some(path) = &named {
                self.footprint_write(path, true);
            } else {
                self.t.footprint.unknown = true;
            }
        }
        if let Some(metadata) = &identity {
            invalidate_landing_inode(&mut self.t, &mut self.landing_inodes, metadata);
        }
        let Some(rec) = self.rec.as_mut() else {
            return;
        };
        match &identity {
            Some(metadata) => {
                self.t
                    .footprint
                    .inodes
                    .insert((metadata.dev(), metadata.ino()));
            }
            None => self.t.footprint.unknown = true,
        }
        let risky = match named {
            Some(path) => {
                rec.in_repo(&path) || rec.oid_epoch.is_some() && rec.invalidates_oids(&path, true)
            }
            None => identity.as_ref().is_none_or(|m| {
                rec.oid_epoch
                    .as_ref()
                    .is_some_and(|epoch| epoch.watch.is_watched_file(m))
            }),
        };
        if risky {
            self.t.oid_attrs_changed = true;
        }
    }

    fn on_syscall(&mut self, pid: i32) {
        let Some((arch, nr, args)) = syscall_entry_info(pid) else {
            self.flag("could not inspect the syscall ABI and arguments");
            if let Some(execs) = &mut self.execs {
                execs.invalidate();
            }
            return;
        };
        if arch != AUDIT_ARCH {
            self.flag("it ran code under a foreign syscall ABI");
            if let Some(execs) = &mut self.execs {
                execs.invalidate();
            }
            return;
        }
        NODE_PROBE_CURRENT.with(|context| *context.borrow_mut() = Some((pid, nr, args)));
        #[cfg(feature = "fault-injection")]
        coverage_tap::syscall(pid, nr);

        // A successful clone reports its ptrace event before the next syscall.
        // Reaching another entry with a marker means the clone failed.
        self.pending_path_shares.remove(&pid);
        self.pending_shared_clone.remove(&pid);
        if matches!(nr, libc::SYS_execve | libc::SYS_execveat) {
            if let Some(execs) = &mut self.execs {
                execs.enter(pid, nr, &args);
            }
        }
        self.syscall = nr;
        let Some(ops) = self.ops.get(&nr).cloned() else {
            self.flag(
                "it ran code under a foreign syscall ABI (32-bit) that the tracer cannot follow",
            );
            return;
        };
        for op in ops {
            match op {
                #[cfg(feature = "fault-injection")]
                Op::CoverageWrite => coverage_tap::stream_write(pid, args[0] as i32),
                Op::Open { dirfd, path, flags } => self.open(pid, &args, dirfd, path, flags),
                Op::OpenAt2 => self.openat2(pid, &args),
                Op::CloseFd => self.close_consumed(pid, args[0] as i32),
                Op::SeekFd => self.invalidate_consumption_inode(pid, args[0] as i32),
                Op::UserfaultfdIoctl => {
                    // USERFAULTFD_IOC_NEW and UFFDIO_* share ioctl type 0xaa.
                    if (args[1] >> 8) & 0xff == 0xaa {
                        self.flag("it used a userfaultfd ioctl, which can alter traced memory");
                    }
                }
                Op::ReplaceFd => {
                    self.consumption_fds.remove(&(pid, args[1] as i32));
                }
                Op::ForgetDescriptors => {
                    self.consumption_fds.clear();
                    self.pending_consumption.clear();
                    self.shared_fds = true;
                }
                Op::Look { dirfd, path } => {
                    let nofollow = match nr {
                        libc::SYS_newfstatat | libc::SYS_faccessat2 => {
                            args[3] as i32 & AT_SYMLINK_NOFOLLOW != 0
                        }
                        libc::SYS_statx => args[2] as i32 & AT_SYMLINK_NOFOLLOW != 0,
                        libc::SYS_readlinkat => true,
                        #[cfg(target_arch = "x86_64")]
                        libc::SYS_readlink | libc::SYS_lstat => true,
                        _ => false,
                    };
                    if let Some(p) = self.resolve(pid, &args, dirfd, path, Access::Look, nofollow) {
                        self.touch(p, true, false);
                    }
                }
                Op::Exec { dirfd, path } => {
                    let argv_index = if nr == libc::SYS_execve { 1 } else { 2 };
                    let argv = read_exec_argv(pid, args[argv_index]);
                    let requested = read_cstr(pid, args[path]).and_then(|raw| {
                        if raw.is_empty()
                            && nr == libc::SYS_execveat
                            && args[4] as i32 & AT_EMPTY_PATH != 0
                        {
                            fs::read_link(format!("/proc/{pid}/fd/{}", args[dirfd?] as i32)).ok()
                        } else {
                            Some(PathBuf::from(OsString::from_vec(raw)))
                        }
                    });
                    let program = requested
                        .as_deref()
                        .and_then(Path::file_name)
                        .and_then(|name| name.to_str());
                    if program == Some("printenv")
                        || (program == Some("env")
                            && !argv.as_ref().is_some_and(|args| {
                                let mut index = 1;
                                while let Some(arg) = args.get(index).and_then(|arg| arg.to_str()) {
                                    if matches!(arg, "-i" | "--ignore-environment")
                                        || (!arg.starts_with('-') && arg.contains('='))
                                    {
                                        index += 1;
                                    } else {
                                        break;
                                    }
                                }
                                args.get(index)
                                    .and_then(|arg| arg.to_str())
                                    .is_some_and(|arg| !arg.starts_with('-'))
                            }))
                    {
                        self.t.reads_full_environment = true;
                    }
                    let empty_fd_exec = nr == libc::SYS_execveat
                        && args[4] as i32 & AT_EMPTY_PATH != 0
                        && (args[path] == 0
                            || read_cstr(pid, args[path]).is_some_and(|s| s.is_empty()));
                    if empty_fd_exec {
                        let fd = args[dirfd.expect("execveat has a dirfd")] as i32;
                        match std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) {
                            Ok(p)
                                if p.is_absolute()
                                    && !p
                                        .as_os_str()
                                        .as_encoded_bytes()
                                        .ends_with(b" (deleted)") =>
                            {
                                self.exec_path(pid, p)
                            }
                            _ => self.flag("it executed an unkeyable file descriptor"),
                        }
                    } else {
                        let nofollow =
                            nr == libc::SYS_execveat && args[4] as i32 & AT_SYMLINK_NOFOLLOW != 0;
                        if let Some(p) =
                            self.resolve(pid, &args, dirfd, path, Access::Content, nofollow)
                        {
                            let link_only = nofollow
                                && self.rec.as_ref().is_some_and(|rec| rec.unit_floor)
                                && fs::symlink_metadata(&p)
                                    .is_ok_and(|metadata| metadata.file_type().is_symlink());
                            if link_only {
                                self.touch(p, true, false);
                            } else {
                                self.exec_path(pid, p);
                            }
                        }
                    }
                }
                Op::List => {
                    let fd = args[0] as i32;
                    #[cfg(feature = "fault-injection")]
                    if std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).is_err() {
                        coverage_tap::fault("directory descriptor could not be resolved");
                    }

                    if let Ok(p) = std::fs::read_link(format!("/proc/{pid}/fd/{fd}")) {
                        record_touch(
                            &mut self.t,
                            self.rec.as_mut(),
                            p,
                            false,
                            true,
                            false,
                            true,
                            true,
                        );
                    }
                }
                Op::Chdir { path } => {
                    if let Some(p) = self.resolve(pid, &args, None, path, Access::Look, false) {
                        self.touch(p, false, false);
                    }
                    // Threads can share a cwd, so any chdir drops every cached value.
                    self.cwds.clear();
                }
                Op::Fchdir => self.cwds.clear(),
                Op::Create { dirfd, path, dir } => self.create(pid, &args, dirfd, path, dir),
                Op::Remove {
                    dirfd,
                    path,
                    flags,
                    dir,
                } => self.remove(pid, &args, dirfd, path, flags, dir),
                Op::Rename {
                    from_dirfd,
                    from,
                    to_dirfd,
                    to,
                    flags,
                } => self.rename(pid, &args, (from_dirfd, from), (to_dirfd, to), flags),
                Op::Truncate { path } => {
                    if let Some(p) = self.resolve(pid, &args, None, path, Access::Modify, false) {
                        self.shim_destructive(&p, true);
                        self.write(&p, true);
                    }
                }
                Op::Ftruncate { fd } => self.shim_ftruncate(pid, args[fd] as i32),
                Op::Chmod { dirfd, path, flags } => {
                    if let Some(p) = self.resolve(pid, &args, dirfd, path, Access::Modify, false) {
                        let nofollow =
                            flags.is_some_and(|i| args[i] as i32 & AT_SYMLINK_NOFOLLOW != 0);
                        self.chmod(&p, !nofollow);
                    } else if flags.is_some_and(|i| args[i] as i32 & AT_EMPTY_PATH != 0) {
                        if let Some(fd) = dirfd {
                            self.chmod_fd(pid, args[fd] as i32);
                        } else if self.rec.is_some() {
                            self.t.oid_attrs_changed = true;
                        }
                    }
                }
                Op::Fchmod { fd } => self.chmod_fd(pid, args[fd] as i32),
                Op::Symlink {
                    dirfd,
                    path,
                    target,
                } => {
                    if self.rec.is_some() {
                        note_symlink_write(&mut self.t, true, self.live_tasks.len());
                    }
                    if let Some(p) = self.resolve(pid, &args, dirfd, path, Access::Modify, false) {
                        self.symlink_target(pid, &args, &p, target);
                        self.create_at(pid, p, false);
                    }
                }
                Op::LinkSource { dirfd, path, flags } => {
                    let by_fd = flags.is_some_and(|i| args[i] as i32 & AT_EMPTY_PATH != 0);
                    if self.rec.is_some() {
                        // Any link made while another task lives can race a directory swap.
                        self.t.footprint.link_with_live_task |= self.live_tasks.len() > 1;
                    }
                    if by_fd && self.rec.is_some() {
                        // The source is named by a descriptor, which is not classified here.
                        note_symlink_write(&mut self.t, true, self.live_tasks.len());
                    }
                    if self.rec.is_some() && self.live_tasks.len() > 1 {
                        let source = read_cstr(pid, args[path]);
                        if source.as_deref().is_some_and(|source| {
                            source_named_by_descriptor(dirfd.map(|i| args[i] as i32), source)
                        }) {
                            note_symlink_write(&mut self.t, true, self.live_tasks.len());
                        }
                    }
                    if let Some(p) = self.resolve(pid, &args, dirfd, path, Access::Modify, false) {
                        self.shim_destructive(&p, true);
                        if self.rec.is_some() {
                            let follows = flags
                                .is_some_and(|i| args[i] as i32 & libc::AT_SYMLINK_FOLLOW != 0);
                            let metadata = if follows {
                                fs::metadata(&p)
                            } else {
                                fs::symlink_metadata(&p)
                            };
                            // A symlink source can redirect a write that another task has
                            // routed. A regular file's link lands on its own inode, which the
                            // footprint records below.
                            match &metadata {
                                Ok(source) if !source.file_type().is_symlink() => {}
                                _ => note_symlink_write(&mut self.t, true, self.live_tasks.len()),
                            }
                            if let Ok(source) = &metadata {
                                invalidate_landing_inode(
                                    &mut self.t,
                                    &mut self.landing_inodes,
                                    source,
                                );
                            }
                            footprint_inode(&mut self.t, metadata);
                        }
                        self.touch(p.clone(), true, false);
                        if self.oid_sensitive(&p, true) {
                            self.t.oid_attrs_changed = true;
                        }
                    } else if let (Some(fd), true) = (dirfd, by_fd) {
                        self.shim_ftruncate(pid, args[fd] as i32);
                        // AT_EMPTY_PATH names the source by descriptor, as fchownat does.
                        self.owner_fd(pid, args[fd] as i32);
                    }
                }
                Op::Owner {
                    dirfd,
                    path,
                    flags,
                    nofollow,
                } => self.owner(pid, &args, dirfd, path, flags, nofollow),
                Op::OwnerFd { fd } => self.owner_fd(pid, args[fd] as i32),
                Op::UncertainOidState => {
                    if self.rec.is_some() {
                        self.t.footprint.unknown = true;
                        self.t.oid_attrs_changed = true;
                    }
                }
                Op::ReceivedDescriptors => {
                    if self.rec.is_some() {
                        self.t.footprint.received_descriptors = true;
                        self.t.oid_attrs_changed = true;
                    }
                }
                Op::ShimSeccomp => {
                    const SET_MODE_FILTER: u32 = 1;
                    const NEW_LISTENER: u32 = 1 << 3;
                    if args[0] as u32 == SET_MODE_FILTER && args[1] as u32 & NEW_LISTENER != 0 {
                        self.pending_listener.insert(pid);
                    }
                }
                Op::Unsound(why) => self.flag(why),
                Op::Clone { modern } => {
                    let flags = if modern {
                        read_mem(pid, args[0], 8)
                            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
                            .map(u64::from_ne_bytes)
                    } else {
                        Some(args[0])
                    };
                    // An untrusted clone3 argument cannot establish that the
                    // new task has independent VM, fd table, or fs context.
                    let sharing_flags = if modern
                        && (self.shared_vm_tasks.contains(&pid)
                            || !self.pending_shared_clone.is_empty()
                            || !open_how_is_private(pid, args[0], 8))
                    {
                        None
                    } else {
                        flags
                    };
                    let path_shared = sharing_flags
                        .is_none_or(|f| f & (libc::CLONE_FILES | libc::CLONE_FS) as u64 != 0);
                    self.pending_path_shares.insert(pid, path_shared);
                    if flags.is_some_and(|f| f & libc::CLONE_UNTRACED as u64 != 0) {
                        self.flag("it attempted to create an untraced child");
                    }
                    if self.shared_vm_tasks.contains(&pid)
                        || sharing_flags.is_none_or(|f| f & libc::CLONE_VM as u64 != 0)
                    {
                        self.pending_shared_clone.insert(pid);
                    } else {
                        self.pending_shared_clone.remove(&pid);
                    }
                    if flags.is_none_or(|f| f & libc::CLONE_FILES as u64 != 0) {
                        self.shared_fds = true;
                        self.pending_consumption.clear();
                        self.consumption_fds.clear();
                    }
                    // CLONE_NEWTIME and all CLONE_NEW* namespace bits.
                    const NAMESPACE_FLAGS: u64 = 0x0000_0080 | 0x7e02_0000;
                    if flags.is_none_or(|f| f & NAMESPACE_FLAGS != 0) {
                        self.flag("it attempted to change namespaces");
                    }
                    const SHARED_FLAGS: u64 =
                        (libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_FILES) as u64;
                    if flags.is_none_or(|f| f & SHARED_FLAGS != 0) {
                        self.mark_shared_context();
                    }
                }
                Op::Connect => {
                    if !self.allow_network {
                        self.check_connect(pid, &args);
                    }
                }
                Op::Accept => {
                    if !self.allow_network {
                        self.pending_accept.insert(pid);
                    }
                }
                Op::UnitSendTo => {
                    if args[4] != 0 && args[5] != 0 {
                        self.unit_address(pid, args[4], args[5], false);
                    }
                }
                Op::UnitSendMsg => self.unit_message(pid, args[1]),
                Op::UnitSendMmsg => self.unit_messages(pid, args[1], args[2]),
                Op::UnitBind => self.unit_address(pid, args[1], args[2], true),
                Op::UnitKeyedIpc => {
                    if args[0] as i32 != libc::IPC_PRIVATE {
                        push_unit_refusal(
                            &mut self.t.unit_refusals,
                            "it opened System V IPC that a process outside the trace can share"
                                .to_string(),
                        );
                    }
                }
                Op::UnitRefusal(reason) => {
                    push_unit_refusal(&mut self.t.unit_refusals, reason.to_string());
                }
            }
        }
    }
}

#[cfg(test)]
mod witness_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn execute_filter(program: &[libc::sock_filter], arch: u32, nr: u32) -> u32 {
        execute_filter_with_arg(program, arch, nr, 0)
    }

    fn execute_filter_with_arg(
        program: &[libc::sock_filter],
        arch: u32,
        nr: u32,
        arg1: u32,
    ) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        loop {
            let op = program[pc];
            match op.code {
                0x20 => {
                    acc = match op.k {
                        0 => nr,
                        4 => arch,
                        24 => arg1,
                        other => panic!("unexpected load {other}"),
                    };
                    pc += 1;
                }
                0x15 => pc += 1 + usize::from(if acc == op.k { op.jt } else { op.jf }),
                0x45 => pc += 1 + usize::from(if acc & op.k != 0 { op.jt } else { op.jf }),
                0x54 => {
                    acc &= op.k;
                    pc += 1;
                }
                0x06 => return op.k,
                other => panic!("unexpected opcode {other}"),
            }
        }
    }

    fn floor_test_child(name: &str, marker: &str) -> bool {
        if std::env::var_os(marker).is_some() {
            return true;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(marker, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        false
    }

    #[test]
    fn unit_floor_table_adds_only_unit_syscalls() {
        if !floor_test_child(
            "trace::linux::tests::unit_floor_table_adds_only_unit_syscalls",
            "STOOP_TEST_FLOOR_TABLE_CHILD",
        ) {
            return;
        }
        for observe_reads in [false, true] {
            let legacy = table(observe_reads, false);
            let floor = table(observe_reads, true);
            let additional = [
                libc::SYS_sendto,
                libc::SYS_sendmsg,
                libc::SYS_sendmmsg,
                libc::SYS_bind,
                libc::SYS_shmget,
                libc::SYS_msgget,
                libc::SYS_semget,
                libc::SYS_mq_open,
                libc::SYS_process_vm_readv,
                libc::SYS_ptrace,
            ];
            let legacy_nrs: Vec<_> = legacy.iter().map(|(nr, _)| *nr).collect();
            let floor_nrs: Vec<_> = floor.iter().map(|(nr, _)| *nr).collect();
            // Keep the historical snapshot for every unchanged syscall.
            let mut baseline = legacy.clone();
            let openat2 = baseline
                .iter_mut()
                .find(|(nr, _)| *nr == libc::SYS_openat2)
                .unwrap();
            assert_eq!(openat2.1, vec![Op::OpenAt2]);
            openat2.1 = vec![Op::Unsound(
                "it used openat2, which the tracer cannot follow",
            )];
            for nr in [libc::SYS_accept, libc::SYS_accept4] {
                assert_eq!(
                    legacy.iter().find(|(n, _)| *n == nr).unwrap().1,
                    vec![Op::Accept]
                );
            }
            baseline.retain(|(nr, _)| {
                ![
                    libc::SYS_accept,
                    libc::SYS_accept4,
                    libc::SYS_process_vm_writev,
                    libc::SYS_ptrace,
                ]
                .contains(nr)
            });
            for (_, ops) in &mut baseline {
                for op in ops.iter_mut() {
                    if *op == Op::ReceivedDescriptors {
                        *op = Op::UncertainOidState;
                    }
                }
                ops.retain(|op| *op != Op::UserfaultfdIoctl);
            }
            baseline.retain(|(_, ops)| !ops.is_empty());
            let baseline_nrs: Vec<_> = baseline.iter().map(|(nr, _)| *nr).collect();
            let mut expected = legacy_nrs.clone();
            expected.extend(additional.into_iter().filter(|nr| !legacy_nrs.contains(nr)));
            assert_eq!(floor_nrs, expected);
            assert_eq!(
                floor_nrs.len(),
                floor_nrs.iter().collect::<HashSet<_>>().len()
            );
            for ((legacy_nr, legacy_ops), (floor_nr, floor_ops)) in legacy.iter().zip(&floor) {
                assert_eq!(legacy_nr, floor_nr);
                assert!(floor_ops.starts_with(legacy_ops), "syscall {legacy_nr}");
            }
            let pidfd = floor
                .iter()
                .find(|(nr, _)| *nr == libc::SYS_pidfd_getfd)
                .unwrap();
            let old_pidfd = legacy
                .iter()
                .find(|(nr, _)| *nr == libc::SYS_pidfd_getfd)
                .unwrap();
            assert_eq!(pidfd.1.len(), old_pidfd.1.len() + 1);
            // Compare the original table and filter after removing the intentional new guards.
            let (expected_table, expected_filter) = match (std::env::consts::ARCH, observe_reads) {
                ("x86_64", false) => (
                    "9936561065993d82573d73a65e3a65ab1c3abaac3b7690267b6a300e38ebde19",
                    "00bab550c3fc1d080177fb4fa158830745bd484cc7a5a3c866e387d95968d07e",
                ),
                ("x86_64", true) => (
                    "f10ce2d9d10f69bdb290704026ea0306208e6db292c18f6a0ccfd157d4445009",
                    "9e0f6818835dd15bf2ebbba6a7352264f3243c24f5f149bd251cdd6ed5ebc3bb",
                ),
                ("aarch64", false) => (
                    "d8666860b1e0bc836d32af0023dd8bd0abc5b1e4644969a1035b8a2de34f6cc3",
                    "85daa9c280388d7fd0d49c06e2a56f51fe07c95411ab9b87c8c717cb166222b0",
                ),
                ("aarch64", true) => (
                    "8d42a7dc0b3f75082662228635ed3e335d795d2a4c03e1094c9bd7ebe87790bd",
                    "6ba9f6de31ec1e5d80dc5e67827f8e20ab536c4f63ecdee4a15b122efdc47056",
                ),
                _ => unreachable!("unsupported tracer architecture"),
            };
            assert_eq!(
                blake3::hash(format!("{baseline:?}").as_bytes())
                    .to_hex()
                    .as_str(),
                expected_table
            );
            let mut historical = bpf_filter(&baseline_nrs, &[libc::SYS_io_uring_setup]);
            #[cfg(target_arch = "x86_64")]
            {
                assert_eq!(historical[3].code, 0x45);
                historical.remove(3);
                historical[1].jf -= 1;
            }
            assert_eq!(historical[3].k, libc::SYS_ioctl as u32);
            drop(historical.drain(3..8));
            historical[1].jf -= 5;
            let historical: Vec<_> = historical
                .into_iter()
                .map(|ins| (ins.code, ins.jt, ins.jf, ins.k))
                .collect();
            assert_eq!(
                blake3::hash(format!("{historical:?}").as_bytes())
                    .to_hex()
                    .as_str(),
                expected_filter
            );
            let denied = denied();
            for nrs in [&baseline_nrs, &legacy_nrs, &floor_nrs] {
                let filter = bpf_filter(nrs, &denied);
                for nr in 0..=1024u32 {
                    let expected = if denied.contains(&(nr as i64)) {
                        SECCOMP_RET_ERRNO | libc::ENOSYS as u32
                    } else if nrs.contains(&(nr as i64)) {
                        SECCOMP_RET_TRACE
                    } else {
                        SECCOMP_RET_ALLOW
                    };
                    assert_eq!(
                        execute_filter(&filter, AUDIT_ARCH, nr),
                        expected,
                        "syscall {nr}"
                    );
                    #[cfg(target_arch = "x86_64")]
                    assert_eq!(
                        execute_filter(&filter, AUDIT_ARCH, nr | 0x4000_0000),
                        SECCOMP_RET_ERRNO | libc::ENOSYS as u32,
                        "x32 syscall {nr}"
                    );
                }
            }
        }
    }

    #[test]
    fn userfaultfd_ioctl_filter_only_traps_unrelated_ioctls_for_consumption() {
        for observe_reads in [false, true] {
            let table = table(observe_reads, false);
            let nrs: Vec<_> = table
                .iter()
                .filter(|(_, ops)| ops.as_slice() != [Op::UserfaultfdIoctl])
                .map(|(nr, _)| *nr)
                .collect();
            let filter = bpf_filter(&nrs, &denied());
            for request in [0xaa00, 0xc028_aa05] {
                assert_eq!(
                    execute_filter_with_arg(&filter, AUDIT_ARCH, libc::SYS_ioctl as u32, request),
                    SECCOMP_RET_TRACE
                );
            }
            assert_eq!(
                execute_filter_with_arg(&filter, AUDIT_ARCH, libc::SYS_ioctl as u32, 0x1234),
                if observe_reads {
                    SECCOMP_RET_TRACE
                } else {
                    SECCOMP_RET_ALLOW
                }
            );
        }
    }

    #[test]
    fn unit_floor_refusals_name_each_class() {
        if !floor_test_child(
            "trace::linux::tests::unit_floor_refusals_name_each_class",
            "STOOP_TEST_FLOOR_CLASSES_CHILD",
        ) {
            return;
        }
        let root = std::env::temp_dir().join(format!("stoop-unit-floor-{}", std::process::id()));
        fs::create_dir_all(root.join("ignored")).unwrap();
        fs::create_dir_all(root.join("x")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        for name in ["pipe", "ignored/pipe"] {
            let path = CString::new(root.join(name).as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        }
        std::os::unix::fs::symlink("pipe", root.join("pipe-link")).unwrap();
        std::os::unix::fs::symlink("../pipe", root.join("ignored/link")).unwrap();
        std::os::unix::fs::symlink(".", root.join("ignored-dir")).unwrap();
        let ignore = Ignore::new(
            &["ignored".to_string(), "ignored-dir".to_string()],
            None,
            &[],
        );
        let common = r#"
import ctypes as c, os, socket, struct, sys
lib = c.CDLL(None, use_errno=True)
root = sys.argv[1]
class Msg(c.Structure):
    _fields_ = [('name', c.c_void_p), ('namelen', c.c_uint), ('iov', c.c_void_p),
                ('iovlen', c.c_size_t), ('control', c.c_void_p),
                ('controllen', c.c_size_t), ('flags', c.c_int)]
class Mmsg(c.Structure):
    _fields_ = [('hdr', Msg), ('length', c.c_uint)]
assert c.sizeof(Msg) == 56 and c.sizeof(Mmsg) == 64
def inet(port=9):
    return struct.pack('=H', socket.AF_INET) + struct.pack('!H', port) + socket.inet_aton('127.0.0.1') + bytes(8)
def inet6():
    return struct.pack('=H', socket.AF_INET6) + struct.pack('!H', 9) + bytes(4) + socket.inet_pton(socket.AF_INET6, '::1') + bytes(4)
def unix(path):
    return struct.pack('=H', socket.AF_UNIX) + path
def buffer(raw):
    return c.create_string_buffer(raw, len(raw))
def sendto(raw):
    b = buffer(raw)
    lib.sendto(-1, b'x', 1, 0, b, len(raw))
def sendmsg(raw):
    b = buffer(raw)
    msg = Msg(c.addressof(b), len(raw), None, 0, None, 0, 0)
    lib.sendmsg(-1, c.byref(msg), 0)
def sendmmsg(raw):
    b = buffer(raw)
    entries = (Mmsg * 2)()
    entries[1].hdr.name = c.addressof(b)
    entries[1].hdr.namelen = len(raw)
    lib.sendmmsg(-1, entries, 2, 0)
def bind(raw):
    b = buffer(raw)
    lib.bind(-1, b, len(raw))
def connect(raw):
    b = buffer(raw)
    lib.connect(-1, b, len(raw))
"#;
        let unix_path = root.join("service.sock").display().to_string();
        let cases: Vec<(&str, &str, Option<String>)> = vec![
            ("sendto", "sendto(inet())", Some("it sent a datagram to 127.0.0.1:9, whose reply a file trace cannot see".into())),
            ("sendto-v6", "sendto(inet6())", Some("it sent a datagram to [::1]:9, whose reply a file trace cannot see".into())),
            ("sendto-vsock", "sendto(struct.pack('=HHII', 40, 0, 9, 2) + bytes(4))", Some("it sent a datagram to a vsock peer, whose reply a file trace cannot see".into())),
            ("sendto-unix", "sendto(unix(os.fsencode(root + '/service.sock') + b'\\0'))", Some(format!("it sent a datagram to a local service ({unix_path}), whose behavior a file trace cannot see"))),
            ("sendto-abstract", "sendto(unix(b'\\0floor'))", Some("it sent a datagram to a local service (an abstract socket), whose behavior a file trace cannot see".into())),
            ("sendmsg", "sendmsg(inet())", Some("it sent a datagram to 127.0.0.1:9, whose reply a file trace cannot see".into())),
            ("sendmmsg-second", "sendmmsg(inet())", Some("it sent a datagram to 127.0.0.1:9, whose reply a file trace cannot see".into())),
            ("bad-sendto", "lib.sendto(-1, b'x', 1, 0, c.c_void_p(1), 16)", Some("it sent data the tracer could not inspect".into())),
            ("bad-sendmsg", "lib.sendmsg(-1, c.c_void_p(1), 0)", Some("it sent data the tracer could not inspect".into())),
            ("bad-sendmmsg", "lib.sendmmsg(-1, c.c_void_p(1), 2, 0)", Some("it sent data the tracer could not inspect".into())),
            ("bind", "bind(inet())", Some("it bound a socket to 127.0.0.1:9, which a process outside the trace can reach".into())),
            ("bind-unix", "bind(unix(os.fsencode(root + '/service.sock') + b'\\0'))", Some(format!("it bound a socket to {unix_path}, which a process outside the trace can reach"))),
            ("bind-abstract", "bind(unix(b'\\0floor'))", Some("it bound a socket to an abstract socket, which a process outside the trace can reach".into())),
            ("shmget", "lib.shmget(123456, 1, 0)", Some("it opened System V IPC that a process outside the trace can share".into())),
            ("msgget", "lib.msgget(123456, 0)", Some("it opened System V IPC that a process outside the trace can share".into())),
            ("semget", "lib.semget(123456, 1, 0)", Some("it opened System V IPC that a process outside the trace can share".into())),
            ("mq-open", "lib.mq_open(b'/stoop-floor-nonexistent', os.O_RDONLY | os.O_NONBLOCK)", Some("it opened a POSIX message queue that a process outside the trace can share".into())),
            ("pidfd-getfd", "lib.syscall(438, -1, -1, 0)", Some("it took a descriptor from another process".into())),
            ("process-vm", "lib.process_vm_readv(-1, None, 0, None, 0, 0)", Some("it read another process's memory".into())),
            ("ptrace", "lib.ptrace(-1, -1, None, None)", Some("it traced another process".into())),
            ("fifo-read", "os.close(os.open(root + '/pipe', os.O_RDONLY | os.O_NONBLOCK))", Some("it read the named pipe pipe, whose writer a file trace cannot see".into())),
            ("fifo-rdwr", "os.close(os.open(root + '/pipe', os.O_RDWR | os.O_NONBLOCK))", Some("it read the named pipe pipe, whose writer a file trace cannot see".into())),
            ("fifo-link", "os.close(os.open(root + '/pipe-link', os.O_RDONLY | os.O_NONBLOCK))", Some("it read the named pipe pipe, whose writer a file trace cannot see".into())),
            ("fifo-dotdot", "os.close(os.open(root + '/x/../pipe', os.O_RDONLY | os.O_NONBLOCK))", Some("it read the named pipe x/../pipe, whose writer a file trace cannot see".into())),
            ("ignored-fifo", "os.close(os.open(root + '/ignored/pipe', os.O_RDONLY | os.O_NONBLOCK))", None),
            ("ignored-fifo-rdwr", "os.close(os.open(root + '/ignored/pipe', os.O_RDWR | os.O_NONBLOCK))", None),
            ("ignored-fifo-link", "os.close(os.open(root + '/ignored/link', os.O_RDONLY | os.O_NONBLOCK))", None),
            ("ignored-fifo-parent-link", "os.close(os.open(root + '/ignored-dir/pipe', os.O_RDONLY | os.O_NONBLOCK))", None),
            ("private-ipc", "lib.shmget(0, 0, 0)", None),
            ("name-service", "sendto(unix(b'/run/nscd/socket\\0'))", None),
            ("connect", "connect(inet())", None),
            ("connect-unix", "connect(unix(os.fsencode(root + '/service.sock') + b'\\0'))", None),
            ("connect-name-service", "connect(unix(b'/run/nscd/socket\\0'))", None),
            ("socketpair", "a, b = socket.socketpair(); a.send(b'x'); a.close(); b.close()", None),
        ];
        for (name, script, expected) in cases {
            let argv = [
                OsString::from("python3"),
                OsString::from("-c"),
                OsString::from(format!("{common}\n{script}\n")),
                root.as_os_str().to_owned(),
            ];
            let scope = |unit_floor| Scope {
                root: &root,
                real_root: root.clone(),
                ignore: &ignore,
                oid_epoch: None,
                observe_reads: false,
                consumption_candidates: None,
                unit_floor,
            };
            let whole = run(&argv, &root, false, Some(&scope(false)), false).unwrap();
            let unit = run(&argv, &root, false, Some(&scope(true)), false).unwrap();
            assert_eq!(whole.status, 0, "{name}");
            assert_eq!(unit.status, 0, "{name}");
            assert_eq!(whole.unsound, unit.unsound, "{name}");
            assert!(whole.shim_activity.is_none(), "{name}");
            assert!(unit.shim_activity.is_none(), "{name}");
            if name == "connect" {
                assert_eq!(whole.unsound, ["it used the network (connect to 127.0.0.1:9), whose results a file trace cannot see; cover it with --probe, or pass --allow-network to record it anyway"]);
            } else if name == "connect-unix" {
                assert_eq!(whole.unsound, [format!("it connected to a local service ({unix_path}), whose behavior a file trace cannot see; pass --allow-network to record it anyway")]);
            }
            assert!(whole.unit_refusals.is_empty(), "{name}");
            if let Some(reason) = expected {
                assert_eq!(unit.unit_refusals.first(), Some(&reason), "{name}");
            } else {
                assert!(
                    unit.unit_refusals.is_empty(),
                    "{name}: {:?}",
                    unit.unit_refusals
                );
            }
        }
        let argv = [
            OsString::from("python3"),
            OsString::from("-c"),
            OsString::from(format!(
                "{common}\nfor i in range(20):\n    sendto(inet(i))\n    sendto(inet(i))\n"
            )),
            root.as_os_str().to_owned(),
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
        assert_eq!(trace.unit_refusals.len(), 16);
        assert_eq!(trace.unit_refusals.iter().collect::<HashSet<_>>().len(), 16);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unit_floor_records_failed_dotdot_lookups_raw() {
        use std::os::unix::fs::PermissionsExt;
        if !floor_test_child(
            "trace::linux::tests::unit_floor_records_failed_dotdot_lookups_raw",
            "STOOP_TEST_FLOOR_DOTDOT_CHILD",
        ) {
            return;
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/tmp")
            .join(format!("stoop-dotdot-{}", std::process::id()));
        let root = base.join("repo");
        let shadow = base.join("shadow");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(shadow.join("x")).unwrap();
        fs::create_dir_all(shadow.join("bin")).unwrap();
        fs::create_dir_all(shadow.join("ignored")).unwrap();
        fs::create_dir_all(shadow.join("restricted")).unwrap();
        std::os::unix::fs::symlink("x", shadow.join("linked")).unwrap();
        fs::write(shadow.join("bin/existing"), b"ok").unwrap();
        let missing = shadow.join("x/../bin/missing");
        let existing = shadow.join("x/../bin/existing");
        let ignored = shadow.join("x/../ignored/missing");
        let escaped = root.join("../shadow/x/../bin/escaped");
        let linked = shadow.join("linked/../bin/missing");
        let denied = shadow.join("x/../restricted/missing");
        let created = shadow.join("x/../bin/created");
        let restricted = shadow.join("restricted");
        let unprivileged = unsafe { libc::geteuid() } != 0;
        if unprivileged {
            fs::set_permissions(&restricted, fs::Permissions::from_mode(0o0)).unwrap();
        }
        let ignore = Ignore::new(
            &[shadow.join("x/../ignored").display().to_string()],
            None,
            &[],
        );
        let script = r#"
import os, sys
with open(sys.argv[-1], 'w') as output:
    output.write('created during this launch')
os.unlink(sys.argv[-1])
for path in sys.argv[1:]:
    try:
        os.stat(path)
    except OSError:
        pass
"#;
        let mut argv = vec![
            OsString::from("python3"),
            OsString::from("-c"),
            OsString::from(script),
            missing.as_os_str().to_owned(),
            missing.as_os_str().to_owned(),
            existing.as_os_str().to_owned(),
            ignored.as_os_str().to_owned(),
            escaped.as_os_str().to_owned(),
            linked.as_os_str().to_owned(),
        ];
        if unprivileged {
            argv.push(denied.as_os_str().to_owned());
        }
        argv.push(created.as_os_str().to_owned());
        let scope = |unit_floor| Scope {
            root: &root,
            real_root: root.clone(),
            ignore: &ignore,
            oid_epoch: None,
            observe_reads: false,
            consumption_candidates: None,
            unit_floor,
        };
        let whole = run(&argv, &root, false, Some(&scope(false)), false).unwrap();
        let unit = run(&argv, &root, false, Some(&scope(true)), false).unwrap();
        assert_eq!(whole.status, 0);
        assert_eq!(unit.status, 0);
        assert_eq!(whole.unsound, unit.unsound);
        assert!(whole.dotdot_misses.is_empty());
        let mut expected = vec![
            missing.display().to_string(),
            escaped.display().to_string(),
            linked.display().to_string(),
        ];
        if unprivileged {
            expected.push(denied.display().to_string());
            fs::set_permissions(&restricted, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(unit.dotdot_misses, expected);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn unit_floor_refuses_successful_outside_dotdot_lookups() {
        if !floor_test_child(
            "trace::linux::tests::unit_floor_refuses_successful_outside_dotdot_lookups",
            "STOOP_TEST_FLOOR_DOTDOT_SUCCESS_CHILD",
        ) {
            return;
        }
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target/tmp")
            .join(format!("stoop-dotdot-existing-{}", std::process::id()));
        let root = base.join("repo");
        let shadow = base.join("shadow");
        fs::create_dir_all(root.join("x")).unwrap();
        fs::create_dir_all(shadow.join("x")).unwrap();
        fs::create_dir_all(shadow.join("ignored")).unwrap();
        fs::write(root.join("inside"), b"inside").unwrap();
        fs::write(shadow.join("existing"), b"outside").unwrap();
        fs::write(shadow.join("ignored/existing"), b"ignored").unwrap();
        let outside = shadow.join("x/../existing");
        let inside = root.join("x/../inside");
        let normal_outside = shadow.join("existing");
        let ignored = shadow.join("x/../ignored/existing");
        let ignore = Ignore::new(
            &[shadow.join("x/../ignored").display().to_string()],
            None,
            &[],
        );
        let argv = [
            OsString::from("python3"),
            OsString::from("-c"),
            OsString::from("import os, sys\nfor path in sys.argv[1:]: os.stat(path)\n"),
            inside.as_os_str().to_owned(),
            normal_outside.as_os_str().to_owned(),
            ignored.as_os_str().to_owned(),
            outside.as_os_str().to_owned(),
        ];
        let scope = |unit_floor| Scope {
            root: &root,
            real_root: root.clone(),
            ignore: &ignore,
            oid_epoch: None,
            observe_reads: false,
            consumption_candidates: None,
            unit_floor,
        };
        let whole = run(&argv, &root, false, Some(&scope(false)), false).unwrap();
        let unit = run(&argv, &root, false, Some(&scope(true)), false).unwrap();
        assert_eq!(whole.status, 0);
        assert_eq!(unit.status, 0);
        assert_eq!(whole.unsound, unit.unsound);
        assert!(whole.unit_refusals.is_empty());
        assert_eq!(
            unit.unit_refusals,
            [format!(
                "it looked up the outside path {} through .., which a file trace cannot track",
                outside.display()
            )]
        );
        assert!(unit.dotdot_misses.is_empty());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn a_root_that_never_execs_is_reported_as_never_started() {
        const CHILD: &str = "STOOP_TEST_ROOT_EXEC_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "trace::linux::tests::a_root_that_never_execs_is_reported_as_never_started",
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
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            return;
        }

        let cwd = std::env::current_dir().unwrap();
        for (words, status, exec_failed) in [
            (vec!["/nonexistent/stoop-exec-probe"], 127, true),
            (vec!["/bin/sh", "-c", "exit 127"], 127, false),
            (vec!["/bin/true"], 0, false),
        ] {
            let argv: Vec<OsString> = words.iter().copied().map(OsString::from).collect();
            let trace = run(&argv, &cwd, false, None, false).unwrap();
            assert_eq!(trace.status, status, "{words:?}");
            assert_eq!(
                trace.exit_kind == ExitKind::Unknown,
                exec_failed,
                "{words:?}"
            );
        }
    }

    #[test]
    fn consumption_filter_never_traps_data_reads() {
        let execute = execute_filter;
        let table = table(true, false);
        let nrs: Vec<_> = table.iter().map(|(nr, _)| *nr).collect();
        let filter = bpf_filter(&nrs, &denied());
        for nr in [
            libc::SYS_read,
            libc::SYS_pread64,
            libc::SYS_readv,
            libc::SYS_preadv,
        ] {
            assert_eq!(execute(&filter, AUDIT_ARCH, nr as u32), SECCOMP_RET_ALLOW);
        }
        for nr in [libc::SYS_close, libc::SYS_lseek] {
            assert_eq!(execute(&filter, AUDIT_ARCH, nr as u32), SECCOMP_RET_TRACE);
        }
        assert_eq!(
            execute(&filter, AUDIT_ARCH, libc::SYS_openat as u32),
            SECCOMP_RET_TRACE
        );
        assert_eq!(
            execute(&filter, AUDIT_ARCH, libc::SYS_io_uring_setup as u32),
            SECCOMP_RET_ERRNO | libc::ENOSYS as u32
        );
        assert_eq!(
            execute(&filter, AUDIT_ARCH, libc::SYS_userfaultfd as u32),
            SECCOMP_RET_ERRNO | libc::ENOSYS as u32
        );
        assert_eq!(execute(&filter, 0, 0), SECCOMP_RET_TRACE);
    }

    #[test]
    fn consumption_traps_leave_legacy_inputs_unchanged() {
        const CHILD: &str = "STOOP_CONSUMPTION_INVARIANCE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "trace::linux::tests::consumption_traps_leave_legacy_inputs_unchanged",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        let root = std::env::temp_dir().join(format!(
            "stoop-consumption-invariance-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        fs::write(root.join("input"), b"content").unwrap();
        let ignore = Ignore::new(&[], None, &[]);
        let argv = [
            OsString::from("/bin/cat"),
            root.join("input").into_os_string(),
        ];
        let candidates = HashSet::from(["input".to_string()]);
        let scope = |observe_reads| Scope {
            root: &root,
            real_root: root.clone(),
            ignore: &ignore,
            oid_epoch: None,
            observe_reads,
            consumption_candidates: observe_reads.then_some(&candidates),
            unit_floor: false,
        };
        let before = run(&argv, &root, false, Some(&scope(false)), false).unwrap();
        let after = run(&argv, &root, false, Some(&scope(true)), false).unwrap();
        assert_eq!(before.status, 0);
        assert_eq!(after.status, 0);
        assert_eq!(before.status, after.status);
        assert_eq!(before.unsound, after.unsound);
        let touches = |trace: &Trace| {
            trace
                .touched
                .iter()
                .map(|(path, t)| (path.clone(), (t.read, t.listed, t.content)))
                .collect::<BTreeMap<_, _>>()
        };
        assert_eq!(touches(&before), touches(&after));
        let mut before_physical = Physical::new(&root, &root);
        let mut after_physical = Physical::new(&root, &root);
        let written = std::collections::BTreeSet::new();
        let before_inputs =
            crate::run::build_inputs(&root, &mut before_physical, &before, &ignore, &written)
                .unwrap();
        let after_inputs =
            crate::run::build_inputs(&root, &mut after_physical, &after, &ignore, &written)
                .unwrap();
        assert_eq!(before_inputs, after_inputs);
        assert!(after.consumed.contains(&identity::file_stat(
            &fs::metadata(root.join("input")).unwrap()
        )));
        let other = HashSet::from(["not-input".to_string()]);
        let other_scope = Scope {
            root: &root,
            real_root: root.clone(),
            ignore: &ignore,
            oid_epoch: None,
            observe_reads: true,
            consumption_candidates: Some(&other),
            unit_floor: false,
        };
        let stops_before = CONSUMPTION_OPEN_STOPS.with(|count| count.get());
        let without_candidate = run(&argv, &root, false, Some(&other_scope), false).unwrap();
        let stops_after = CONSUMPTION_OPEN_STOPS.with(|count| count.get());
        assert_eq!(without_candidate.status, 0);
        assert_eq!(
            stops_before, stops_after,
            "a non-candidate open requested an extra stop"
        );
        assert!(without_candidate.consumed.is_empty());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn only_a_relative_source_through_an_explicit_directory_descriptor_is_descriptor_named() {
        assert!(source_named_by_descriptor(Some(3), b"source"));
        assert!(!source_named_by_descriptor(Some(AT_FDCWD), b"source"));
        assert!(!source_named_by_descriptor(Some(3), b"/absolute/source"));
        assert!(!source_named_by_descriptor(None, b"source"));
        assert!(!source_named_by_descriptor(Some(3), b""));
    }

    #[test]
    fn rename_landing_requires_success_and_the_sampled_source_inode() {
        let source = identity::FileStat {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_ns: 4,
            ctime_ns: 5,
            mode: 0o100644,
        };
        assert!(successful_rename(0));
        assert!(!successful_rename(-i64::from(libc::EACCES)));
        assert!(!successful_rename(1));
        assert!(same_renamed_file(&source, &source));
        assert!(same_renamed_file(
            &source,
            &identity::FileStat {
                ctime_ns: 9,
                ..source
            }
        ));
        for changed in [
            identity::FileStat { dev: 9, ..source },
            identity::FileStat { ino: 9, ..source },
            identity::FileStat { size: 9, ..source },
            identity::FileStat {
                mode: 0o100755,
                ..source
            },
            identity::FileStat {
                mtime_ns: 9,
                ..source
            },
        ] {
            assert!(!same_renamed_file(&source, &changed));
        }
    }

    #[test]
    fn symlink_write_is_unknown_only_with_another_live_task() {
        for (route, count, expected) in [
            (false, 1, false),
            (false, 2, false),
            (true, 1, false),
            (true, 2, true),
        ] {
            let mut trace = Trace::default();
            note_symlink_write(&mut trace, route, count);
            assert_eq!(
                trace.footprint.unknown, expected,
                "route={route}, tasks={count}"
            );
        }
    }

    #[test]
    fn only_the_verified_null_and_controlling_terminal_devices_are_ignored() {
        let dir =
            std::env::temp_dir().join(format!("stoop-device-predicate-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let regular = dir.join("tty");
        let link = dir.join("link");
        let dangling = dir.join("dangling");
        fs::write(&regular, b"x").unwrap();
        std::os::unix::fs::symlink(&regular, &link).unwrap();
        std::os::unix::fs::symlink(dir.join("missing"), &dangling).unwrap();
        assert!(is_harmless_device(Path::new("/dev/null")));
        assert!(is_harmless_device(Path::new("/dev/tty")));
        let regular_metadata = fs::metadata(&regular).unwrap();
        assert!(!harmless_device(Path::new("/dev/null"), &regular_metadata));
        assert!(!harmless_device(Path::new("/dev/tty"), &regular_metadata));
        for path in [
            &regular,
            &link,
            &dangling,
            Path::new("/dev/zero"),
            Path::new("/dev/full"),
            Path::new("/dev/pts/ptmx"),
            Path::new("/dev/loop0"),
            Path::new("/dev/stdout"),
            Path::new("/dev/fd/1"),
            Path::new("/proc/self/fd/1"),
        ] {
            assert!(!is_harmless_device(path), "{}", path.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn watched_names_decide_which_changes_drop_blob_ids() {
        let base = std::env::temp_dir().join(format!(
            "stoop-oid-watch-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(base.join("repo/.git/info")).unwrap();
        fs::create_dir_all(base.join("home")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        fs::write(base.join("repo/.git/config"), "[core]\n").unwrap();
        fs::write(base.join("home/.gitconfig"), "[user]\n").unwrap();
        let base = fs::canonicalize(&base).unwrap();
        let root = base.join("repo");
        let git_dir = root.join(".git");
        let ignore = Ignore::new(&[], None, &[]);
        let watch =
            crate::oid_attrs::build_watch(&git_dir, &[base.join("home/.gitconfig")]).unwrap();
        let mut rec = Rec {
            phys: Physical::new(&root, &root),
            footprint_phys: Physical::new(&root, &root),
            ignore: &ignore,
            root: root.clone(),
            unit_floor: false,
            hashed: 0,
            read_budget: ReadBudget::default(),
            prior_binding: None,
            oid_epoch: Some(Arc::new(crate::oid_attrs::Epoch {
                basis: HashMap::new(),
                git_dir: git_dir.clone(),
                common_dir: git_dir.clone(),
                watch,
            })),
            link_walks: BTreeMap::new(),
            redirected_reads: HashSet::new(),
        };

        let outside_file = base.join("outside/file");
        fs::write(&outside_file, b"x").unwrap();
        assert!(!rec.invalidates_oids(&outside_file, true));
        let ordinary = root.join("ordinary");
        fs::write(&ordinary, b"x").unwrap();
        assert!(!rec.invalidates_oids(&ordinary, true));
        fs::create_dir_all(git_dir.join("objects")).unwrap();
        assert!(!rec.invalidates_oids(&git_dir.join("objects/aa"), false));

        assert!(rec.invalidates_oids(&base.join("home/.gitconfig"), true));
        assert!(rec.invalidates_oids(&git_dir.join("config"), true));
        assert!(rec.invalidates_oids(&git_dir.join("info/attributes"), true));
        assert!(rec.invalidates_oids(&git_dir.join("index"), true));

        let alias = base.join("outside/alias");
        fs::hard_link(base.join("home/.gitconfig"), &alias).unwrap();
        assert!(rec.invalidates_oids(&alias, true));
        let link = base.join("outside/link");
        std::os::unix::fs::symlink(git_dir.join("info"), &link).unwrap();
        assert!(rec.invalidates_oids(&link.join("attributes"), true));

        fs::create_dir_all(root.join("nested/.git")).unwrap();
        assert!(rec.invalidates_oids(&root.join("nested/.gitattributes"), false));
        assert!(rec.invalidates_oids(&root.join("nested/.git/config"), true));
        fs::hard_link(&ordinary, root.join("linked")).unwrap();
        assert!(rec.invalidates_oids(&ordinary, true));
        // A path that cannot be placed, and a name that cannot be read, both count.
        assert!(
            rec.invalidates_oids(Path::new("/"), true),
            "an unplaceable path counts"
        );
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked = base.join("locked");
            fs::create_dir_all(locked.join("inner")).unwrap();
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
            let unreadable = rec.invalidates_oids(&locked.join("inner/file"), true);
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            assert!(unreadable, "a name that cannot be read counts");
        }
        fs::remove_dir_all(base).unwrap();
    }

    fn empty_tracer() -> Tracer<'static> {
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
            rec: None,
            execs: None,
            t: Trace::default(),
        }
    }

    #[test]
    fn successful_accept_is_refused_but_eagain_is_not() {
        let mut tracer = empty_tracer();
        tracer.finish_accept(Some(-(libc::EAGAIN as i64)));
        assert!(tracer.t.unsound.is_empty());
        tracer.finish_accept(Some(3));
        assert_eq!(
            tracer.t.unsound,
            ["it accepted a connection whose peer a file trace cannot see; pass --allow-network to record it anyway"]
        );
    }

    #[test]
    fn an_unreadable_accept_result_is_refused() {
        let mut tracer = empty_tracer();
        tracer.finish_accept(None);
        assert_eq!(
            tracer.t.unsound,
            ["it accepted a connection whose peer could not be inspected"]
        );
    }

    #[test]
    fn vfork_consumes_the_pending_clone_marker_before_exec() {
        let mut tracer = empty_tracer();
        tracer.pending_shared_clone.insert(10);
        tracer.note_vm_fork(10, Some(11), true);
        assert!(tracer.pending_shared_clone.is_empty());
        assert!(tracer.shared_vm_tasks.contains(&10));
        assert!(tracer.shared_vm_tasks.contains(&11));
        tracer.shared_vm_tasks.remove(&11);
        assert!(!tracer.shared_vm_tasks.contains(&11));
        tracer.release_shared_task(11, false);
        assert!(!tracer.shared_vm_tasks.contains(&10));
        tracer.shared_vm_tasks.insert(10);
        tracer.note_vm_fork(10, Some(12), true);
        tracer.shared_vm_tasks.remove(&12);
        tracer.release_shared_task(12, false);
        assert!(tracer.shared_vm_tasks.contains(&10));
    }

    #[test]
    fn shared_file_tables_are_marked_for_parent_and_child() {
        let mut tracer = empty_tracer();
        tracer.pending_path_shares.insert(10, true);
        tracer.note_vm_fork(10, Some(11), false);
        assert!(tracer.shared_path_tasks.contains(&10));
        assert!(tracer.shared_path_tasks.contains(&11));
        tracer.release_shared_task(11, false);
        assert!(tracer.shared_path_tasks.contains(&11));
        tracer.release_shared_task(11, true);
        assert!(tracer.shared_path_tasks.contains(&10));
        assert!(!tracer.shared_path_tasks.contains(&11));
    }

    #[test]
    fn open_how_requires_one_thread_and_private_anonymous_mapping() {
        let private = "1000-2000 rw-p 00000000 00:00 0 [heap]\n";
        assert!(private_open_how("Threads:\t1\n", private, 0x1000, 24));
        assert!(!private_open_how("Threads:\t2\n", private, 0x1000, 24));
        assert!(!private_open_how(
            "Threads:\t1\n",
            "1000-2000 rw-s 00000000 00:00 0\n",
            0x1000,
            24
        ));
        assert!(!private_open_how(
            "Threads:\t1\n",
            "1000-2000 rw-p 00000000 00:01 42 /tmp/data\n",
            0x1000,
            24
        ));
        assert!(!private_open_how("Threads:\t1\n", private, 0x1ff0, 24));
        assert!(!private_open_how("Threads:\t1\n", private, u64::MAX, 24));
    }
    #[test]
    fn openat2_refuses_uninspectable_or_shared_arguments() {
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        let mut tracer = empty_tracer();
        tracer.openat2(tid, &[0, 0, 1, 24, 0, 0]);
        assert_eq!(
            tracer.t.unsound,
            ["it used openat2 with an unreadable open_how"]
        );
        let mut tracer = empty_tracer();
        tracer.shared_vm_tasks.insert(tid);
        tracer.openat2(tid, &[0, 0, 0, 24, 0, 0]);
        assert_eq!(
            tracer.t.unsound,
            ["it used openat2 with shared process memory"]
        );
        let mut tracer = empty_tracer();
        tracer.openat2(tid, &[0, 0, 0, 8, 0, 0]);
        assert_eq!(
            tracer.t.unsound,
            ["it used openat2 with an unsupported open_how size"]
        );
    }

    #[test]
    fn openat2_resolution_names_and_exit_fail_closed() {
        assert_eq!(
            resolve_flag_names(0x59),
            "RESOLVE_NO_XDEV|RESOLVE_BENEATH|RESOLVE_IN_ROOT|0x40"
        );
        for result in [
            None,
            Some(-(libc::EXDEV as i64)),
            Some(-(libc::EAGAIN as i64)),
            Some(-(libc::ELOOP as i64)),
        ] {
            let mut tracer = empty_tracer();
            tracer.pending_openat2.insert(
                1,
                PendingOpenat2 {
                    walk: Openat2Walk {
                        components: Vec::new(),
                        missing: None,
                        final_symlink: false,
                    },
                    exe: "fixture".to_string(),
                    create_final: false,
                },
            );
            tracer.finish_openat2(1, result);
            assert!(tracer
                .t
                .unsound
                .iter()
                .any(|reason| reason.contains("openat2 path resolution changed")));
        }
        let mut tracer = empty_tracer();
        tracer.pending_openat2.insert(
            1,
            PendingOpenat2 {
                walk: Openat2Walk {
                    components: Vec::new(),
                    missing: None,
                    final_symlink: true,
                },
                exe: "fixture".to_string(),
                create_final: false,
            },
        );
        tracer.finish_openat2(1, Some(-(libc::ELOOP as i64)));
        assert!(tracer.t.unsound.is_empty());
        tracer.pending_openat2.insert(
            1,
            PendingOpenat2 {
                walk: Openat2Walk {
                    components: Vec::new(),
                    missing: Some(PathBuf::from("/stoop-openat2-missing-component")),
                    final_symlink: false,
                },
                exe: "fixture".to_string(),
                create_final: false,
            },
        );
        tracer.finish_openat2(1, Some(3));
        assert!(!tracer.t.unsound.is_empty());
    }

    #[test]
    fn openat2_walk_refuses_links_and_detects_replacement() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("stoop-openat2-walk-{}", std::process::id()));
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/file"), "same").unwrap();
        let walk = walk_openat2(&root, Path::new("sub/file"), false).unwrap();
        assert!(openat2_walk_unchanged(&walk));
        fs::rename(root.join("sub"), root.join("other")).unwrap();
        symlink(root.join("other"), root.join("sub")).unwrap();
        assert!(!openat2_walk_unchanged(&walk));
        assert!(walk_openat2(&root, Path::new("sub/file"), false)
            .err()
            .unwrap()
            .contains("symbolic link"));
        assert!(walk_openat2(&root, Path::new("sub"), true).is_ok());
        assert!(walk_openat2(&root, Path::new("sub/"), true).is_err());
        assert!(walk_openat2(&root, Path::new("../file"), false).is_err());
        let missing = walk_openat2(&root, Path::new("missing"), false).unwrap();
        fs::write(root.join("missing"), "new").unwrap();
        assert!(!openat2_walk_unchanged(&missing));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn connect_unreadable_exit_is_refused() {
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        address.extend_from_slice(b"/stoop-test-missing.sock\0");
        let mut tracer = empty_tracer();
        tracer.check_connect(
            tid,
            &[0, address.as_ptr() as u64, address.len() as u64, 0, 0, 0],
        );
        tracer.finish_connect(tid, None);
        assert_eq!(
            tracer.t.unsound,
            ["it connected to a local service (/stoop-test-missing.sock), whose behavior a file trace cannot see; pass --allow-network to record it anyway"],
        );
    }

    #[test]
    fn connect_other_results_are_refused() {
        for result in [
            0,
            -(libc::EINPROGRESS as i64),
            -(libc::ECONNREFUSED as i64),
            -(libc::EACCES as i64),
            -(libc::ENOTDIR as i64),
            -(libc::EINTR as i64),
            -(libc::EAGAIN as i64),
        ] {
            let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
            let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
            address.extend_from_slice(b"/stoop-test-missing.sock\0");
            let mut tracer = empty_tracer();
            tracer.check_connect(
                tid,
                &[
                    u64::MAX,
                    address.as_ptr() as u64,
                    address.len() as u64,
                    0,
                    0,
                    0,
                ],
            );
            tracer.finish_connect(tid, Some(result));
            assert_eq!(
                tracer.t.unsound,
                ["it connected to a local service (/stoop-test-missing.sock), whose behavior a file trace cannot see; pass --allow-network to record it anyway"],
                "connect result {result} must be refused"
            );
        }
    }

    #[test]
    fn connect_unreadable_address_is_refused() {
        let mut tracer = empty_tracer();
        let tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        tracer.check_connect(tid, &[0, 1, 16, 0, 0, 0]);
        assert_eq!(
            tracer.t.unsound,
            ["it made a connection the tracer could not inspect; pass --allow-network to record it anyway"]
        );
    }

    #[test]
    fn connect_pending_is_keyed_by_thread() {
        let (send, recv) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            send.send(unsafe { libc::syscall(libc::SYS_gettid) as i32 })
                .unwrap();
            wait.recv().unwrap();
        });
        let other_tid = recv.recv().unwrap();
        let this_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
        let mut tracer = empty_tracer();
        let mut address = (libc::AF_UNIX as u16).to_ne_bytes().to_vec();
        address.extend_from_slice(b"/stoop-test-missing.sock\0");
        let args = [0, address.as_ptr() as u64, address.len() as u64, 0, 0, 0];
        tracer.check_connect(this_tid, &args);
        tracer.check_connect(other_tid, &args);
        assert_eq!(
            tracer.pending_connect.len(),
            2,
            "concurrent connects must retain one entry per thread"
        );
        release.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn connect_missing_path_keeps_unit_floor() {
        if !floor_test_child(
            "trace::linux::tests::connect_missing_path_keeps_unit_floor",
            "STOOP_TEST_CONNECT_UNIT_FLOOR_CHILD",
        ) {
            return;
        }
        let root = std::env::temp_dir().join(format!("stoop-connect-floor-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let ignore = Ignore::new(&[], None, &[]);
        let scope = Scope {
            root: &root,
            real_root: root.clone(),
            ignore: &ignore,
            oid_epoch: None,
            observe_reads: false,
            consumption_candidates: None,
            unit_floor: true,
        };
        let argv = [
            OsString::from("python3"),
            OsString::from("-c"),
            OsString::from(
                "import errno, socket, sys; s = socket.socket(socket.AF_UNIX); assert s.connect_ex(sys.argv[1]) == errno.ENOENT",
            ),
            root.join("missing.sock").into_os_string(),
        ];
        let trace = run(&argv, &root, false, Some(&scope), false).unwrap();
        assert_eq!(trace.status, 0);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
        assert!(trace.unit_refusals.is_empty(), "{:?}", trace.unit_refusals);
        assert!(matches!(
            trace
                .seen
                .as_ref()
                .and_then(|seen| seen.get(&root.join("missing.sock"))),
            Some(Observation {
                seen: Seen::Absent,
                ..
            })
        ));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn topology_cache_is_cleared_again_on_the_changing_process_stop() {
        let mut tracer = empty_tracer();
        tracer.topology_changed(42);
        assert_eq!(tracer.magic_epoch, 1);
        tracer.after_topology_stop(43);
        assert_eq!(tracer.magic_epoch, 1);
        tracer.after_topology_stop(42);
        assert_eq!(tracer.magic_epoch, 2);
        tracer.after_topology_stop(42);
        assert_eq!(tracer.magic_epoch, 2);
    }

    fn sample_exec() -> ExecEvent {
        ExecEvent {
            parent: None,
            requested: PathBuf::from("/bin/pytest"),
            argv: vec![OsString::from("pytest")],
            executable: PathBuf::from("/bin/sh"),
            effective_argv: vec![OsString::from("sh")],
            cwd: PathBuf::from("/"),
        }
    }

    #[test]
    fn child_stop_before_fork_preserves_its_inherited_image() {
        let mut observer = ExecObserver::new(10);
        observer.events.push(sample_exec());
        observer.tasks.insert(10, Some(0));
        assert!(observer.defer(11, Instant::now()));
        assert!(observer.register_child(10, 11));
        assert_eq!(observer.tasks.get(&11), Some(&Some(0)));
        assert!(!observer.defer(11, Instant::now()));
        assert!(!observer.deferred.contains_key(&11));
    }

    #[test]
    fn oldest_deferred_child_controls_the_deadline() {
        let mut observer = ExecObserver::new(10);
        let start = Instant::now();
        let later = start + Duration::from_millis(250);
        assert!(observer.defer(11, start));
        assert!(observer.defer(12, later));
        assert_eq!(
            observer.hold_remaining(later),
            Some(Duration::from_millis(750))
        );
        assert!(observer.register_child(10, 11));
        assert_eq!(observer.hold_remaining(later), Some(MAX_EXEC_HOLD));
        observer.exit(12);
        assert_eq!(observer.hold_remaining(later), None);
    }

    #[test]
    fn argument_reads_stop_at_nul_across_chunk_boundaries() {
        let pid = unsafe { libc::getpid() };
        let mut bytes = vec![b'x'; 257];
        bytes[256] = 0;
        let address = bytes.as_ptr() as u64;
        assert_eq!(
            read_exec_arg(pid, address, 257, &mut None).unwrap(),
            vec![b'x'; 256]
        );
        assert!(read_exec_arg(pid, address, 256, &mut None).is_none());
        bytes[4] = 0;
        assert_eq!(
            read_exec_arg(pid, address, 257, &mut None).unwrap(),
            vec![b'x'; 4]
        );
    }

    #[test]
    fn exec_event_cap_keeps_the_completed_prefix() {
        let mut observer = ExecObserver::new(10);
        observer
            .events
            .extend((1..MAX_EXEC_EVENTS).map(|_| sample_exec()));
        assert!(observer.reserve_event());
        observer.events.push(sample_exec());
        assert!(!observer.reserve_event());
        assert!(!observer.collecting);
        assert_eq!(observer.finish().unwrap().len(), MAX_EXEC_EVENTS);
    }

    #[test]
    fn live_task_cap_and_exit_cleanup_are_bounded() {
        let mut observer = ExecObserver::new(10);
        for child in 11..(10 + MAX_EXEC_TASKS as i32) {
            assert!(!observer.register_child(10, child));
            assert!(observer.collecting);
        }
        assert_eq!(observer.tasks.len(), MAX_EXEC_TASKS);
        assert!(!observer.register_child(10, 100_000));
        assert!(!observer.collecting);

        let mut observer = ExecObserver::new(10);
        for child in 11..(11 + MAX_EXEC_TASKS as i32 * 2) {
            assert!(!observer.register_child(10, child));
            observer.exit(child);
        }
        assert!(observer.collecting);
        assert_eq!(observer.tasks.len(), 1);
    }
}

// This capture is present only in fault-injection builds and is never a proof input.
#[cfg(feature = "fault-injection")]
mod coverage_tap {
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::fs::{self, File, OpenOptions};
    use std::io::{BufWriter, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use serde_json::{json, Value};

    const MAX_EVENTS: u64 = 1_000_000;

    thread_local! {
        static TAP: RefCell<Option<Tap>> = const { RefCell::new(None) };
    }

    struct Process {
        instance: u64,
        image: u64,
    }

    struct Tap {
        output: BufWriter<File>,
        events: Option<std::path::PathBuf>,
        root: i32,
        current: i32,
        syscall: i64,
        next_instance: u64,
        processes: HashMap<i32, Process>,
        tasks: HashMap<i32, i32>,
        task_syscalls: HashMap<i32, i64>,
        task_paths: HashMap<i32, Vec<u8>>,
        count: u64,
        bad: bool,
        root_exited: bool,
    }

    pub(super) struct Guard;

    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut result = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            result.push(DIGITS[(byte >> 4) as usize] as char);
            result.push(DIGITS[(byte & 15) as usize] as char);
        }
        result
    }

    fn tgid(tid: i32) -> Option<i32> {
        fs::read_to_string(format!("/proc/{tid}/status"))
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("Tgid:")?.trim().parse().ok())
    }

    impl Tap {
        fn emit(&mut self, event: Value) {
            if self.count >= MAX_EVENTS {
                self.bad = true;
                return;
            }
            self.count += 1;
            if serde_json::to_writer(&mut self.output, &event).is_err()
                || self.output.write_all(b"\n").is_err()
            {
                self.bad = true;
            }
        }

        fn task(&mut self, tid: i32) -> Option<(i32, u64, u64)> {
            if !self.tasks.contains_key(&tid) && self.tasks.len() >= 16_384 {
                self.bad = true;
                return None;
            }
            let pid = match self.tasks.get(&tid).copied().or_else(|| tgid(tid)) {
                Some(pid) => pid,
                None => {
                    self.bad = true;
                    return None;
                }
            };
            self.tasks.insert(tid, pid);
            let process = self.processes.entry(pid).or_insert_with(|| {
                self.next_instance += 1;
                Process {
                    instance: self.next_instance,
                    image: 0,
                }
            });
            Some((pid, process.instance, process.image))
        }

        fn finish(&mut self) {
            let complete = !self.bad
                && self.root_exited
                && self.tasks.is_empty()
                && self.output.flush().is_ok();
            let end = json!({
                "t": "end",
                "complete": complete,
                "events": self.count,
                "root_exited": self.root_exited,
                "remaining_tasks": self.tasks.len()
            });
            let _ = serde_json::to_writer(&mut self.output, &end);
            let _ = self.output.write_all(b"\n");
            let _ = self.output.flush();
        }
    }

    pub(super) fn start(root: i32, events: Option<&Path>) -> Guard {
        if let Some(path) = std::env::var_os("STOOP_TEST_TRACE_TAP") {
            if let Ok(output) = OpenOptions::new().write(true).create_new(true).open(path) {
                let mut tap = Tap {
                    output: BufWriter::new(output),
                    events: events.map(Path::to_path_buf),
                    root,
                    current: root,
                    syscall: -1,
                    next_instance: 1,
                    processes: HashMap::from([(
                        root,
                        Process {
                            instance: 1,
                            image: 0,
                        },
                    )]),
                    tasks: HashMap::from([(root, root)]),
                    task_syscalls: HashMap::new(),
                    task_paths: HashMap::new(),
                    count: 0,
                    bad: false,
                    root_exited: false,
                };
                tap.emit(json!({
                    "t": "start", "schema": 1, "pid": root, "instance": 1,
                    "events_hex": events.map(|path| hex(path.as_os_str().as_bytes()))
                }));
                TAP.with(|slot| *slot.borrow_mut() = Some(tap));
            }
        }
        Guard
    }

    pub(super) fn requested() -> bool {
        std::env::var_os("STOOP_TEST_TRACE_TAP").is_some()
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            TAP.with(|slot| {
                if let Some(mut tap) = slot.borrow_mut().take() {
                    tap.finish();
                }
            });
        }
    }

    fn with_tap(f: impl FnOnce(&mut Tap)) {
        TAP.with(|slot| {
            if let Some(tap) = slot.borrow_mut().as_mut() {
                f(tap);
            }
        });
    }

    pub(super) fn current(tid: i32) {
        with_tap(|tap| {
            tap.current = tid;
            tap.syscall = tap.task_syscalls.get(&tid).copied().unwrap_or(-1);
        });
    }

    pub(super) fn syscall(tid: i32, nr: i64) {
        with_tap(|tap| {
            tap.current = tid;
            tap.syscall = nr;
            tap.task_syscalls.insert(tid, nr);
            tap.task_paths.remove(&tid);
        });
    }

    pub(super) fn lexical(tid: i32, raw: &[u8]) {
        with_tap(|tap| {
            tap.task_paths.insert(tid, raw.to_vec());
        });
    }

    pub(super) fn fork(parent_tid: i32, child: Option<i32>) {
        with_tap(|tap| {
            let Some(child_tid) = child else {
                tap.bad = true;
                return;
            };
            let Some((parent_pid, parent_instance, parent_image)) = tap.task(parent_tid) else {
                return;
            };
            let Some((pid, instance, image)) = tap.task(child_tid) else {
                return;
            };
            tap.emit(json!({
                "t": "fork", "tid": parent_tid, "pid": parent_pid,
                "instance": parent_instance, "image": parent_image,
                "child_tid": child_tid, "child_pid": pid, "child_instance": instance,
                "child_image": image, "thread": pid == parent_pid
            }));
        });
    }

    pub(super) fn exec(tid: i32, former: Option<i32>) {
        with_tap(|tap| {
            let Some(former) = former else {
                tap.bad = true;
                return;
            };
            let Some((pid, instance, _)) = tap.task(tid) else {
                return;
            };
            let Some(image_path) = fs::read_link(format!("/proc/{tid}/exe")).ok() else {
                tap.bad = true;
                return;
            };
            if former != tid {
                tap.tasks.remove(&former);
            }
            let process = tap
                .processes
                .get_mut(&pid)
                .expect("task registered process");
            process.image += 1;
            let image = process.image;
            tap.emit(json!({
                "t": "exec", "tid": tid, "former_tid": former, "pid": pid,
                "instance": instance, "image": image,
                "path_hex": hex(image_path.as_os_str().as_bytes())
            }));
        });
    }

    pub(super) fn exit(tid: i32) {
        with_tap(|tap| {
            let Some((pid, instance, image)) = tap.task(tid) else {
                return;
            };
            tap.emit(
                json!({"t": "exit", "tid": tid, "pid": pid, "instance": instance, "image": image}),
            );
            tap.tasks.remove(&tid);
            tap.task_syscalls.remove(&tid);
            tap.task_paths.remove(&tid);
            if tid == tap.root {
                tap.root_exited = true;
            }
            if !tap.tasks.values().any(|other| *other == pid) {
                tap.processes.remove(&pid);
            }
        });
    }

    pub(super) fn stream_open(tid: i32, path: &Path) {
        with_tap(|tap| {
            let Some((pid, instance, image)) = tap.task(tid) else {
                return;
            };
            tap.emit(json!({
                "t": "stream_open", "tid": tid, "pid": pid, "instance": instance,
                "image": image, "path_hex": hex(path.as_os_str().as_bytes())
            }));
        });
    }

    pub(super) fn stream_write(tid: i32, fd: i32) {
        with_tap(|tap| {
            let Some(events) = tap.events.as_deref() else {
                return;
            };
            let Ok(path) = fs::read_link(format!("/proc/{tid}/fd/{fd}")) else {
                return;
            };
            if !path.starts_with(events) || path.extension().is_none_or(|ext| ext != "ndjson") {
                return;
            }
            let Some((pid, instance, image)) = tap.task(tid) else {
                return;
            };
            tap.emit(json!({
                "t": "stream_write", "tid": tid, "pid": pid, "instance": instance,
                "image": image, "path_hex": hex(path.as_os_str().as_bytes())
            }));
        });
    }

    pub(super) fn observation(
        path: &Path,
        read: bool,
        listed: bool,
        content: bool,
        policy: Option<(&crate::ignore::Ignore, &Path)>,
    ) {
        if !read && !listed {
            return;
        }
        with_tap(|tap| {
            let tid = tap.current;
            let Some((pid, instance, image)) = tap.task(tid) else {
                return;
            };
            let op = if listed {
                "list"
            } else if matches!(tap.syscall, libc::SYS_execve | libc::SYS_execveat) {
                "exec"
            } else if content {
                "open"
            } else {
                "lookup"
            };
            let ignored = policy
                .map(|(ignore, root)| ignore.is_ignored(&crate::pathutil::to_key(root, path)));
            let lexical = tap.task_paths.get(&tid).map(|path| hex(path));
            tap.emit(json!({
                "t": "read", "tid": tid, "pid": pid, "instance": instance,
                "image": image, "op": op, "path_hex": hex(path.as_os_str().as_bytes()),
                "lexical_hex": lexical, "ignored": ignored
            }));
        });
    }

    pub(super) fn outcome(tid: i32, source: &'static str, result: Option<i64>) {
        with_tap(|tap| {
            let Some((pid, instance, image)) = tap.task(tid) else {
                return;
            };
            let lexical = tap.task_paths.get(&tid).map(|path| hex(path));
            tap.emit(json!({
                "t": "outcome", "tid": tid, "pid": pid, "instance": instance, "image": image,
                "source": source, "syscall": tap.syscall, "lexical_hex": lexical,
                "success": result.map(|value| value >= 0),
                "errno": result.and_then(|value| if value < 0 { value.checked_neg() } else { None })
            }));
        });
    }

    pub(super) fn fault(reason: &'static str) {
        with_tap(|tap| {
            tap.bad = true;
            tap.emit(json!({"t": "fault", "reason": reason}));
        });
    }

    fn capture_loss(reason: &str) -> bool {
        [
            "could not read a path",
            "could not resolve a relative path",
            "could not resolve a process path alias",
            "too many links while resolving a path",
            "it executed an unkeyable file descriptor",
            "it accessed an unkeyable descriptor alias",
            "it accessed a deleted directory through a file descriptor",
            "could not resolve a shebang interpreter",
            "could not resolve an ELF interpreter",
            "could not inspect an ELF interpreter",
            "it opened a file by handle",
            "it attempted to create an untraced child",
            "it attempted to change namespaces",
            "it attempted to change its filesystem root",
            "it attempted to change mount topology",
            "it traced another process",
            "it wrote another process's memory",
            "it opened a process memory file for writing",
            "it opened /dev/userfaultfd",
            "it used a userfaultfd ioctl",
            "a seccomp notification listener could not be inspected",
            "it installed a seccomp notification listener",
            "it used openat2",
            "openat2 path resolution",
            "could not inspect the syscall",
            "tracer wait ",
        ]
        .iter()
        .any(|prefix| reason.starts_with(prefix))
            || reason.contains("foreign syscall ABI")
    }

    pub(super) fn tracer_flag(reason: &str) {
        if capture_loss(reason) {
            fault("tracer could not capture or attribute an observation");
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn capture_loss_flags_reject() {
            for reason in [
                "it attempted to create an untraced child",
                "it opened a file by handle, which the tracer cannot follow",
                "too many links while resolving a path",
                "it executed an unkeyable file descriptor",
                "it accessed an unkeyable descriptor alias",
                "it accessed a deleted directory through a file descriptor",
                "could not resolve a shebang interpreter",
                "could not resolve an ELF interpreter",
                "could not inspect an ELF interpreter",
                "could not inspect the syscall ABI and arguments",
                "a seccomp notification listener could not be inspected",
                "it installed a seccomp notification listener, which can run system calls the tracer never sees",
                "it ran code under a foreign syscall ABI",
            ] {
                assert!(super::capture_loss(reason), "{reason}");
            }
            assert!(!super::capture_loss(
                "it wrote a GitHub Actions file command"
            ));
        }
    }
}

//! The DTrace program for macOS, generated from tables, and the classification of every system
//! call the program does not report one by one.
//!
//! Three kinds of call exist. A *modelled* call is reported with its arguments (a path, a
//! descriptor) and the observer applies it. A *benign* call cannot change or reveal a file the
//! command depends on, so it needs no report. Any other call that runs inside the traced tree is
//! counted by an aggregation, and the observer refuses to claim a proof when it sees one: an
//! unknown call may have read or written something the tracer never saw.

use std::collections::BTreeSet;
use std::fmt::Write;

/// Size of one file action inside a `posix_spawn` file-actions block, measured on arm64 and
/// x86-64 hosted runners (a block of four actions is 8 + 4 * 1040 bytes).
pub(super) const ACTION_SIZE: usize = 1040;
/// File actions of one spawn the script reports. A spawn with more is unsound.
pub(super) const MAX_ACTIONS: usize = 8;

/// A path argument of a call.
struct Arg {
    path: u8,
    dirfd: Option<u8>,
    op: &'static str,
    flags: Option<u8>,
}

/// When the tracer reads a call's path.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ReadAt {
    /// Before a call that writes user memory or can change a file holding the path.
    Entry,
    /// Before an open with O_TRUNC, otherwise after it.
    EntryIfTruncating,
    /// After the call, once the kernel has read the path.
    Return,
}

struct PathCall {
    names: &'static [&'static str],
    args: &'static [Arg],
    read_at: ReadAt,
}

const fn rd(path: u8, op: &'static str) -> Arg {
    Arg {
        path,
        dirfd: None,
        op,
        flags: None,
    }
}

const fn rd_at(dirfd: u8, path: u8, op: &'static str) -> Arg {
    Arg {
        path,
        dirfd: Some(dirfd),
        op,
        flags: None,
    }
}

/// Calls that open a file. Their return value is a descriptor the observer follows.
static OPEN_CALLS: &[PathCall] = &[
    PathCall {
        names: &["open", "open_nocancel"],
        args: &[Arg {
            path: 0,
            dirfd: None,
            op: "open",
            flags: Some(1),
        }],
        read_at: ReadAt::EntryIfTruncating,
    },
    PathCall {
        names: &["openat", "openat_nocancel"],
        args: &[Arg {
            path: 1,
            dirfd: Some(0),
            op: "openat",
            flags: Some(2),
        }],
        read_at: ReadAt::EntryIfTruncating,
    },
];

/// Calls that name one path, and calls that name two.
static PATH_CALLS: &[PathCall] = &[
    PathCall {
        names: &["stat", "stat64"],
        args: &[rd(0, "stat")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["lstat", "lstat64"],
        args: &[rd(0, "lstat")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["access"],
        args: &[rd(0, "access")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["readlink"],
        args: &[rd(0, "readlink")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["getattrlist"],
        args: &[rd(0, "getattrlist")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["listxattr", "getxattr", "statfs", "statfs64"],
        args: &[rd(0, "rd")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["pathconf"],
        args: &[rd(0, "rd")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["fstatat", "fstatat64"],
        args: &[rd_at(0, 1, "stat")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["faccessat"],
        args: &[rd_at(0, 1, "access")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["readlinkat"],
        args: &[rd_at(0, 1, "readlink")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["mkdir"],
        args: &[rd(0, "mkdir")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["rmdir"],
        args: &[rd(0, "rmdir")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["unlink"],
        args: &[rd(0, "unlink")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["chmod", "chown", "utimes"],
        args: &[rd(0, "wr")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["chflags", "truncate", "setxattr", "setattrlist"],
        args: &[rd(0, "wr")],
        read_at: ReadAt::Entry,
    },
    PathCall {
        names: &["mkdirat"],
        args: &[rd_at(0, 1, "mkdir")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["unlinkat"],
        args: &[rd_at(0, 1, "unlink")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["fchmodat"],
        args: &[rd_at(0, 1, "wr")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["symlink"],
        args: &[rd(1, "wr")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["symlinkat"],
        args: &[rd_at(1, 2, "wr")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["rename"],
        args: &[rd(0, "renamefrom"), rd(1, "renameto")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["renameat", "renameatx_np"],
        args: &[rd_at(0, 1, "renamefrom"), rd_at(2, 3, "renameto")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["link"],
        args: &[rd(0, "rd"), rd(1, "wr")],
        read_at: ReadAt::Return,
    },
    PathCall {
        names: &["linkat"],
        args: &[
            Arg {
                path: 1,
                dirfd: Some(0),
                op: "rd",
                flags: Some(4),
            },
            rd_at(2, 3, "wr"),
        ],
        read_at: ReadAt::Return,
    },
];

/// Calls that list a directory through a descriptor.
const LIST_CALLS: &[&str] = &[
    "getdirentries64",
    "getdirentries",
    "getdirentriesattr",
    "getattrlistbulk",
];

/// Calls that change a file through a descriptor the command already holds.
const FD_WRITE_CALLS: &[&str] = &[
    "ftruncate",
    "fchmod",
    "fchmod_extended",
    "fchown",
    "fchflags",
    "futimes",
    "fsetxattr",
    "fremovexattr",
    "fsetattrlist",
];

/// Data writes need individual records only when protecting runtime hook scratch.
const SHIM_WRITE_CALLS: &[&str] = &[
    "write",
    "write_nocancel",
    "writev",
    "writev_nocancel",
    "pwrite",
    "pwrite_nocancel",
    "pwritev",
    "pwritev_nocancel",
];

/// A shared mapping can later become writable without another file write syscall.
const SHIM_MAP_CALLS: &[&str] = &["mmap"];

/// Calls that make descriptors close, or copy one.
const CLOSE_CALLS: &[&str] = &["close", "close_nocancel"];
const DUP_CALLS: &[&str] = &["dup", "dup2", "fcntl", "fcntl_nocancel"];

/// Calls reported by their own clauses, with their own meaning.
const OTHER_MODELLED: &[&str] = &[
    "chdir",
    "fchdir",
    "__pthread_chdir",
    "__pthread_fchdir",
    "posix_spawn",
    "execve",
    "connect",
    "connect_nocancel",
    "shm_open",
];

/// Calls that reach other hosts or local services. A run that makes one is not recorded unless
/// the network is allowed.
const NETWORK_CALLS: &[&str] = &[
    "connect",
    "connect_nocancel",
    "connectx",
    "disconnectx",
    "sendto",
    "sendto_nocancel",
    "sendmsg",
    "sendmsg_nocancel",
    "sendmsg_x",
    "bind",
    "accept",
    "accept_nocancel",
    "listen",
    "socket_delegate",
    "peeloff",
];

/// Calls that cannot change or reveal a file the command depends on, or whose file is already
/// reported through the call that opened it. Every name here was weighed against that test.
const BENIGN: &[&str] = &[
    // Memory and the process image.
    "mmap",
    "munmap",
    "mprotect",
    "madvise",
    "mincore",
    "minherit",
    "msync",
    "msync_nocancel",
    "mlock",
    "munlock",
    "mlockall",
    "munlockall",
    "vm_pressure_monitor",
    "shared_region_check_np",
    "shared_region_map_and_slide_2_np",
    "map_with_linking_np",
    "crossarch_trap",
    "csops",
    "csops_audittoken",
    "csrctl",
    "__mac_syscall",
    "proc_info",
    "proc_info_extended_id",
    "proc_uuid_policy",
    "proc_rlimit_control",
    "proc_trace_log",
    "process_policy",
    "iopolicysys",
    "memorystatus_control",
    "memorystatus_get_level",
    "memorystatus_available_memory",
    "persona",
    "coalition",
    "coalition_info",
    "coalition_ledger",
    "coalition_policy_get",
    "coalition_policy_set",
    "work_interval_ctl",
    "ledger",
    "system_override",
    "task_read_for_pid",
    "task_inspect_for_pid",
    "kas_info",
    "kdebug_trace",
    "kdebug_trace64",
    "kdebug_trace_string",
    "kdebug_typefilter",
    "telemetry",
    "log_data",
    "os_fault_with_payload",
    "oslog_coproc",
    "oslog_coproc_reg",
    "record_system_event",
    "microstackshot",
    "grab_pgo_data",
    "objc_bp_assist_cfg_np",
    "debug_syscall_reject",
    "debug_syscall_reject_config",
    "abort_with_payload",
    "terminate_with_payload",
    // Identity, limits, time.
    "getpid",
    "getppid",
    "getpgrp",
    "getpgid",
    "getsid",
    "gettid",
    "getuid",
    "geteuid",
    "getgid",
    "getegid",
    "getgroups",
    "getlogin",
    "getauid",
    "getaudit_addr",
    "issetugid",
    "getrlimit",
    "setrlimit",
    "getrusage",
    "getpriority",
    "setpriority",
    "setpgid",
    "setsid",
    "umask",
    "umask_extended",
    "gettimeofday",
    "getitimer",
    "setitimer",
    "thread_selfid",
    "thread_selfcounts",
    "thread_selfusage",
    "gethostuuid",
    "getentropy",
    "sysctl",
    "sysctlbyname",
    "audit_session_self",
    "audit_session_port",
    // Signals, threads and synchronization.
    "sigaction",
    "sigprocmask",
    "__pthread_sigmask",
    "sigaltstack",
    "sigsuspend",
    "sigsuspend_nocancel",
    "sigpending",
    "sigreturn",
    "__sigwait",
    "__sigwait_nocancel",
    "kill",
    "__pthread_kill",
    "__pthread_canceled",
    "__pthread_markcancel",
    "__disable_threadsignal",
    "bsdthread_create",
    "bsdthread_register",
    "bsdthread_terminate",
    "bsdthread_ctl",
    "workq_open",
    "workq_kernreturn",
    "psynch_mutexwait",
    "psynch_mutexdrop",
    "psynch_cvwait",
    "psynch_cvsignal",
    "psynch_cvbroad",
    "psynch_cvclrprepost",
    "psynch_rw_rdlock",
    "psynch_rw_wrlock",
    "psynch_rw_unlock",
    "psynch_rw_unlock2",
    "psynch_rw_downgrade",
    "psynch_rw_upgrade",
    "psynch_rw_longrdlock",
    "psynch_rw_yieldwrlock",
    "__semwait_signal",
    "__semwait_signal_nocancel",
    "ulock_wait",
    "ulock_wait2",
    "ulock_wake",
    "mach_eventlink_signal",
    "mach_eventlink_signal_wait_until",
    "mach_eventlink_wait_until",
    "__mach_bridge_remote_time",
    // Waiting and polling.
    "kqueue",
    "kevent",
    "kevent64",
    "kevent_qos",
    "kevent_id",
    "kqueue_workloop_ctl",
    "poll",
    "poll_nocancel",
    "select",
    "select_nocancel",
    "pselect",
    "pselect_nocancel",
    // Processes.
    "fork",
    "exit",
    "wait4",
    "wait4_nocancel",
    "waitid",
    "waitid_nocancel",
    // Descriptors already opened, and anonymous kernel objects.
    "read",
    "read_nocancel",
    "readv",
    "readv_nocancel",
    "pread",
    "pread_nocancel",
    "preadv",
    "preadv_nocancel",
    "write",
    "write_nocancel",
    "writev",
    "writev_nocancel",
    "pwrite",
    "pwrite_nocancel",
    "pwritev",
    "pwritev_nocancel",
    "lseek",
    "fstat",
    "fstat64",
    "fstat_extended",
    "fstat64_extended",
    "fstatfs",
    "fstatfs64",
    "fsync",
    "fsync_nocancel",
    "fdatasync",
    "fpathconf",
    "fgetattrlist",
    "flistxattr",
    "fgetxattr",
    "freadlink",
    "flock",
    "ioctl",
    "getdtablesize",
    "pipe",
    "socketpair",
    "shm_unlink",
    "sem_open",
    "sem_close",
    "sem_unlink",
    "sem_post",
    "sem_wait",
    "sem_wait_nocancel",
    "sem_trywait",
    "getsockname",
    "getpeername",
    "getsockopt",
    "setsockopt",
    "shutdown",
    "recvfrom",
    "recvfrom_nocancel",
    "recvmsg",
    "recvmsg_nocancel",
    "recvmsg_x",
    "socket",
    // Names, not contents: the path a file already seen has, and the mount table.
    "fsgetpath",
    "fsgetpath_ext",
    "getfsstat",
    "getfsstat64",
];

/// How the observer treats a system call name from the census.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Class {
    /// Reported by its own record, or cannot matter.
    Known,
    /// Reaches the network or a local service.
    Network,
    /// Anything else.
    Unmodelled,
}

/// Calls that return values a proof cannot compare later: per-entry attributes of a directory
/// listing and extended attribute contents. A run that makes one is not recorded.
const REFUSED: &[&str] = &[
    "getattrlistbulk",
    "getdirentriesattr",
    "getxattr",
    "fgetxattr",
    "listxattr",
    "flistxattr",
];

pub(super) fn classify(name: &str) -> Class {
    if REFUSED.contains(&name) {
        return Class::Unmodelled;
    }
    if NETWORK_CALLS.contains(&name) && !OTHER_MODELLED.contains(&name) {
        return Class::Network;
    }
    if name == "connect" || name == "connect_nocancel" {
        return Class::Network;
    }
    if BENIGN.contains(&name)
        || LIST_CALLS.contains(&name)
        || FD_WRITE_CALLS.contains(&name)
        || CLOSE_CALLS.contains(&name)
        || DUP_CALLS.contains(&name)
        || OTHER_MODELLED.contains(&name)
        || OPEN_CALLS.iter().any(|call| call.names.contains(&name))
        || PATH_CALLS.iter().any(|call| call.names.contains(&name))
    {
        return Class::Known;
    }
    Class::Unmodelled
}

/// The system calls this host's DTrace can probe, parsed from `dtrace -l -P syscall`.
pub(super) fn parse_available(listing: &str) -> BTreeSet<String> {
    listing
        .lines()
        .skip(1)
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [.., provider, function, name] = fields.as_slice() else {
                return None;
            };
            let _ = provider;
            (*name == "entry" && !function.is_empty()).then(|| (*function).to_owned())
        })
        .collect()
}

fn probes(names: &[&str], available: &BTreeSet<String>, when: &str) -> Option<String> {
    let found: Vec<String> = names
        .iter()
        .filter(|name| available.contains(**name))
        .map(|name| format!("syscall::{name}:{when}"))
        .collect();
    (!found.is_empty()).then(|| found.join(",\n"))
}

/// System calls whose effects a shim recording must observe. Each is a call a host can make under
/// its own name, so each needs its own probe: a probe for one name cannot show another.
const REQUIRED_NAMES: &[&str] = &[
    "open",
    "open_nocancel",
    "openat",
    "openat_nocancel",
    "mkdir",
    "mkdirat",
    "unlink",
    "unlinkat",
    "rmdir",
    "rename",
    "renameat",
    "renameatx_np",
    "link",
    "linkat",
    "symlink",
    "symlinkat",
    "truncate",
    "chmod",
    "chown",
    "chflags",
    "utimes",
    "setxattr",
    "setattrlist",
    "fchmodat",
    "chdir",
    "fchdir",
    "__pthread_chdir",
    "__pthread_fchdir",
    "posix_spawn",
    "shm_open",
];

/// The first required system call that the host's DTrace has no probe for.
pub(super) fn missing_name(available: &BTreeSet<String>) -> Option<&'static str> {
    REQUIRED_NAMES
        .iter()
        .chain(FD_WRITE_CALLS)
        .chain(SHIM_WRITE_CALLS)
        .chain(SHIM_MAP_CALLS)
        .chain(CLOSE_CALLS)
        .chain(DUP_CALLS)
        .copied()
        .find(|name| !available.contains(*name))
}

const TIME: &str = "\tthis->s = timestamp / 1000000000;\n\tthis->n = timestamp % 1000000000;\n";

/// One EV line for a path argument. At entry the call's own arguments give its descriptor and
/// flags. At return they are the values the entry clause saved in `self->ed*` and `self->efl`.
fn ev_line(arg: &Arg, slot: usize, path_var: &str, at_entry: bool) -> String {
    let dirfd_field = if arg.dirfd.is_some() { "%d" } else { "-" };
    let value_field = if arg.flags.is_some() { "%d" } else { "-" };
    let suffix = if slot == 0 { "" } else { ":2" };
    let mut args = String::from("self->ets, pid, probefunc");
    if let Some(n) = arg.dirfd {
        if at_entry {
            let _ = write!(args, ", (int)arg{n}");
        } else {
            let _ = write!(args, ", self->ed{slot}");
        }
    }
    if let Some(flags) = arg.flags {
        if at_entry {
            let _ = write!(args, ", (int)arg{flags}");
        } else {
            args.push_str(", self->efl");
        }
    }
    let _ = write!(args, ", strlen({path_var}), {path_var}");
    format!(
        "\tprintf(\"EV\\t%d\\t%d\\t%s{suffix}\\t{dirfd_field}\\t{value_field}\\t%d\\t%s\\n\", {args});\n"
    )
}

/// The operation a call's argument slot stands for. The program prints the call's own name, so
/// that calls of one shape share one clause and the program stays small.
pub(super) fn op_of(name: &str, slot: usize) -> Option<&'static str> {
    OPEN_CALLS
        .iter()
        .chain(PATH_CALLS)
        .find(|call| call.names.contains(&name))
        .and_then(|call| call.args.get(slot))
        .map(|arg| arg.op)
}

fn shape(args: &[Arg]) -> String {
    args.iter()
        .map(|arg| format!("{}.{:?}.{:?}", arg.path, arg.dirfd, arg.flags))
        .collect::<Vec<_>>()
        .join("/")
}

/// Read paths before calls that can change their own path memory.
fn read_at_entry(
    names: &[&str],
    args: &[Arg],
    available: &BTreeSet<String>,
    truncating: bool,
) -> Option<String> {
    let header = probes(names, available, "entry")?;
    let mut predicate = String::from("tree[pid]");
    for arg in args {
        let _ = write!(predicate, " && arg{} != 0", arg.path);
    }
    if truncating {
        let flags = args.iter().find_map(|arg| arg.flags).expect("open flags");
        let _ = write!(predicate, " && (arg{flags} & {:#x}) != 0", super::O_TRUNC);
    }
    let mut out = format!("{header}\n/{predicate}/\n{{\n");
    if !truncating {
        out.push_str("\tself->ets = timestamp;\n");
    }
    for (index, arg) in args.iter().enumerate() {
        let _ = writeln!(out, "\tthis->p{index} = copyinstr(arg{});", arg.path);
    }
    for (index, arg) in args.iter().enumerate() {
        out.push_str(&ev_line(arg, index, &format!("this->p{index}"), true));
    }
    out.push_str("}\n\n");
    Some(out)
}

/// Thread-local values saved at entry for a path read at return.
fn saved(args: &[Arg]) -> Vec<(String, String)> {
    let mut saves = vec![(String::from("ets"), String::from("timestamp"))];
    for (slot, arg) in args.iter().enumerate() {
        saves.push((format!("ep{slot}"), format!("arg{}", arg.path)));
        if let Some(dirfd) = arg.dirfd {
            saves.push((format!("ed{slot}"), format!("(int)arg{dirfd}")));
        }
    }
    if let Some(flags) = args.iter().find_map(|arg| arg.flags) {
        saves.push((String::from("efl"), format!("(int)arg{flags}")));
    }
    saves
}

/// Save pointers and integers for the return clause without reading user memory.
fn save_clause(names: &[&str], args: &[Arg], available: &BTreeSet<String>) -> Option<String> {
    let header = probes(names, available, "entry")?;
    let mut predicate = String::from("tree[pid]");
    for arg in args {
        let _ = write!(predicate, " && arg{} != 0", arg.path);
    }
    let saves = saved(args)
        .into_iter()
        .map(|(name, value)| format!("self->{name} = {value}"))
        .collect::<Vec<_>>()
        .join(", ");
    Some(format!("{header}\n/{predicate}/\n{{\n\t{saves};\n}}\n\n"))
}

/// Read each saved path and print its EV line. Cleanup is a separate, non-faulting clause.
fn read_at_return(
    names: &[&str],
    args: &[Arg],
    available: &BTreeSet<String>,
    condition: &str,
) -> Option<String> {
    let header = probes(names, available, "return")?;
    let mut out = format!("{header}\n/self->ets != 0{condition}/\n{{\n");
    for slot in 0..args.len() {
        let _ = writeln!(out, "\tthis->p{slot} = copyinstr(self->ep{slot});");
    }
    for (slot, arg) in args.iter().enumerate() {
        out.push_str(&ev_line(arg, slot, &format!("this->p{slot}"), false));
    }
    out.push_str("}\n\n");
    Some(out)
}

/// Clear saved values even when the preceding path read faults.
fn clear_at_return(
    names: &[&str],
    args: &[Arg],
    read_at: ReadAt,
    available: &BTreeSet<String>,
) -> Option<String> {
    let header = probes(names, available, "return")?;
    let mut out = format!("{header}\n/self->ets != 0/\n{{\n\tself->ets = 0;\n");
    if read_at != ReadAt::Entry {
        for (name, _) in saved(args).into_iter().skip(1) {
            let _ = writeln!(out, "\tself->{name} = 0;");
        }
    }
    out.push_str("}\n\n");
    Some(out)
}

/// Calls with the same read time and argument shape share clauses.
type CallGroup = (ReadAt, Vec<&'static str>, &'static [Arg]);

fn call_groups() -> std::collections::BTreeMap<String, CallGroup> {
    let mut groups = std::collections::BTreeMap::new();
    for call in OPEN_CALLS.iter().chain(PATH_CALLS) {
        let key = format!("{:?}:{}", call.read_at, shape(call.args));
        let group = groups
            .entry(key)
            .or_insert_with(|| (call.read_at, Vec::new(), call.args));
        group.1.extend(call.names.iter().copied());
    }
    groups
}

/// At return, report FAIL and RET before reading paths, then clear all saved state separately.
fn return_clauses(available: &BTreeSet<String>) -> String {
    let mut path = Vec::new();
    for call in PATH_CALLS {
        path.extend(call.names.iter().copied());
    }
    let opens: Vec<&str> = OPEN_CALLS
        .iter()
        .flat_map(|call| call.names.iter().copied())
        .collect();
    let fail =
        "\tprintf(\"FAIL\\t%d\\t%d\\t%d\\t%d\\n\", timestamp, pid, (int)errno, self->ets);\n";
    let mut out = String::new();
    for names in [&path, &opens] {
        if let Some(header) = probes(names, available, "return") {
            let _ = write!(
                out,
                "{header}\n/self->ets != 0 && (int)arg0 == -1/\n{{\n{fail}}}\n\n"
            );
        }
    }
    if let Some(header) = probes(&opens, available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->ets != 0 && (int)arg0 != -1/\n{{\n\tprintf(\"RET\\t%d\\t%d\\t%d\\t%d\\n\", timestamp, pid, self->ets, (int)arg0);\n}}\n\n"
        );
    }
    for (read_at, names, args) in call_groups().values() {
        let condition = match read_at {
            ReadAt::Entry => continue,
            ReadAt::EntryIfTruncating => format!(" && (self->efl & {:#x}) == 0", super::O_TRUNC),
            ReadAt::Return => String::new(),
        };
        if let Some(clause) = read_at_return(names, args, available, &condition) {
            out.push_str(&clause);
        }
    }
    for (read_at, names, args) in call_groups().values() {
        if let Some(clause) = clear_at_return(names, args, *read_at, available) {
            out.push_str(&clause);
        }
    }
    out
}

fn pid_line(kind: &str, extra_fmt: &str, extra_args: &str) -> String {
    let tail = if extra_fmt.is_empty() {
        String::new()
    } else {
        format!("\\t{extra_fmt}")
    };
    let args = if extra_args.is_empty() {
        String::new()
    } else {
        format!(", {extra_args}")
    };
    format!(
        "\tprintf(\"{kind}\\t%u.%u\\t%d{tail}\\n\", (unsigned int)this->s, (unsigned int)this->n, pid{args});\n"
    )
}

fn simple_clause(names: &[&str], available: &BTreeSet<String>, body: &str) -> String {
    match probes(names, available, "entry") {
        Some(header) => format!("{header}\n/tree[pid]/\n{{\n{TIME}{body}}}\n\n"),
        None => String::new(),
    }
}

/// The posix_spawn clauses. They come first in the program: the process-creation clauses read
/// `self->spawning`, and the D compiler rejects a read of a thread-local variable that precedes
/// its first assignment in the program text.
fn spawn_clauses() -> String {
    let mut out = String::new();
    out.push_str(
        "syscall::posix_spawn:entry\n/tree[pid]/\n{\n\tself->spawning = 1, self->sts = timestamp;\n\tself->fas = 0;\n\tself->fa = (uint64_t)0;\n\tself->fcount = 0;\n\tself->fother = (uint64_t)0;\n\tself->aflags = 0;\n\tself->aptr = (uint64_t)0;\n}\n\n",
    );
    out.push_str(
        "syscall::posix_spawn:entry\n/tree[pid] && arg2 != 0/\n{\n\tthis->d = (uint64_t *)copyin(arg2, 128);\n\tself->fas = this->d[2];\n\tself->fa = this->d[3];\n\tself->fother = this->d[4] | this->d[6] | this->d[8] | this->d[10] | this->d[12] | this->d[14];\n\tself->aptr = this->d[1];\n}\n\n",
    );
    out.push_str(
        "syscall::posix_spawn:entry\n/tree[pid] && self->aptr != 0/\n{\n\tself->aflags = *(short *)copyin(self->aptr, 2);\n}\n\n",
    );
    out.push_str(
        "syscall::posix_spawn:entry\n/tree[pid] && self->fas != 0/\n{\n\tself->fcount = *(int *)copyin(self->fa + 4, 4);\n}\n\n",
    );
    // The header is stamped with the entry time of the spawn.
    let _ = write!(
        out,
        "syscall::posix_spawn:entry\n/tree[pid]/\n{{\n\tthis->s = self->sts / 1000000000;\n\tthis->n = self->sts % 1000000000;\n\tprintf(\"SFAH\\t%u.%u\\t%d\\t%d\\t%d\\t%d\\t%d\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, tid, (int)self->fas, (int)self->fcount, (self->fother != 0), (int)self->aflags);\n}}\n\n"
    );
    // The actions are read at proc:::create. By then the kernel has copied the whole block, so
    // every page the reads touch is mapped.
    for index in 0..MAX_ACTIONS {
        let _ = write!(
            out,
            "proc:::create\n/tree[pid] && arg0 != 0 && self->spawning && self->fas != 0 && self->fcount > {index} && self->fcount <= {MAX_ACTIONS}/\n{{\n\tthis->a = (char *)copyin(self->fa + 8 + {index} * {ACTION_SIZE}, {ACTION_SIZE});\n\tthis->t = *(int *)this->a;\n\tthis->pp = (this->t == 0 || this->t == 5) ? stringof(this->a + (this->t == 0 ? 14 : 8)) : \"\";\n\tthis->s = (self->sts + 1) / 1000000000;\n\tthis->n = (self->sts + 1) % 1000000000;\n\tprintf(\"SFA\\t%u.%u\\t%d\\t%d\\t{index}\\t%d\\t%d\\t%d\\t%d\\t%s\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, tid, this->t, *(int *)(this->a + 4), *(int *)(this->a + 8), strlen(this->pp), this->pp);\n}}\n\n"
        );
    }
    out.push_str("syscall::posix_spawn:return\n/self->spawning/\n{\n\tself->spawning = 0;\n\tself->sts = 0;\n\tself->fas = 0;\n\tself->fa = 0;\n\tself->fcount = 0;\n\tself->fother = 0;\n\tself->aflags = 0;\n\tself->aptr = 0;\n}\n\n");
    out
}

/// The whole program. `available` is the set of system calls this host can probe: a probe that
/// does not exist makes the whole program fail to compile, so the clauses name only those.
pub(super) fn build(available: &BTreeSet<String>) -> String {
    build_program(available, false)
}

/// Include data-write and append-flag probes needed to protect runtime hook scratch.
pub(super) fn build_with_shim(available: &BTreeSet<String>) -> String {
    build_program(available, true)
}

fn build_program(available: &BTreeSet<String>, with_shim: bool) -> String {
    let mut out = String::new();
    out.push_str(
        "#pragma D option quiet\n#pragma D option dynvarsize=128m\n#pragma D option strsize=1024\n#pragma D option switchrate=10ms\n\nint tree[pid_t];\nuint64_t image[pid_t];\nint seen_thread[pid_t, uint64_t, uint64_t];\nint done;\nint idle;\nint seen_root;\n\n",
    );
    out.push_str(
        "BEGIN\n{\n\ttree[$1] = 1;\n\t@threads_seen = sum(0);\n\tprintf(\"READY\\n\");\n}\n\n",
    );
    // XNU's fdalloc, falloc, close, dup and SCM_RIGHTS installation are BSD paths
    // (bsd/kern/kern_descrip.c, posix_shm.c and uipc_usrreq.c). Its Mach trap
    // table (osfmk/kern/syscall_sw.c) has no direct calls to those fd operations.
    // iokit_user_client_trap dispatches driver methods, including third-party code;
    // none is known to alter fd tables, but published XNU cannot rule that out.
    let _ = write!(
        out,
        "syscall:::entry\n/tree[pid] && seen_thread[pid, image[pid], (uint64_t)tid] == 0/\n{{\n\tseen_thread[pid, image[pid], (uint64_t)tid] = 1;\n\t@threads_seen = sum(1);\n{TIME}\tprintf(\"THREAD\\t%u.%u\\t%d\\t%llu\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, (uint64_t)tid);\n}}\n\n"
    );
    out.push_str(&spawn_clauses());
    out.push_str("proc:::exec\n/pid == $1/\n{\n\tseen_root = 1;\n}\n\n");
    let _ = write!(
        out,
        "proc:::create\n/tree[pid] && arg0 != 0 && self->spawning/\n{{\n\ttree[args[0]->pr_pid] = 1;\n\timage[args[0]->pr_pid] = image[args[0]->pr_pid] + 1;\n{TIME}\tprintf(\"SPAWNX\\t%u.%u\\t%d\\t%d\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, args[0]->pr_pid, tid);\n}}\n\n"
    );
    let _ = write!(
        out,
        "proc:::create\n/tree[pid] && arg0 != 0 && !self->spawning/\n{{\n\ttree[args[0]->pr_pid] = 1;\n\timage[args[0]->pr_pid] = image[args[0]->pr_pid] + 1;\n{TIME}\tprintf(\"SPAWN\\t%u.%u\\t%d\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, args[0]->pr_pid);\n}}\n\n"
    );
    let _ = write!(
        out,
        "proc:::exec\n/tree[pid] && arg0 != 0/\n{{\n\tthis->p = stringof(args[0]);\n{TIME}\tprintf(\"EV\\t%u.%u\\t%d\\texec\\t-\\t-\\t%d\\t%s\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, strlen(this->p), this->p);\n}}\n\n"
    );
    let _ = write!(
        out,
        "proc:::exec-success\n/tree[pid]/\n{{\n\timage[pid] = image[pid] + 1;\n{TIME}\tprintf(\"EXECOK\\t%u.%u\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid);\n}}\n\n"
    );
    let _ = write!(
        out,
        "proc:::exit\n/tree[pid]/\n{{\n{TIME}\tprintf(\"EXIT\\t%u.%u\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid);\n\ttree[pid] = 0;\n}}\n\n"
    );
    out.push_str("proc:::exit\n/pid == $1/\n{\n\tdone = timestamp;\n}\n\n");
    out.push_str("tick-50ms\n/done != 0 && timestamp > done + 500000000/\n{\n\tprintf(\"STOP\\n\");\n\texit(0);\n}\n\n");
    out.push_str("tick-1s\n/done == 0 && seen_root == 0/\n{\n\tidle = idle + 1;\n}\n\n");
    out.push_str("tick-1s\n/idle > 30 && done == 0/\n{\n\tprintf(\"STOP\\n\");\n\texit(0);\n}\n\n");

    // Calls with one read time and argument shape share clauses.
    for (read_at, names, args) in call_groups().values() {
        match read_at {
            ReadAt::Entry => {
                if let Some(clause) = read_at_entry(names, args, available, false) {
                    out.push_str(&clause);
                }
            }
            ReadAt::Return => {
                if let Some(clause) = save_clause(names, args, available) {
                    out.push_str(&clause);
                }
            }
            ReadAt::EntryIfTruncating => {
                if let Some(clause) = save_clause(names, args, available) {
                    out.push_str(&clause);
                }
                if let Some(clause) = read_at_entry(names, args, available, true) {
                    out.push_str(&clause);
                }
            }
        }
    }
    out.push_str(&return_clauses(available));

    // An ERROR probe adds context without reading user memory. The observer still refuses every
    // fault, even if DTrace's separate error stream is lost.
    if OPEN_CALLS
        .iter()
        .any(|call| call.names.iter().any(|name| available.contains(*name)))
    {
        out.push_str("dtrace:::ERROR\n{\n\tprintf(\"DFAULT\\tpid=%d\\ttid=%d\\terrno=%d\\tepid=%d\\taction=%d\\toffset=%d\\tfault=%d\\taddress=0x%llx\\tsaved=0x%llx\\tentry=%llu\\texec=%s\\n\", pid, tid, (int)errno, (int)arg1, (int)arg2, (int)arg3, (int)arg4, arg5, self->ep0, self->ets, execname);\n}\n\n");
    } else {
        out.push_str("dtrace:::ERROR\n{\n\tprintf(\"DFAULT\\tpid=%d\\ttid=%d\\terrno=%d\\tepid=%d\\taction=%d\\toffset=%d\\tfault=%d\\taddress=0x%llx\\texec=%s\\n\", pid, tid, (int)errno, (int)arg1, (int)arg2, (int)arg3, (int)arg4, arg5, execname);\n}\n\n");
    }

    // chdir saves its path at entry and reads it at its return, with the result.
    if let Some(header) = probes(&["chdir"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid] && arg0 != 0/\n{{\n\tself->cdset = 1, self->cdp = arg0;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["chdir"], available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->cdset/\n{{\n\tthis->cd = copyinstr(self->cdp);\n{TIME}\tprintf(\"EV\\t%u.%u\\t%d\\tchdir\\t-\\t%d\\t%d\\t%s\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, (int)arg0, strlen(this->cd), this->cd);\n}}\n\n"
        );
        let _ = write!(
            out,
            "{header}\n/self->cdset/\n{{\n\tself->cdset = 0;\n\tself->cdp = 0;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["fchdir"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid]/\n{{\n\tself->fchfd = (int)arg0;\n\tself->fchset = 1;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["fchdir"], available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->fchset/\n{{\n{TIME}\tprintf(\"FCHDIR\\t%u.%u\\t%d\\t%d\\t%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, self->fchfd, (int)arg0);\n\tself->fchset = 0;\n\tself->fchfd = 0;\n}}\n\n"
        );
    }
    out.push_str(&simple_clause(
        &["__pthread_chdir", "__pthread_fchdir"],
        available,
        &pid_line("PTHCHDIR", "", ""),
    ));

    // Descriptors.
    if let Some(header) = probes(&["shm_open"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid]/\n{{\n\tself->shmp = arg0;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["shm_open"], available, "return") {
        let _ = write!(
            out,
            "{header}\n/tree[pid] && self->shmp != 0 && (int)arg0 >= 0/\n{{\n\tthis->p = copyinstr(self->shmp);\n{TIME}\tprintf(\"SHM\\t%u.%u\\t%d\\t%d\\t%d\\t%s\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, (int)arg0, strlen(this->p), this->p);\n}}\n\n"
        );
        let _ = write!(
            out,
            "{header}\n/self->shmp != 0/\n{{\n\tself->shmp = 0;\n}}\n\n"
        );
    }
    out.push_str(&simple_clause(
        CLOSE_CALLS,
        available,
        &pid_line("CLOSE", "%d", "(int)arg0"),
    ));
    out.push_str(&simple_clause(
        LIST_CALLS,
        available,
        &pid_line("LIST", "%d", "(int)arg0"),
    ));
    out.push_str(&simple_clause(
        FD_WRITE_CALLS,
        available,
        &pid_line(
            "FDW",
            "%d\\t%s\\t%llu",
            "(int)arg0, probefunc, (uint64_t)tid",
        ),
    ));
    if let Some(header) = probes(&["ftruncate"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid]/\n{{\n\tself->shmwait = 1;\n}}\n\n"
        );
    }
    if with_shim {
        if let Some(header) = probes(SHIM_WRITE_CALLS, available, "entry") {
            let _ = write!(
                out,
                "{header}\n/tree[pid] && arg2 != 0/\n{{\n\tself->shmwait = 1;\n{TIME}{}}}\n\n",
                pid_line(
                    "FDW",
                    "%d\\t%s\\t%llu",
                    "(int)arg0, probefunc, (uint64_t)tid"
                )
            );
        }
        if let Some(header) = probes(SHIM_MAP_CALLS, available, "entry") {
            let _ = write!(
                out,
                "{header}\n/tree[pid] && arg1 != 0 && (arg3 & 0x1) != 0 && (arg3 & 0x1000) == 0 && (int)arg4 >= 0/\n{{\n\tself->shmwait = 1;\n{TIME}{}}}\n\n",
                pid_line("FDW", "%d\\t%s\\t%llu", "(int)arg4, \"mmap-shared\", (uint64_t)tid")
            );
        }
        if let Some(header) = probes(&["fcntl", "fcntl_nocancel"], available, "entry") {
            let _ = write!(
                out,
                "{header}\n/tree[pid] && arg1 == 4 && (arg2 & 0x8) == 0/\n{{\n{TIME}{}}}\n\n",
                pid_line(
                    "FDW",
                    "%d\\t%s\\t%llu",
                    "(int)arg0, \"clear-append\", (uint64_t)tid"
                )
            );
        }
    }
    if let Some(header) = probes(&["fcntl", "fcntl_nocancel"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid] && arg1 == 2/\n{{\n{TIME}{}}}\n\n",
            pid_line("SHMFORGET", "%d", "(int)arg0")
        );
    }
    let mut end_calls = vec!["ftruncate"];
    if with_shim {
        end_calls.extend(SHIM_WRITE_CALLS);
        end_calls.extend(SHIM_MAP_CALLS);
    }
    if let Some(header) = probes(&end_calls, available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->shmwait/\n{{\n{TIME}\tprintf(\"FDEND\\t%u.%u\\t%d\\t%llu\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, (uint64_t)tid);\n\tself->shmwait = 0;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["dup", "dup2"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid]/\n{{\n\tself->dupold = (int)arg0;\n\tself->isdup = 1;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["fcntl", "fcntl_nocancel"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid] && (arg1 == 0 || arg1 == 67)/\n{{\n\tself->dupold = (int)arg0;\n\tself->isdup = 1;\n}}\n\n"
        );
    }
    if let Some(header) = probes(DUP_CALLS, available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->isdup/\n{{\n{TIME}\tprintf(\"DUP\\t%u.%u\\t%d\\t%d\\t%d\\t%s\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, self->dupold, (int)arg0, probefunc);\n\tself->isdup = 0;\n\tself->dupold = 0;\n}}\n\n"
        );
    }

    // Network. The destination is for the message; the census decides whether the run counts. The
    // address is read at return, after the kernel has read it.
    if let Some(header) = probes(&["connect", "connect_nocancel"], available, "entry") {
        let _ = write!(
            out,
            "{header}\n/tree[pid] && arg1 != 0/\n{{\n\tself->cnset = 1, self->cnp = arg1, self->cnl = (int)arg2;\n}}\n\n"
        );
    }
    if let Some(header) = probes(&["connect", "connect_nocancel"], available, "return") {
        let _ = write!(
            out,
            "{header}\n/self->cnset && self->cnl >= 8/\n{{\n\tthis->b = (uint8_t *)copyin(self->cnp, 8);\n{TIME}\tprintf(\"NET\\t%u.%u\\t%d\\t%d\\t%d\\t%d.%d.%d.%d\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, this->b[1], this->b[2] * 256 + this->b[3], this->b[4], this->b[5], this->b[6], this->b[7]);\n}}\n\n"
        );
        let _ = write!(
            out,
            "{header}\n/self->cnset/\n{{\n\tself->cnset = 0;\n\tself->cnp = 0;\n\tself->cnl = 0;\n}}\n\n"
        );
    }
    if available.contains("socket") {
        out.push_str("syscall::socket:entry\n/tree[pid] && arg0 != 1/\n{\n\t@net[\"socket\"] = count();\n}\n\n");
    } else {
        out.push_str("BEGIN\n{\n\t@net[\"none\"] = sum(0);\n}\n\n");
    }

    // The census: every system call of the tree, counted by name.
    out.push_str("syscall:::entry\n/tree[pid]/\n{\n\t@sys[probefunc] = count();\n}\n\n");
    out.push_str(
        "END\n{\n\tprinta(\"AGG\\t%s\\t%@d\\n\", @sys);\n\tprinta(\"NETAGG\\t%s\\t%@d\\n\", @net);\n\tprinta(\"THREADCOUNT\\t%@d\\n\", @threads_seen);\n\tprintf(\"AGGEND\\n\");\n}\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every_name() -> BTreeSet<String> {
        let mut all = BTreeSet::new();
        for call in OPEN_CALLS.iter().chain(PATH_CALLS) {
            all.extend(call.names.iter().map(|name| (*name).to_owned()));
        }
        for list in [
            LIST_CALLS,
            FD_WRITE_CALLS,
            SHIM_WRITE_CALLS,
            SHIM_MAP_CALLS,
            CLOSE_CALLS,
            DUP_CALLS,
            OTHER_MODELLED,
            &["socket"],
        ] {
            all.extend(list.iter().map(|name| (*name).to_owned()));
        }
        all
    }

    #[test]
    fn the_listing_of_probes_gives_system_call_names() {
        let listing = "   ID   PROVIDER            MODULE                          FUNCTION NAME\n  848    syscall                                                    stat64 entry\n  849    syscall                                                    stat64 return\n  900    syscall                                       mach_kernel     foo entry\n";
        let names = parse_available(listing);
        assert!(names.contains("stat64"));
        assert!(names.contains("foo"));
        assert_eq!(names.len(), 2);
    }

    #[test]
    fn a_probe_missing_from_the_host_is_left_out_of_the_program() {
        let mut available = every_name();
        available.remove("mkdirat");
        let program = build(&available);
        assert!(!program.contains("syscall::mkdirat:"));
        assert!(program.contains("syscall::mkdir:entry"));
    }

    #[test]
    fn a_destructive_call_without_its_own_probe_is_named() {
        let mut available = every_name();
        assert_eq!(missing_name(&available), None);
        available.remove("unlinkat");
        assert_eq!(missing_name(&available), Some("unlinkat"));
    }

    #[test]
    fn every_required_probe_is_needed_for_shim_scratch() {
        let all = every_name();
        for &name in REQUIRED_NAMES
            .iter()
            .chain(FD_WRITE_CALLS)
            .chain(SHIM_WRITE_CALLS)
            .chain(SHIM_MAP_CALLS)
            .chain(CLOSE_CALLS)
            .chain(DUP_CALLS)
        {
            let mut available = all.clone();
            assert!(available.remove(name), "{name} missing from test baseline");
            assert_eq!(missing_name(&available), Some(name));
        }
    }

    #[test]
    fn shim_data_writes_are_counted_only_when_nonempty() {
        let available = every_name();
        let shim = build_with_shim(&available);
        let unhooked = build(&available);
        let headers = SHIM_WRITE_CALLS
            .iter()
            .map(|name| format!("syscall::{name}:entry"))
            .collect::<Vec<_>>()
            .join(",\n");
        let clause = shim
            .split(&headers)
            .nth(1)
            .expect("shim data-write probes")
            .split("\n}\n\n")
            .next()
            .unwrap();
        assert!(clause.starts_with("\n/tree[pid] && arg2 != 0/\n{\n"));
        assert!(clause.contains("self->shmwait = 1;"));
        assert!(clause.contains(
            "printf(\"FDW\\t%u.%u\\t%d\\t%d\\t%s\\t%llu\\n\", (unsigned int)this->s, (unsigned int)this->n, pid, (int)arg0, probefunc, (uint64_t)tid);"
        ));
        for name in SHIM_WRITE_CALLS {
            assert!(!unhooked.contains(&format!("syscall::{name}:entry")));
            let mut missing = available.clone();
            missing.remove(*name);
            assert_eq!(missing_name(&missing), Some(*name));
            assert!(!build_with_shim(&missing).contains(&format!("syscall::{name}:entry")));
        }
    }

    #[test]
    fn shim_reports_clearing_append_without_changing_dup_handling() {
        let available = every_name();
        let shim = build_with_shim(&available);
        let unhooked = build(&available);
        let header = "syscall::fcntl:entry,\nsyscall::fcntl_nocancel:entry";
        let clear = format!(
            "{header}\n/tree[pid] && arg1 == 4 && (arg2 & 0x8) == 0/\n{{\n{TIME}{}}}\n\n",
            pid_line(
                "FDW",
                "%d\\t%s\\t%llu",
                "(int)arg0, \"clear-append\", (uint64_t)tid"
            )
        );
        assert!(shim.contains(&clear));
        assert!(!unhooked.contains("clear-append"));
        let dup = format!(
            "{header}\n/tree[pid] && (arg1 == 0 || arg1 == 67)/\n{{\n\tself->dupold = (int)arg0;\n\tself->isdup = 1;\n}}\n\n"
        );
        assert!(shim.contains(&dup));
        assert!(unhooked.contains(&dup));
        for program in [&shim, &unhooked] {
            assert!(program.contains("self->dupold, (int)arg0, probefunc"));
        }
        for name in ["fcntl", "fcntl_nocancel"] {
            let mut missing = available.clone();
            missing.remove(name);
            assert_eq!(missing_name(&missing), Some(name));
        }
    }

    #[test]
    fn shared_memory_opens_report_successful_descriptor_and_name() {
        let available = every_name();
        for program in [build(&available), build_with_shim(&available)] {
            assert!(program.contains("syscall::shm_open:entry\n/tree[pid]/"));
            assert!(program.contains("self->shmp = arg0;"));
            assert!(program.contains(
                "syscall::shm_open:return\n/tree[pid] && self->shmp != 0 && (int)arg0 >= 0/"
            ));
            assert!(program.contains("copyinstr(self->shmp)"));
            assert!(program.contains("printf(\"SHM\\t"));
        }
        assert!(!BENIGN.contains(&"shm_open"));
        let mut missing = available;
        missing.remove("shm_open");
        assert_eq!(missing_name(&missing), Some("shm_open"));
    }

    #[test]
    fn thread_detection_precedes_other_syscall_clauses_and_brackets_mappings() {
        let program = build_with_shim(&every_name());
        let first_thread = program
            .find("syscall:::entry\n/tree[pid] && seen_thread")
            .unwrap();
        assert!(first_thread < program.find("syscall::posix_spawn:entry").unwrap());
        assert!(first_thread < program.find("syscall::mmap:entry").unwrap());
        assert!(!program.contains("mach_trap:::entry"));
        assert!(program.contains("proc:::exec-success\n/tree[pid]/"));
        assert!(program.contains("printf(\"FDEND\\t"));
        assert!(program.contains("printa(\"THREADCOUNT\\t"));
    }

    #[test]
    fn shim_reports_shared_file_mappings() {
        let available = every_name();
        let shim = build_with_shim(&available);
        let unhooked = build(&available);
        assert!(shim.contains(
            "syscall::mmap:entry\n/tree[pid] && arg1 != 0 && (arg3 & 0x1) != 0 && (arg3 & 0x1000) == 0 && (int)arg4 >= 0/"
        ));
        assert!(shim.contains("(int)arg4, \"mmap-shared\", (uint64_t)tid"));
        assert!(!unhooked.contains("mmap-shared"));
        let mut missing = available;
        missing.remove("mmap");
        assert_eq!(missing_name(&missing), Some("mmap"));
    }

    #[test]
    fn positional_vector_writes_are_probed_only_for_shims() {
        let available = every_name();
        let shim = build_with_shim(&available);
        let unhooked = build(&available);
        for name in ["pwritev", "pwritev_nocancel"] {
            assert_eq!(classify(name), Class::Known);
            assert!(shim.contains(&format!("syscall::{name}:entry")));
            assert!(!unhooked.contains(&format!("syscall::{name}:entry")));
        }
    }

    #[test]
    fn every_modelled_call_is_classified_known_and_the_unknown_stays_unknown() {
        for name in every_name() {
            if REFUSED.contains(&name.as_str()) {
                assert_eq!(classify(&name), Class::Unmodelled, "{name}");
                continue;
            }
            assert_ne!(classify(&name), Class::Unmodelled, "{name}");
        }
        assert_eq!(classify("connect"), Class::Network);
        assert_eq!(classify("sendto"), Class::Network);
        assert_eq!(classify("fsctl"), Class::Unmodelled);
        assert_eq!(classify("clonefile_that_does_not_exist"), Class::Unmodelled);
        assert_eq!(classify("openbyid_np"), Class::Unmodelled);
        assert_eq!(classify("syscall"), Class::Unmodelled);
    }

    #[test]
    fn a_call_cannot_be_both_benign_and_a_write_path() {
        for call in PATH_CALLS {
            for name in call.names {
                assert!(!BENIGN.contains(name), "{name} is modelled and benign");
            }
        }
    }

    #[test]
    fn the_program_reports_every_path_argument_of_a_rename() {
        let program = build(&every_name());
        assert!(program.contains("%s:2"));
        assert_eq!(op_of("rename", 0), Some("renamefrom"));
        assert_eq!(op_of("rename", 1), Some("renameto"));
        assert_eq!(op_of("renameat", 1), Some("renameto"));
        assert_eq!(op_of("stat64", 0), Some("stat"));
        assert_eq!(op_of("symlink", 0), Some("wr"));
        assert!(program.contains("syscall::renameat:entry"));
        let linkat = PATH_CALLS
            .iter()
            .find(|call| call.names == ["linkat"])
            .unwrap();
        assert_eq!(linkat.args[0].flags, Some(4));
        let at_entry = program.contains("pid, probefunc, (int)arg0, (int)arg4, strlen(this->p0)");
        let at_return = program.contains("self->efl = (int)arg4")
            && program.contains("pid, probefunc, self->ed0, self->efl, strlen(this->p0)");
        assert!(
            at_entry || at_return,
            "linkat source flags must reach the event"
        );
    }

    #[test]
    fn the_program_names_no_clause_without_a_probe() {
        let program = build(&BTreeSet::new());
        assert!(!program.contains("syscall::open:"));
        assert!(program.contains("BEGIN"));
    }

    /// The program is compiled by the host's own D compiler: `dtrace -e` compiles and exits. An
    /// unprivileged compile checks types and the order of variable assignments. With passwordless
    /// `sudo` (hosted runners) the compile also resolves the provider's own probe arguments. A type
    /// error or a read of a variable before its first assignment is found here, not on a run.
    #[test]
    fn the_program_compiles() {
        let answers = |command: &mut std::process::Command| {
            command
                .args(["-e", "-n", "BEGIN{exit(0)}"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        let privileged = !answers(&mut std::process::Command::new("/usr/sbin/dtrace")) && {
            let mut command = std::process::Command::new("sudo");
            command.args(["-n", "/usr/sbin/dtrace"]);
            answers(&mut command)
        };
        if !privileged && !answers(&mut std::process::Command::new("/usr/sbin/dtrace")) {
            eprintln!("skipped: no D compiler answers on this host");
            return;
        }
        let path = std::env::temp_dir().join(format!("stoop-script-{}.d", std::process::id()));
        let mut program = build_with_shim(&every_name());
        if !privileged {
            // `args[]` of the proc provider is checked against the provider's own probes, which
            // an unprivileged compile does not have. The substitutes keep the types used.
            program = program
                .replace("args[0]->pr_pid", "(int)arg0")
                .replace("stringof(args[0])", "stringof((char *)arg0)");
        }
        if let Some(dump) = std::env::var_os("STOOP_DUMP_DTRACE_SCRIPT") {
            std::fs::write(dump, &program).unwrap();
        }
        std::fs::write(&path, program).unwrap();
        let mut command = if privileged {
            let mut command = std::process::Command::new("sudo");
            command.args(["-n", "/usr/sbin/dtrace"]);
            command
        } else {
            std::process::Command::new("/usr/sbin/dtrace")
        };
        let output = command
            .arg("-e")
            .arg("-s")
            .arg(&path)
            .arg("1")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&path);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr: String = stderr
            .lines()
            .filter(|line| !line.contains("system integrity protection"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(output.status.success() && stderr.is_empty(), "{stderr}");
    }

    /// The probe names a clause fires on, as `syscall::<name>:<kind>`.
    fn clause_probes(clause: &str) -> Vec<String> {
        let header = clause.split("\n/").next().unwrap_or("");
        header
            .split(',')
            .map(str::trim)
            .filter(|probe| !probe.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// The clauses of a program. Each clause ends with a blank line.
    fn clauses_of(program: &str) -> Vec<&str> {
        program.split("\n\n").collect()
    }

    /// Calls whose paths are always read at entry, in table order.
    fn entry_names() -> Vec<&'static str> {
        OPEN_CALLS
            .iter()
            .chain(PATH_CALLS)
            .filter(|call| call.read_at == ReadAt::Entry)
            .flat_map(|call| call.names.iter().copied())
            .collect()
    }

    #[test]
    fn path_read_times_cover_the_mutating_calls_and_truncating_opens() {
        let mut names = entry_names();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "chflags",
                "fstatat",
                "fstatat64",
                "getattrlist",
                "getxattr",
                "listxattr",
                "lstat",
                "lstat64",
                "readlink",
                "readlinkat",
                "setattrlist",
                "setxattr",
                "stat",
                "stat64",
                "statfs",
                "statfs64",
                "truncate",
            ]
        );
        let mut truncating: Vec<_> = OPEN_CALLS
            .iter()
            .chain(PATH_CALLS)
            .filter(|call| call.read_at == ReadAt::EntryIfTruncating)
            .flat_map(|call| call.names.iter().copied())
            .collect();
        truncating.sort_unstable();
        assert_eq!(
            truncating,
            ["open", "open_nocancel", "openat", "openat_nocancel"]
        );
    }

    #[test]
    fn entry_copies_are_limited_to_mutating_calls_truncating_opens_and_spawn() {
        let program = build(&every_name());
        let entry = entry_names();
        for clause in clauses_of(&program) {
            if !clause.contains("copyin") {
                continue;
            }
            for probe in clause_probes(clause) {
                let name = probe
                    .strip_prefix("syscall::")
                    .and_then(|rest| rest.strip_suffix(":entry"));
                if let Some(name) = name {
                    if name == "posix_spawn" || entry.contains(&name) {
                        continue;
                    }
                    let flag = match name {
                        "open" | "open_nocancel" => 1,
                        "openat" | "openat_nocancel" => 2,
                        _ => panic!("{probe} copies at entry:\n{clause}"),
                    };
                    let predicate = clause
                        .split("\n/")
                        .nth(1)
                        .unwrap()
                        .split("/\n")
                        .next()
                        .unwrap();
                    assert!(
                        predicate.contains(&format!("(arg{flag} & 0x400) != 0")),
                        "{probe} copies without an O_TRUNC predicate:\n{clause}"
                    );
                }
            }
        }
    }

    #[test]
    fn no_entry_path_call_reads_a_path_at_return() {
        let program = build(&every_name());
        for name in entry_names() {
            let probe = format!("syscall::{name}:return");
            for clause in clauses_of(&program) {
                if clause_probes(clause).contains(&probe) {
                    assert!(
                        !clause.contains("copyinstr"),
                        "{name} reads a path at return:\n{clause}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_remaining_path_call_has_one_return_clause_after_fail_and_ret() {
        let program = build(&every_name());
        let clauses = clauses_of(&program);
        let fires_on = |clause: &str, name: &str, kind: &str| {
            clause_probes(clause).contains(&format!("syscall::{name}:{kind}"))
        };
        for call in OPEN_CALLS
            .iter()
            .chain(PATH_CALLS)
            .filter(|call| call.read_at != ReadAt::Entry)
        {
            for name in call.names.iter().copied() {
                let reads: Vec<_> = clauses
                    .iter()
                    .enumerate()
                    .filter(|(_, clause)| {
                        fires_on(clause, name, "return")
                            && clause.contains("EV\\t")
                            && clause.contains("copyinstr(self->ep")
                    })
                    .collect();
                assert_eq!(reads.len(), 1, "{name} must have exactly one return read");
                let (read, read_clause) = reads[0];
                let fail = clauses
                    .iter()
                    .position(|clause| {
                        fires_on(clause, name, "return") && clause.contains("FAIL\\t")
                    })
                    .unwrap_or_else(|| panic!("{name} has no FAIL clause"));
                assert!(
                    fail < read,
                    "{name}: its path is read before its FAIL clause"
                );
                if OPEN_CALLS.iter().any(|open| open.names.contains(&name)) {
                    let ret = clauses
                        .iter()
                        .position(|clause| {
                            fires_on(clause, name, "return") && clause.contains("RET\\t")
                        })
                        .unwrap_or_else(|| panic!("{name} has no RET clause"));
                    assert!(ret < read, "{name}: its path is read before its RET clause");
                    let predicate = read_clause
                        .split("\n/")
                        .nth(1)
                        .unwrap()
                        .split("/\n")
                        .next()
                        .unwrap();
                    assert!(
                        predicate.contains("(self->efl & 0x400) == 0"),
                        "{name} reads at return without excluding O_TRUNC:\n{read_clause}"
                    );
                }
            }
        }
    }

    #[test]
    fn each_path_call_has_one_slot_zero_event_per_read_branch() {
        let program = build(&every_name());
        let clauses = clauses_of(&program);
        for call in OPEN_CALLS.iter().chain(PATH_CALLS) {
            for name in call.names {
                for kind in ["entry", "return"] {
                    let probe = format!("syscall::{name}:{kind}");
                    let reads: Vec<_> = clauses
                        .iter()
                        .filter(|clause| {
                            clause_probes(clause).contains(&probe)
                                && clause.contains("copyinstr(")
                                && clause.contains("EV\\t")
                        })
                        .collect();
                    let expected = match (call.read_at, kind) {
                        (ReadAt::Entry, "entry")
                        | (ReadAt::Return, "return")
                        | (ReadAt::EntryIfTruncating, _) => 1,
                        _ => 0,
                    };
                    assert_eq!(reads.len(), expected, "{name}:{kind}");
                    for clause in reads {
                        assert_eq!(
                            clause.matches("printf(\"EV\\t%d\\t%d\\t%s\\t").count(),
                            1,
                            "{name}:{kind} must report slot zero once:\n{clause}"
                        );
                        assert_eq!(
                            clause.matches("printf(\"EV\\t%d\\t%d\\t%s:2\\t").count(),
                            call.args.len() - 1,
                            "{name}:{kind} must report the remaining path slot:\n{clause}"
                        );
                        assert!(clause.contains("self->ets, pid, probefunc"));
                        if call.read_at == ReadAt::EntryIfTruncating {
                            let predicate = clause
                                .split("\n/")
                                .nth(1)
                                .unwrap()
                                .split("/\n")
                                .next()
                                .unwrap();
                            let expected = if kind == "entry" {
                                let flags = call.args[0].flags.unwrap();
                                format!(
                                    "tree[pid] && arg{} != 0 && (arg{flags} & 0x400) != 0",
                                    call.args[0].path
                                )
                            } else {
                                String::from("self->ets != 0 && (self->efl & 0x400) == 0")
                            };
                            assert_eq!(predicate, expected, "{name}:{kind}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_truncating_open_is_read_once_at_entry_after_its_stamp() {
        let program = build(&every_name());
        let clauses = clauses_of(&program);
        for (name, flags) in [
            ("open", 1),
            ("open_nocancel", 1),
            ("openat", 2),
            ("openat_nocancel", 2),
        ] {
            let probe = format!("syscall::{name}:entry");
            let on_entry = |clause: &str| clause_probes(clause).contains(&probe);
            let stamps: Vec<_> = clauses
                .iter()
                .enumerate()
                .filter(|(_, clause)| on_entry(clause) && clause.contains("self->ets = timestamp"))
                .collect();
            let reads: Vec<_> = clauses
                .iter()
                .enumerate()
                .filter(|(_, clause)| on_entry(clause) && clause.contains("copyinstr("))
                .collect();
            assert_eq!(stamps.len(), 1, "{name} must be stamped once");
            assert_eq!(reads.len(), 1, "{name} must have one entry read");
            let (stamp_index, _) = stamps[0];
            let (read_index, read_clause) = reads[0];
            assert!(stamp_index < read_index, "{name} reads before its stamp");
            assert!(!read_clause.contains("self->ets ="), "{read_clause}");
            let predicate = read_clause
                .split("\n/")
                .nth(1)
                .unwrap()
                .split("/\n")
                .next()
                .unwrap();
            assert!(
                predicate.contains(&format!("(arg{flags} & 0x400) != 0")),
                "{name} reads without O_TRUNC:\n{read_clause}"
            );
            assert_eq!(read_clause.matches("printf(\"EV\\t").count(), 1);
            assert!(!read_clause.contains("%s:2"), "{read_clause}");
        }
    }

    #[test]
    fn every_thread_local_is_zeroed_at_return_by_a_clause_that_cannot_fault() {
        let program = build(&every_name());
        let clauses = clauses_of(&program);
        let assignment = regex::Regex::new(r"self->(\w+) = ([^,;]+)").unwrap();
        let mut saved = BTreeSet::new();
        for clause in &clauses {
            for probe in clause_probes(clause) {
                let Some(name) = probe
                    .strip_prefix("syscall::")
                    .and_then(|rest| rest.strip_suffix(":entry"))
                else {
                    continue;
                };
                for capture in assignment.captures_iter(clause) {
                    let value = capture[2].trim();
                    if value != "0" && value != "(uint64_t)0" {
                        saved.insert((name.to_owned(), capture[1].to_owned()));
                    }
                }
            }
        }
        assert!(!saved.is_empty());
        for (name, variable) in saved {
            let probe = format!("syscall::{name}:return");
            let reference = regex::Regex::new(&format!(r"self->{}\b", variable)).unwrap();
            let last = clauses
                .iter()
                .rev()
                .find(|clause| clause_probes(clause).contains(&probe) && reference.is_match(clause))
                .unwrap_or_else(|| panic!("{name} never clears self->{variable}"));
            assert!(
                last.contains(&format!("self->{variable} = 0;")),
                "{name} leaves self->{variable} set:\n{last}"
            );
            assert!(
                !last.contains("copyin"),
                "{name} clears self->{variable} in a faulting clause:\n{last}"
            );
        }
    }

    #[test]
    fn the_spawn_actions_are_read_at_proc_create_and_stamped_after_their_header() {
        let program = build(&every_name());
        let actions: Vec<&str> = clauses_of(&program)
            .into_iter()
            .filter(|clause| clause.contains("SFA\\t"))
            .collect();
        assert_eq!(actions.len(), MAX_ACTIONS);
        for clause in actions {
            assert!(
                clause.starts_with("proc:::create\n/tree[pid] && arg0 != 0 && self->spawning"),
                "{clause}"
            );
            assert!(clause.contains("self->sts + 1"), "{clause}");
        }
        let header: Vec<&str> = clauses_of(&program)
            .into_iter()
            .filter(|clause| clause.contains("SFAH\\t"))
            .collect();
        assert_eq!(header.len(), 1);
        assert!(
            header[0].contains("this->s = self->sts / 1000000000;"),
            "{}",
            header[0]
        );
    }

    #[test]
    fn error_probe_reports_fault_context_without_reading_user_memory() {
        let program = build(&every_name());
        let clauses: Vec<&str> = clauses_of(&program)
            .into_iter()
            .filter(|clause| clause.starts_with("dtrace:::ERROR"))
            .collect();
        assert_eq!(clauses.len(), 1);
        assert!(clauses[0].contains("DFAULT\\t"));
        assert!(clauses[0].contains("errno=%d"));
        assert!(clauses[0].contains("saved=0x%llx") && clauses[0].contains("self->ep0"));
        assert!(!clauses[0].contains("copyin"));
    }

    #[test]
    fn chdir_and_connect_save_their_pointers_at_entry_and_read_them_at_return() {
        let program = build(&every_name());
        assert!(program.contains("self->cdset = 1, self->cdp = arg0;"));
        assert!(program.contains("this->cd = copyinstr(self->cdp);"));
        let read = clauses_of(&program)
            .into_iter()
            .find(|clause| clause.contains("this->cd = copyinstr(self->cdp);"))
            .unwrap();
        assert!(!read.contains("self->cdset = 0;"));
        assert!(!program.contains("self->cd = copyinstr(arg0)"));
        assert!(program.contains("self->cnset = 1, self->cnp = arg1, self->cnl = (int)arg2;"));
        assert!(program.contains("copyin(self->cnp, 8)"));
        assert!(!program.contains("copyin(arg1, 16)"));
    }

    #[test]
    fn the_census_still_counts_every_call_at_entry_and_the_string_size_is_kept() {
        let program = build(&every_name());
        assert!(
            program.contains("syscall:::entry\n/tree[pid]/\n{\n\t@sys[probefunc] = count();\n}")
        );
        assert!(program.contains("#pragma D option strsize=1024\n"));
    }
}

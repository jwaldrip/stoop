//! A macOS tracer: DTrace under passwordless `sudo`.
//!
//! A run is observed by a generated DTrace program (see `script`). It reports every path a
//! process in the command's tree names, what each call returned, which descriptors the tree
//! holds, which directories it lists, how it spawns, and which system calls it makes that the
//! program does not model. The observer applies those records in timestamp order and turns them
//! into the same `Trace` the Linux tracer produces.
//!
//! Two uses share the observer. The diagnostic (`STOOP_DTRACE_DIAGNOSTIC`) prints what was seen
//! and never records. The recording tracer (`STOOP_MACOS_TRACE=dtrace`) hands the `Trace` to the
//! recorder, and it declines to claim a proof, with a named reason, whenever the observation may
//! be incomplete.
//!
//! What DTrace cannot give, and what stoop does about it:
//! - It is asynchronous. It cannot stop a process at a call, so no file is hashed at the moment
//!   it is read. After the run, a read file whose change time falls inside the run is a reason
//!   not to record.
//! - It gives no symlink target and no directory listing. The recorder resolves both from the
//!   file system after the run, and the change-time guard covers a link or a listed directory
//!   that moved during it.
//! - It does not see environment reads. The recorder's scan of the inputs for variable names is
//!   the same on every platform.
//! - A shared mapping initially requested without `PROT_WRITE` is exempt when its descriptor
//!   was identified as POSIX shared memory. Another thread can replace that descriptor before
//!   `mmap` uses it; a subsequent `mprotect` or Mach VM protection change can make the resulting
//!   file mapping writable. Neither protection upgrade is tracked here.
//! - It does not see what a Mach service reads for a process (name resolution, preferences).
//!   This is a standing blind spot, documented with the recorder.
//!
//! How a run goes:
//! 1. The command is started inside a wrapper that blocks on a pipe, so its pid is known
//!    before it can do anything.
//! 2. DTrace is armed for that pid's process tree. The command is released only after the
//!    script prints `READY`, so a tracer that never arms never lets the command run.
//! 3. DTrace stops itself shortly after the root process exits. Its records carry a timestamp,
//!    and they are applied in timestamp order. Anything DTrace writes to its error stream, every
//!    loss or error line, every line this parser cannot read, every path whose length does not
//!    match its record and every missing marker makes the observation unsound.
//!
//! A failure before the command starts is an `Err`, and the caller runs the command untraced
//! with an UNKNOWN verdict. A failure after it starts is never an `Err`: the command's status
//! comes back with `unsound` set, because an `Err` would make the caller run the command a
//! second time.

mod script;

use super::{Scope, ShimActivity, Touch, Trace};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

/// The reason every diagnostic observation carries.
pub const DIAGNOSTIC_ONLY: &str =
    "diagnostic backend: macOS observations are not recorded as proofs";

/// The tracer name in a proof's provenance. The OS build is appended, because the system
/// libraries live in a shared cache that only a new build changes.
pub const TRACER: &str = "dtrace";
/// Bumped when a change to the recording rules could make an older proof wrong. Version 2 reads
/// paths before calls that can mutate them and clears saved arguments after faults. Version 3
/// reconciles runtime hook scratch integrity.
pub const TRACER_VERSION: u32 = 3;

const DESCRIPTOR_UNKNOWN: &str =
    "a path relative to a directory descriptor the tracer did not see opened";
const UNKNOWN_CWD: &str = "a relative path was used where the working directory is unknown";
const LENGTH_MISMATCH: &str =
    "a path did not match the length the tracer gave it: its record was split or altered";
const PTHREAD_CHDIR_LOST: &str =
    "pthread chdir: the working directory of the process is no longer known";
const AFTER_EXIT: &str = "the tracer reported an event after its process had exited";
const PID_REUSED: &str = "a pid was reused before its exit was seen";
const ROOT_EXIT_UNSEEN: &str = "the command's exit was not seen by the tracer";
const TRACER_FAILED: &str = "the tracer exited with a failure status after it stopped";
const NO_ROOT_EXEC: &str =
    "no exec of the launched command was seen, so the tracer may not have observed its image";
const NO_CLEAN_STOP: &str = "the tracer did not report a clean stop";
const STILL_RUNNING: &str = "processes were still running when the tracer stopped";
const INTERRUPTED: &str = "the tracer had to be interrupted to stop";
const DID_NOT_STOP: &str = "the tracer did not stop and its output was lost";
const STDERR_STALLED: &str = "the tracer's error stream did not close";
const LEFT_RUNNING: &str = "the tracer was left running after the command finished";
const STATUS_UNKNOWN: &str = "the command's exit status could not be read";
const NOT_UTF8: &str = "a traced path was not valid UTF-8";
const ENDED_IN_LINE: &str = "the tracer's output ended inside a line";
const CUT_OFF: &str = "a path was long enough to be cut off by the tracer";
const OUTPUT_LOST: &str = "the tracer's output could not be read, so the rest of it is unknown";
const CENSUS_MISSING: &str = "the tracer did not finish its census of system calls";
const TOO_MANY_CALLS: &str =
    "more calls were in flight than the tracer keeps, so a failed lookup may not be placed";
const SAME_INSTANT: &str = "two calls began at the same instant in one process";
const LIST_UNKNOWN: &str =
    "a directory was listed through a descriptor the tracer did not see opened";
const FD_WRITE_UNKNOWN: &str =
    "a file was changed through a descriptor the tracer did not see opened";
const SPAWN_SETEXEC: &str =
    "a process replaced itself with posix_spawn, which this tracer cannot follow";
const SPAWN_ACTIONS: &str = "a spawn used file actions this tracer could not read";
const SPAWN_OTHER: &str = "a spawn used attributes this tracer does not follow";
const USER_BUFFER_UNREADABLE: &str =
    "the tracer could not read a syscall argument from user memory";

/// `AT_FDCWD` on macOS.
const AT_FDCWD: i32 = -2;
const AT_SYMLINK_FOLLOW: i32 = 0x40;
const O_WRONLY: i32 = 0x1;
const O_RDWR: i32 = 0x2;
const O_APPEND: i32 = 0x8;
const O_CREAT: i32 = 0x200;
const O_TRUNC: i32 = 0x400;
const O_EXCL: i32 = 0x800;
const O_NOFOLLOW: i32 = 0x100;
const O_SYMLINK: i32 = 0x200000;
const O_DIRECTORY: i32 = 0x100000;
const POSIX_SPAWN_SETEXEC: i64 = 0x40;
/// The script's strings are cut at this many bytes, so a path this long may be truncated.
const STRSIZE: usize = 1024;
/// Distinct reasons from the records, before the end-of-run reasons, which are never capped.
const MAX_REASONS: usize = 16;
/// How many unmodelled system call names a verdict spells out.
const MAX_NAMED_CALLS: usize = 6;
/// Calls whose result the observer waits for. A call that succeeds is never reported, so these
/// are only dropped when the table is full.
const MAX_PENDING_CALLS: usize = 6_000_000;
const READY_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
/// Failure codes of a lookup that say "not there" or "not that kind of thing". Any other code is
/// a lookup whose answer depended on something the proof does not record.
const TOLERATED_ERRNO: &[i32] = &[
    2,  // ENOENT
    6,  // ENXIO: /dev/tty without a terminal
    17, // EEXIST
    20, // ENOTDIR
    21, // EISDIR
    22, // EINVAL: readlink of a file that is not a link
    25, // ENOTTY
    66, // ENOTEMPTY
];

/// What a run found.
pub struct Diagnostic {
    pub trace: Trace,
    /// Processes in the traced tree, the command included.
    pub processes: usize,
    /// Path events read from the tracer.
    pub events: usize,
    /// Lookups that returned an error.
    pub failed: BTreeSet<PathBuf>,
    /// The error each failed lookup returned.
    pub errnos: BTreeMap<PathBuf, i32>,
    /// Lines DTrace printed about its own losses or errors, on either stream.
    pub losses: usize,
    /// Every line the tracer printed, kept only when asked (`STOOP_DTRACE_DIAGNOSTIC=raw`).
    pub raw: Vec<String>,
    /// Parent and child pid of each process the tree started.
    pub spawns: Vec<(u32, u32)>,
    /// Pid and path of each exec attempt made inside the tree.
    pub execs: Vec<(u32, PathBuf)>,
    /// Descriptor-relative lookups that could not be placed: the descriptor and the path as passed.
    pub unplaced: BTreeSet<(i32, String)>,
    /// Paths written through a call that follows a final symlink.
    pub follow_writes: HashSet<PathBuf>,
    /// Directories a descriptor-relative lookup was resolved against.
    pub fd_bases: HashSet<PathBuf>,
    /// Where the tree connected, as `address:port`, for the message.
    pub network: Vec<String>,
    /// When the command was released, for the change-time guard. `None` before it is set.
    pub started: Option<std::time::SystemTime>,
}

/// One file action of a `posix_spawn` call.
#[derive(Clone)]
struct Action {
    kind: i32,
    fd: i32,
    x: i32,
    path: String,
}

/// What a `posix_spawn` call asked for, reported before the child exists.
struct SpawnInfo {
    size: i64,
    count: i64,
    other: bool,
    aflags: i64,
    actions: BTreeMap<u32, Action>,
}

#[derive(Clone, Copy)]
enum FdWriteKind {
    Metadata,
    Truncate,
    Sequential,
    Positional,
    ClearAppend,
    SharedMapReadOnly,
}

/// One record the tracer printed, checked and decoded.
enum Record {
    /// A process the tree started. `tid` is the spawning thread when a posix_spawn call made it.
    Spawn {
        child: u32,
        tid: Option<u32>,
    },
    Exit,
    ExecSuccess,
    Thread {
        tid: u64,
    },
    ShmForget {
        fd: i32,
    },
    FdEnd {
        tid: u64,
    },
    PthreadChdirLost,
    Fchdir {
        fd: i32,
        ret: i32,
    },
    /// A path the process named, and the flags or return value that came with it.
    Path {
        op: String,
        dirfd: Option<i32>,
        value: Option<i32>,
        path: String,
    },
    /// A call that returned -1, and when it began: the paths it named were reported then.
    Fail {
        errno: i32,
        entry: u64,
    },
    /// An open that returned a descriptor. `entry` is the timestamp its call began.
    Ret {
        entry: u64,
        fd: i32,
    },
    /// A successful open of a POSIX shared-memory object.
    ShmOpen {
        fd: i32,
        name: Arc<str>,
    },
    Dup {
        old: i32,
        new: i32,
        is_dup2: bool,
    },
    Close {
        fd: i32,
    },
    List {
        fd: i32,
    },
    FdWrite {
        fd: i32,
        kind: FdWriteKind,
        tid: u64,
    },
    SpawnHeader {
        tid: u32,
        size: i64,
        count: i64,
        other: bool,
        aflags: i64,
    },
    SpawnAction {
        tid: u32,
        index: u32,
        action: Action,
    },
    Net {
        destination: String,
    },
}

/// A record, ordered by its timestamp and then by the order it was read.
struct Queued {
    ts: u64,
    seq: u64,
    pid: u32,
    record: Record,
}

#[derive(Clone)]
enum Fd {
    File(FileFd),
    SharedMemory { _name: Arc<str>, duplicated: bool },
}

impl Fd {
    fn file(&self) -> Option<&FileFd> {
        match self {
            Self::File(file) => Some(file),
            Self::SharedMemory { .. } => None,
        }
    }
}

#[derive(Clone)]
struct FileFd {
    path: PathBuf,
    writable: bool,
    append: bool,
}

struct Member {
    /// `None` once the working directory is unknown.
    cwd: Option<PathBuf>,
    /// The descriptors this process is known to hold. A descriptor that is not here is unknown.
    fds: HashMap<i32, Fd>,
    forgotten_shared: HashMap<i32, &'static str>,
    thread: Option<u64>,
    multiple_threads: bool,
    image: u64,
    ambiguous: bool,
    exited: bool,
}

impl Member {
    fn forget_all_shared(&mut self, guard: &'static str) {
        let forgotten = &mut self.forgotten_shared;
        self.fds.retain(|fd, entry| {
            if matches!(entry, Fd::SharedMemory { .. }) {
                forgotten.insert(*fd, guard);
                false
            } else {
                true
            }
        });
    }
}

#[derive(Clone, Copy)]
struct SharedPending {
    image: u64,
    fd: i32,
}

struct PendingOpen {
    path: PathBuf,
    writable: bool,
    flags: i32,
}

/// Both spellings are captured before the command starts; DTrace applies its records later.
#[derive(Clone)]
struct ShimScope {
    run: PathBuf,
    events: PathBuf,
    real_run: PathBuf,
    real_events: PathBuf,
    /// Identities of the run and events directories. A path reached by any spelling is placed by them.
    run_id: (u64, u64),
    events_id: (u64, u64),
}

enum ShimPath {
    Outside,
    Scratch,
    Event(OsString),
}

/// A call whose effect on runtime hook scratch waits for its result, or that could not be placed.
enum ShimPending {
    Destructive(PathBuf),
    Unknown,
}

impl ShimScope {
    fn capture(events: &Path) -> io::Result<Self> {
        let run = events
            .parent()
            .ok_or_else(|| io::Error::other("runtime hook events have no run directory"))?;
        let real_run = std::fs::canonicalize(run)?;
        let real_events = std::fs::canonicalize(events)?;
        if real_events.parent() != Some(real_run.as_path()) {
            return Err(io::Error::other("runtime hook events directory changed"));
        }
        let run_id = identity_of(&real_run)?;
        let events_id = identity_of(&real_events)?;
        Ok(Self {
            run: run.to_path_buf(),
            events: events.to_path_buf(),
            real_run,
            real_events,
            run_id,
            events_id,
        })
    }

    fn known_path(&self, path: &Path) -> ShimPath {
        if let Some(relative) = path
            .strip_prefix(&self.events)
            .ok()
            .or_else(|| path.strip_prefix(&self.real_events).ok())
        {
            let mut parts = relative.components();
            if let (Some(Component::Normal(name)), None) = (parts.next(), parts.next()) {
                return ShimPath::Event(name.to_os_string());
            }
            return ShimPath::Scratch;
        }
        if path.starts_with(&self.run) || path.starts_with(&self.real_run) {
            ShimPath::Scratch
        } else {
            ShimPath::Outside
        }
    }

    /// Places a path by the identity of the directories around it. A firmlink names the same
    /// directory through another spelling, which the canonical paths above do not match.
    fn place_by_identity(&self, location: &Path, follows: bool) -> ShimPath {
        use std::os::unix::fs::MetadataExt;
        let on_scope = |id: (u64, u64)| id == self.events_id || id == self.run_id;
        let leaf = if follows {
            identity_of(location)
        } else {
            std::fs::symlink_metadata(location).map(|metadata| (metadata.dev(), metadata.ino()))
        };
        if leaf.is_ok_and(on_scope) {
            return ShimPath::Scratch;
        }
        for (depth, ancestor) in location.ancestors().skip(1).enumerate() {
            match identity_of(ancestor) {
                Ok(id) if id == self.events_id => {
                    return match (depth, location.file_name()) {
                        (0, Some(name)) => ShimPath::Event(name.to_os_string()),
                        _ => ShimPath::Scratch,
                    };
                }
                Ok(id) if id == self.run_id => return ShimPath::Scratch,
                _ => {}
            }
        }
        ShimPath::Outside
    }

    /// Where a path names after the run, or `Err` when it cannot be placed.
    ///
    /// DTrace reports a path at its call, but the file system is read only after the run. A path
    /// whose names still exist resolves exactly. A directory missing on the way was removed during
    /// the run: a removed directory was a real one, since only a symbolic link can redirect a path,
    /// so its name still places the path. A missing name that the command made into a symbolic
    /// link may have redirected the path when it was used, so that path cannot be placed.
    fn classify(
        &self,
        path: &Path,
        follows: bool,
        links: &HashSet<PathBuf>,
    ) -> Result<ShimPath, ()> {
        let direct = self.known_path(path);
        if !matches!(direct, ShimPath::Outside) {
            return Ok(direct);
        }
        if follows {
            if let Ok(real) = std::fs::canonicalize(path) {
                let resolved = self.known_path(&real);
                if !matches!(resolved, ShimPath::Outside) {
                    return Ok(resolved);
                }
            }
        }
        let name = path.file_name().ok_or(())?;
        let mut missing = Vec::new();
        let mut existing = path.parent().ok_or(())?;
        let canonical = loop {
            match std::fs::canonicalize(existing) {
                Ok(real) => break real,
                Err(_) => {
                    missing.push(existing);
                    existing = existing.parent().ok_or(())?;
                }
            }
        };
        let redirected = missing.iter().any(|gone| {
            links.contains(*gone) || gone.components().any(|part| part == Component::ParentDir)
        });
        if redirected {
            return Err(());
        }
        let mut location = canonical;
        for gone in missing.iter().rev() {
            location.push(gone.file_name().ok_or(())?);
        }
        let placed = location.join(name);
        match self.known_path(&placed) {
            ShimPath::Outside => Ok(self.place_by_identity(&placed, follows)),
            inside => Ok(inside),
        }
    }
}

/// Turns the tracer's lines into a `Trace`. Records are held until `settle`, then applied in
/// timestamp order, so a chdir printed late by one CPU is still applied before a lookup that
/// happened after it.
pub struct Observer {
    root: u32,
    recording: bool,
    allow_network: bool,
    members: HashMap<u32, Member>,
    /// Records for pids not in the tree yet, held until a spawn edge links them.
    pending: HashMap<u32, Vec<(u64, Record)>>,
    queued: Vec<Queued>,
    tied_events: HashSet<(u32, u64)>,
    shared_pending: HashMap<(u32, u64), SharedPending>,
    shared_example_fd: Option<i32>,
    thread_records: u64,
    thread_count: Option<u64>,
    seq: u64,
    trace: Trace,
    events: usize,
    failed: BTreeSet<PathBuf>,
    errnos: BTreeMap<PathBuf, i32>,
    losses: usize,
    loss_reported: bool,
    /// Bounded context from DTrace's ERROR probe, captured only when a probe faults.
    fault_context: Vec<String>,
    raw: Vec<String>,
    spawns: Vec<(u32, u32)>,
    execs: Vec<(u32, PathBuf)>,
    unplaced: BTreeSet<(i32, String)>,
    pending_opens: HashMap<(u32, u64), PendingOpen>,
    /// The paths each call named, until the call's return says whether it failed.
    pending_paths: HashMap<(u32, u64), Vec<PathBuf>>,
    spawn_info: HashMap<(u32, u32), SpawnInfo>,
    follow_writes: HashSet<PathBuf>,
    /// How many calls wrote each path, so a failed call's write can be taken back.
    write_counts: HashMap<PathBuf, u32>,
    /// The writes each call made, until its result says whether it failed.
    pending_writes: HashMap<(u32, u64), Vec<(PathBuf, bool)>>,
    fd_bases: HashSet<PathBuf>,
    census: BTreeMap<String, u64>,
    net_census: BTreeMap<String, u64>,
    /// The first path each system call reported, one per call. A second path (":2") and an
    /// exec line are not calls, so they are not counted.
    reported: BTreeMap<String, u64>,
    network: Vec<String>,
    canonical: HashMap<PathBuf, Option<PathBuf>>,
    shim_scope: Option<ShimScope>,
    /// Calls whose effect on runtime hook scratch waits for their results.
    shim_pending: HashMap<(u32, u64), ShimPending>,
    /// Names the tree made into symbolic links, or renamed to. A path through one of them that is
    /// missing after the run may have been redirected when it was used.
    shim_links: HashSet<PathBuf>,
    saw_agg_end: bool,
    saw_root_exec: bool,
    saw_root_exit: bool,
    saw_stop: bool,
}

impl Observer {
    /// An observer for a diagnostic run: every observation also carries `DIAGNOSTIC_ONLY`.
    pub fn new(root: u32, cwd: &Path) -> Self {
        let mut observer = Self::with_mode(root, cwd, false);
        observer.flag(DIAGNOSTIC_ONLY);
        observer
    }

    /// An observer for a recording run.
    pub fn recording(root: u32, cwd: &Path, allow_network: bool) -> Self {
        let mut observer = Self::with_mode(root, cwd, true);
        observer.allow_network = allow_network;
        observer
    }

    fn recording_with_shim(
        root: u32,
        cwd: &Path,
        allow_network: bool,
        scope: Option<ShimScope>,
    ) -> Self {
        let mut observer = Self::recording(root, cwd, allow_network);
        observer.trace.shim_activity = Some(ShimActivity {
            uncertain: scope.is_none(),
            ..ShimActivity::default()
        });
        observer.shim_scope = scope;
        observer
    }

    fn with_mode(root: u32, cwd: &Path, recording: bool) -> Self {
        let mut members = HashMap::new();
        // The kernel's working directory is the physical one, so the observer starts from it.
        let start = std::fs::canonicalize(cwd).unwrap_or_else(|_| join(Path::new("/"), cwd));
        members.insert(
            root,
            Member {
                cwd: Some(start),
                fds: HashMap::new(),
                forgotten_shared: HashMap::new(),
                thread: None,
                multiple_threads: false,
                image: 0,
                ambiguous: false,
                exited: false,
            },
        );
        Self {
            root,
            recording,
            allow_network: false,
            members,
            pending: HashMap::new(),
            queued: Vec::new(),
            tied_events: HashSet::new(),
            shared_pending: HashMap::new(),
            shared_example_fd: None,
            thread_records: 0,
            thread_count: None,
            seq: 0,
            trace: Trace::default(),
            events: 0,
            failed: BTreeSet::new(),
            errnos: BTreeMap::new(),
            losses: 0,
            loss_reported: false,
            fault_context: Vec::new(),
            raw: Vec::new(),
            spawns: Vec::new(),
            execs: Vec::new(),
            unplaced: BTreeSet::new(),
            pending_opens: HashMap::new(),
            pending_paths: HashMap::new(),
            spawn_info: HashMap::new(),
            follow_writes: HashSet::new(),
            write_counts: HashMap::new(),
            pending_writes: HashMap::new(),
            fd_bases: HashSet::new(),
            census: BTreeMap::new(),
            net_census: BTreeMap::new(),
            reported: BTreeMap::new(),
            network: Vec::new(),
            canonical: HashMap::new(),
            shim_scope: None,
            shim_pending: HashMap::new(),
            shim_links: HashSet::new(),
            saw_agg_end: false,
            saw_root_exec: false,
            saw_root_exit: false,
            saw_stop: false,
        }
    }

    /// A reason from a record, capped so that many distinct lines cannot grow it without bound.
    fn flag(&mut self, reason: impl Into<String>) {
        if self.trace.unsound.len() < MAX_REASONS {
            self.push_reason(reason);
        }
    }

    fn fd_write_unknown(&mut self, fd: i32, guard: &str) {
        self.flag(format!("{FD_WRITE_UNKNOWN} (fd {fd}; guard: {guard})"));
    }

    /// A reason that is always kept: the end-of-run reasons must not be dropped by the cap.
    fn push_reason(&mut self, reason: impl Into<String>) {
        let reason = reason.into();
        if !self.trace.unsound.contains(&reason) {
            self.trace.unsound.push(reason);
        }
    }

    /// One line of tracer output (without its newline). Records are queued; a line that is not
    /// a known record makes the observation unsound.
    pub fn feed(&mut self, line: &str) {
        if line == "READY" {
            return;
        }
        if line == "STOP" {
            self.saw_stop = true;
            return;
        }
        if line == "AGGEND" {
            self.saw_agg_end = true;
            return;
        }
        if line.is_empty() {
            // Not a record. Every record starts with its kind, so an empty line is never a record
            // cut short, and it hides nothing that follows it.
            return;
        }
        if line.starts_with("dtrace:") {
            self.loss(line);
            return;
        }
        if let Some(context) = line.strip_prefix("DFAULT\t") {
            if self.fault_context.len() < 8 {
                let mut shown = String::new();
                for ch in context.chars().take(256) {
                    if ch == '\t' {
                        shown.push(' ');
                    } else if !ch.is_control() {
                        shown.push(ch);
                    }
                }
                self.fault_context.push(shown);
            }
            return;
        }
        let kind = line.split('\t').next().unwrap_or("");
        let limit = match kind {
            "EV" => 8,
            "SHM" => 6,
            "FAIL" => 7,
            "SFA" => 10,
            _ => 10,
        };
        let mut parts = line.splitn(limit, '\t');
        parts.next();
        let rest: Vec<&str> = parts.collect();
        if kind == "THREADCOUNT" {
            match rest.as_slice() {
                [count] if self.thread_count.is_none() => {
                    if let Ok(count) = count.parse() {
                        self.thread_count = Some(count);
                    } else {
                        self.flag("the tracer printed an invalid thread count");
                    }
                }
                _ => self.flag("the tracer printed an invalid thread count"),
            }
            return;
        }
        if matches!(kind, "AGG" | "NETAGG") {
            self.census_line(kind, &rest, line);
            return;
        }
        match self.parse(kind, &rest) {
            Some(Some((ts, pid, record))) => self.queue(ts, pid, record),
            Some(None) => {}
            None => {
                let shown = shown_text(line);
                self.flag(format!(
                    "the tracer printed a line that could not be read: {shown}"
                ));
            }
        }
    }

    fn census_line(&mut self, kind: &str, rest: &[&str], line: &str) {
        let parsed = match rest {
            [name, count] => count.parse::<u64>().ok().map(|count| (*name, count)),
            _ => None,
        };
        match parsed {
            Some((name, count)) => {
                let map = if kind == "AGG" {
                    &mut self.census
                } else {
                    &mut self.net_census
                };
                *map.entry(name.to_owned()).or_default() += count;
            }
            None => {
                let shown = shown_text(line);
                self.flag(format!(
                    "the tracer printed a line that could not be read: {shown}"
                ));
            }
        }
    }

    /// `Some(Some(..))` is a record, `Some(None)` a line that is fine and says nothing, and
    /// `None` a line that cannot be read.
    fn parse(&mut self, kind: &str, rest: &[&str]) -> Option<Option<(u64, u32, Record)>> {
        let number = |text: &str| -> Option<Option<i32>> {
            if text == "-" {
                Some(None)
            } else {
                text.parse::<i32>().ok().map(Some)
            }
        };
        let head = |rest: &[&str]| -> Option<(u64, u32)> {
            let ts = stamp(rest.first()?)?;
            let pid = rest.get(1)?.parse::<u32>().ok()?;
            Some((ts, pid))
        };
        let parsed = match (kind, rest) {
            ("EXECOK", [_, _]) => {
                let (ts, pid) = head(rest)?;
                Some((ts, pid, Record::ExecSuccess))
            }
            ("THREAD", [_, _, tid]) => {
                let (ts, pid) = head(rest)?;
                let tid = tid.parse().ok()?;
                self.thread_records += 1;
                Some((ts, pid, Record::Thread { tid }))
            }
            ("SHMFORGET", [_, _, fd]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::ShmForget {
                        fd: fd.parse().ok()?,
                    },
                ))
            }
            ("FDEND", [_, _, tid]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::FdEnd {
                        tid: tid.parse().ok()?,
                    },
                ))
            }
            ("SPAWN", [_, _, child]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Spawn {
                        child: child.parse().ok()?,
                        tid: None,
                    },
                ))
            }
            ("SPAWNX", [_, _, child, tid]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Spawn {
                        child: child.parse().ok()?,
                        tid: Some(tid.parse().ok()?),
                    },
                ))
            }
            ("EXIT", [_, _]) => {
                let (ts, pid) = head(rest)?;
                Some((ts, pid, Record::Exit))
            }
            ("PTHCHDIR", [_, _]) => {
                let (ts, pid) = head(rest)?;
                Some((ts, pid, Record::PthreadChdirLost))
            }
            ("FCHDIR", [_, _, fd, ret]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Fchdir {
                        fd: fd.parse().ok()?,
                        ret: ret.parse().ok()?,
                    },
                ))
            }
            ("EV", [_, _, op, dirfd, value, len, path]) => {
                let (ts, pid) = head(rest)?;
                let (dirfd, value) = (number(dirfd)?, number(value)?);
                let len = len.parse::<usize>().ok()?;
                if path.len() != len {
                    self.flag(LENGTH_MISMATCH);
                    return Some(None);
                }
                // A call reports its path once, in its first slot. A second path (":2") and
                // an exec line are not calls, so neither is counted.
                if !op.ends_with(":2") && *op != "exec" {
                    *self.reported.entry((*op).to_owned()).or_default() += 1;
                }
                Some((
                    ts,
                    pid,
                    Record::Path {
                        op: (*op).to_owned(),
                        dirfd,
                        value,
                        path: (*path).to_owned(),
                    },
                ))
            }
            ("FAIL", [_, _, errno, entry]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Fail {
                        errno: errno.parse().ok()?,
                        entry: stamp(entry)?,
                    },
                ))
            }
            ("SHM", [_, _, fd, len, name]) => {
                let (ts, pid) = head(rest)?;
                let fd = fd.parse::<i32>().ok()?;
                if fd < 0 || name.len() != len.parse::<usize>().ok()? {
                    self.flag(LENGTH_MISMATCH);
                    return Some(None);
                }
                Some((
                    ts,
                    pid,
                    Record::ShmOpen {
                        fd,
                        name: Arc::from(*name),
                    },
                ))
            }
            ("RET", [_, _, entry, fd]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Ret {
                        entry: stamp(entry)?,
                        fd: fd.parse().ok()?,
                    },
                ))
            }
            ("DUP", [_, _, old, new, operation]) => {
                let (ts, pid) = head(rest)?;
                let is_dup2 = match *operation {
                    "dup2" => true,
                    "dup" | "fcntl" | "fcntl_nocancel" => false,
                    _ => return None,
                };
                Some((
                    ts,
                    pid,
                    Record::Dup {
                        old: old.parse().ok()?,
                        new: new.parse().ok()?,
                        is_dup2,
                    },
                ))
            }
            ("CLOSE", [_, _, fd]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::Close {
                        fd: fd.parse().ok()?,
                    },
                ))
            }
            ("LIST", [_, _, fd]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::List {
                        fd: fd.parse().ok()?,
                    },
                ))
            }
            ("FDW", [_, _, fd, name, tid]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::FdWrite {
                        fd: fd.parse().ok()?,
                        tid: tid.parse().ok()?,
                        kind: match *name {
                            "ftruncate" => FdWriteKind::Truncate,
                            "write" | "write_nocancel" | "writev" | "writev_nocancel" => {
                                FdWriteKind::Sequential
                            }
                            "pwrite" | "pwrite_nocancel" | "pwritev" | "pwritev_nocancel"
                            | "mmap-shared" => FdWriteKind::Positional,
                            "mmap-shared-read-only" => FdWriteKind::SharedMapReadOnly,
                            "clear-append" => FdWriteKind::ClearAppend,
                            _ => FdWriteKind::Metadata,
                        },
                    },
                ))
            }
            ("SFAH", [_, _, tid, size, count, other, aflags]) => {
                let (ts, pid) = head(rest)?;
                Some((
                    ts,
                    pid,
                    Record::SpawnHeader {
                        tid: tid.parse().ok()?,
                        size: size.parse().ok()?,
                        count: count.parse().ok()?,
                        other: *other != "0",
                        aflags: aflags.parse().ok()?,
                    },
                ))
            }
            ("SFA", [_, _, tid, index, action, fd, x, len, path]) => {
                let (ts, pid) = head(rest)?;
                let len = len.parse::<usize>().ok()?;
                // The script's copy stops at STRSIZE - 1 bytes, so a longer path arrives cut
                // short with a declared length that still looks whole.
                if len >= STRSIZE - 1 {
                    self.flag(CUT_OFF);
                    return Some(None);
                }
                if path.len() != len {
                    self.flag(LENGTH_MISMATCH);
                    return Some(None);
                }
                Some((
                    ts,
                    pid,
                    Record::SpawnAction {
                        tid: tid.parse().ok()?,
                        index: index.parse().ok()?,
                        action: Action {
                            kind: action.parse().ok()?,
                            fd: fd.parse().ok()?,
                            x: x.parse().ok()?,
                            path: (*path).to_owned(),
                        },
                    },
                ))
            }
            ("NET", [_, _, family, port, address]) => {
                let (ts, pid) = head(rest)?;
                let _ = family;
                Some((
                    ts,
                    pid,
                    Record::Net {
                        destination: format!("{address}:{port}"),
                    },
                ))
            }
            _ => None,
        };
        parsed.map(Some)
    }

    /// A line DTrace printed about itself on stdout: a loss or an error. Only the first is named;
    /// the rest are counted.
    fn loss(&mut self, line: &str) {
        self.losses += 1;
        if !self.loss_reported {
            self.loss_reported = true;
            self.flag(format!(
                "the tracer reported a loss or error: {}",
                shown_text(line)
            ));
        }
    }

    /// The tracer wrote `lines` lines to its error stream, starting with `first`. Anything there
    /// is a message from DTrace or sudo about a loss or an error, so it is never a clean run.
    pub fn tracer_stderr(&mut self, lines: usize, first: &str) {
        self.losses += lines.max(1);
        let unreadable = first.contains("dtrace: error")
            && first.contains("syscall::")
            && first.contains("invalid address");
        let mut reason =
            String::with_capacity(USER_BUFFER_UNREADABLE.len() + first.len().min(600) + 41);
        if unreadable {
            reason.push_str(USER_BUFFER_UNREADABLE);
            reason.push_str(": ");
        }
        reason.push_str("the tracer wrote to its error stream: ");
        for ch in first
            .chars()
            .filter(|c| !c.is_control() || *c == '\n')
            .take(600)
        {
            if ch == '\n' {
                reason.push_str(" / ");
            } else {
                reason.push(ch);
            }
        }
        for context in &self.fault_context {
            reason.push_str("; DTrace fault context: ");
            reason.push_str(context);
        }
        self.flag(reason);
    }

    fn queue(&mut self, ts: u64, pid: u32, record: Record) {
        if matches!(record, Record::Path { .. }) {
            self.events += 1;
        }
        self.seq += 1;
        self.queued.push(Queued {
            ts,
            seq: self.seq,
            pid,
            record,
        });
    }

    /// Applies records in timestamp order. Equal-time descriptor events are ambiguous.
    pub fn settle(&mut self) {
        let mut queued = std::mem::take(&mut self.queued);
        queued.sort_by_key(|q| (q.ts, !matches!(q.record, Record::Thread { .. }), q.seq));
        let mut last = HashMap::new();
        for q in &queued {
            if matches!(
                q.record,
                Record::Spawn { .. }
                    | Record::ExecSuccess
                    | Record::ShmOpen { .. }
                    | Record::ShmForget { .. }
                    | Record::Ret { .. }
                    | Record::Dup { .. }
                    | Record::Close { .. }
                    | Record::FdWrite { .. }
                    | Record::FdEnd { .. }
            ) && last.insert(q.pid, q.ts) == Some(q.ts)
            {
                self.tied_events.insert((q.pid, q.ts));
            }
        }
        for q in queued {
            self.dispatch(q.pid, q.ts, q.record);
        }
    }

    fn dispatch(&mut self, pid: u32, ts: u64, record: Record) {
        match self.members.get(&pid) {
            Some(member) if !member.exited => self.apply(pid, ts, record),
            Some(_) => self.flag(AFTER_EXIT),
            None => self.pending.entry(pid).or_default().push((ts, record)),
        }
    }

    fn apply(&mut self, pid: u32, ts: u64, record: Record) {
        if self.tied_events.contains(&(pid, ts)) {
            if let Some(member) = self.members.get_mut(&pid) {
                member.ambiguous = true;
            }
        }
        match record {
            Record::Spawn { child, tid } => self.spawn(pid, child, tid),
            Record::Exit => {
                if let Some(fd) = self
                    .shared_pending
                    .iter()
                    .find_map(|((owner, _), pending)| (*owner == pid).then_some(pending.fd))
                {
                    self.fd_write_unknown(fd, "thread guard: process exited before syscall return");
                    self.shared_pending.retain(|(owner, _), _| *owner != pid);
                }
                if let Some(member) = self.members.get_mut(&pid) {
                    member.exited = true;
                }
                if pid == self.root {
                    self.saw_root_exit = true;
                }
            }
            Record::ExecSuccess => {
                if let Some(fd) = self
                    .shared_pending
                    .iter()
                    .find_map(|((owner, _), pending)| (*owner == pid).then_some(pending.fd))
                {
                    self.fd_write_unknown(fd, "thread guard: exec before syscall return");
                    self.shared_pending.retain(|(owner, _), _| *owner != pid);
                }
                if let Some(member) = self.members.get_mut(&pid) {
                    member.forgotten_shared.clear();
                    member.forget_all_shared("exec-success drop");
                    member.thread = None;
                    member.multiple_threads = false;
                    member.image += 1;
                    member.ambiguous = self.tied_events.contains(&(pid, ts));
                }
            }
            Record::Thread { tid } => {
                if let Some(member) = self.members.get_mut(&pid) {
                    match member.thread {
                        None => member.thread = Some(tid),
                        Some(first) if first != tid => member.multiple_threads = true,
                        _ => {}
                    }
                }
            }
            Record::ShmForget { fd } => {
                if let Some(member) = self.members.get_mut(&pid) {
                    if matches!(member.fds.get(&fd), Some(Fd::SharedMemory { .. })) {
                        member.fds.remove(&fd);
                        member.forgotten_shared.insert(fd, "F_SETFD invalidation");
                    }
                }
            }
            Record::FdEnd { tid } => {
                if let Some(pending) = self.shared_pending.remove(&(pid, tid)) {
                    let guard = match self.members.get(&pid) {
                        None => Some("thread guard: process missing"),
                        Some(member) if member.image != pending.image => Some("exec-success drop"),
                        Some(member) if member.ambiguous => Some("thread guard: equal timestamps"),
                        Some(member) if member.multiple_threads => {
                            Some("thread guard: second syscall thread")
                        }
                        Some(member) if member.thread != Some(tid) => {
                            Some("thread guard: missing owning thread")
                        }
                        Some(_) => None,
                    };
                    if let Some(guard) = guard {
                        self.fd_write_unknown(pending.fd, guard);
                    }
                }
            }
            Record::PthreadChdirLost => {
                if let Some(member) = self.members.get_mut(&pid) {
                    member.cwd = None;
                }
                self.flag(PTHREAD_CHDIR_LOST);
            }
            Record::Fchdir { fd, ret } => {
                if ret == 0 {
                    let target = self
                        .members
                        .get(&pid)
                        .and_then(|member| member.fds.get(&fd))
                        .and_then(Fd::file)
                        .map(|entry| entry.path.clone());
                    let cwd = target.map(|path| self.physical(&path));
                    if let Some(member) = self.members.get_mut(&pid) {
                        member.cwd = cwd;
                    }
                }
            }
            Record::Path {
                op,
                dirfd,
                value,
                path,
            } => self.path_event(pid, ts, &op, dirfd, value, &path),
            Record::Fail { errno, entry } => {
                self.shim_pending.remove(&(pid, entry));
                self.pending_opens.remove(&(pid, entry));
                // A call that failed did not write or create anything: the paths it named were
                // only looked at, so they are inputs again.
                for (path, created) in self
                    .pending_writes
                    .remove(&(pid, entry))
                    .unwrap_or_default()
                {
                    if created {
                        if let Some(at) = self.trace.created_dirs.iter().rposition(|p| *p == path) {
                            self.trace.created_dirs.remove(at);
                        }
                    }
                    let count = self.write_counts.entry(path.clone()).or_insert(1);
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        self.trace.written.remove(&path);
                        self.follow_writes.remove(&path);
                    }
                    self.read(path);
                }
                for path in self.pending_paths.remove(&(pid, entry)).unwrap_or_default() {
                    // An error that depends on more than presence is never overwritten by a
                    // later, tolerated one for the same path.
                    let keep = self
                        .errnos
                        .get(&path)
                        .is_some_and(|earlier| !TOLERATED_ERRNO.contains(earlier));
                    if !keep {
                        self.errnos.insert(path.clone(), errno);
                    }
                    self.failed.insert(path);
                }
            }
            Record::Ret { entry, fd } => {
                self.pending_paths.remove(&(pid, entry));
                self.pending_writes.remove(&(pid, entry));
                let open = self.pending_opens.remove(&(pid, entry));
                let source_fd = open
                    .as_ref()
                    .and_then(|open| descriptor_alias(&open.path, open.flags));
                let source = source_fd.and_then(|old| {
                    self.members
                        .get(&pid)
                        .and_then(|member| member.fds.get(&old))
                        .cloned()
                });
                if let Some(open) = &open {
                    if source_fd.is_none() {
                        self.shim_open(&open.path, open.flags);
                    }
                }
                if let Some(member) = self.members.get_mut(&pid) {
                    member.forgotten_shared.remove(&fd);
                    let opened = match (open, source_fd) {
                        (Some(_), Some(_)) => source.filter(|entry| matches!(entry, Fd::File(_))),
                        (Some(open), None) => Some(Fd::File(FileFd {
                            path: open.path,
                            writable: open.writable,
                            append: open.flags & O_APPEND != 0,
                        })),
                        (None, _) => None,
                    };
                    match opened {
                        Some(entry) => {
                            member.fds.insert(fd, entry);
                        }
                        None => {
                            member.fds.remove(&fd);
                        }
                    }
                }
            }
            Record::ShmOpen { fd, name } => {
                if let Some(member) = self.members.get_mut(&pid) {
                    member.forgotten_shared.remove(&fd);
                    member.fds.insert(
                        fd,
                        Fd::SharedMemory {
                            _name: name,
                            duplicated: false,
                        },
                    );
                }
            }
            Record::Dup { old, new, is_dup2 } => {
                if let Some(member) = self.members.get_mut(&pid) {
                    if new < 0 {
                        member.forget_all_shared("failed duplication");
                        return;
                    }
                    if new == old {
                        // `dup2(fd, fd)` is a successful no-op. Any other duplication returns a
                        // fresh descriptor, so the same number means the source was closed and
                        // reused underneath the call: the descriptor is not the one identified.
                        if !is_dup2 {
                            if self.trace.unsound.len() < MAX_REASONS {
                                self.trace.unsound.push(format!(
                                    "{FD_WRITE_UNKNOWN} (fd {new}; guard: ambiguous duplication)"
                                ));
                            }
                            member.fds.remove(&new);
                            member.forgotten_shared.insert(new, "ambiguous duplication");
                        }
                        return;
                    }
                    member.forgotten_shared.remove(&new);
                    match member.fds.get(&old).cloned() {
                        Some(Fd::SharedMemory { .. })
                            if member.thread.is_none()
                                || member.multiple_threads
                                || member.ambiguous =>
                        {
                            if self.trace.unsound.len() < MAX_REASONS {
                                self.trace.unsound.push(format!(
                                    "{FD_WRITE_UNKNOWN} (fd {new}; guard: ambiguous duplication)"
                                ));
                            }
                            member.fds.remove(&new);
                            member.forgotten_shared.insert(new, "ambiguous duplication");
                        }
                        Some(Fd::SharedMemory { _name, .. }) => {
                            member.fds.insert(
                                new,
                                Fd::SharedMemory {
                                    _name,
                                    duplicated: true,
                                },
                            );
                        }
                        Some(entry) => {
                            member.fds.insert(new, entry);
                        }
                        None => {
                            member.fds.remove(&new);
                        }
                    }
                }
            }
            Record::Close { fd } => {
                if let Some(member) = self.members.get_mut(&pid) {
                    match member.fds.remove(&fd) {
                        Some(Fd::SharedMemory { .. }) => {
                            member.forgotten_shared.insert(fd, "close-entry drop");
                        }
                        Some(Fd::File(_)) => {
                            member.forgotten_shared.remove(&fd);
                        }
                        None => {}
                    }
                }
            }
            Record::List { fd } => {
                let entry = self
                    .members
                    .get(&pid)
                    .and_then(|member| member.fds.get(&fd))
                    .and_then(Fd::file)
                    .cloned();
                match entry {
                    Some(entry) => {
                        let touch = self.trace.touched.entry(entry.path).or_default();
                        touch.read = true;
                        touch.listed = true;
                    }
                    None => self.flag(LIST_UNKNOWN),
                }
            }
            Record::FdWrite { fd, kind, tid } => {
                let entry = self
                    .members
                    .get(&pid)
                    .and_then(|member| member.fds.get(&fd));
                if let Some(Fd::SharedMemory { duplicated, .. }) = entry {
                    let duplicated = *duplicated;
                    if matches!(kind, FdWriteKind::SharedMapReadOnly) {
                        self.shared_example_fd.get_or_insert(fd);
                        let guard = match self.members.get(&pid) {
                            Some(member) if member.ambiguous => {
                                Some("thread guard: equal timestamps")
                            }
                            Some(member)
                                if duplicated
                                    && (member.thread.is_none() || member.multiple_threads) =>
                            {
                                Some("ambiguous duplication")
                            }
                            _ => None,
                        };
                        if let Some(guard) = guard {
                            self.fd_write_unknown(fd, guard);
                        }
                    } else if matches!(
                        kind,
                        FdWriteKind::Positional | FdWriteKind::Sequential | FdWriteKind::Truncate
                    ) {
                        self.shared_example_fd.get_or_insert(fd);
                        let image = self
                            .members
                            .get(&pid)
                            .map(|member| member.image)
                            .unwrap_or(0);
                        if self
                            .shared_pending
                            .insert((pid, tid), SharedPending { image, fd })
                            .is_some()
                        {
                            self.fd_write_unknown(fd, "thread guard: overlapping operations");
                        }
                    } else {
                        self.fd_write_unknown(fd, "shared-memory operation outside the exemption");
                    }
                } else {
                    let entry = entry.and_then(Fd::file).cloned();
                    match (entry, kind) {
                        (Some(entry), FdWriteKind::Metadata) => {
                            if !entry.writable {
                                self.write(entry.path, false);
                            }
                        }
                        (Some(entry), FdWriteKind::Truncate) => {
                            self.shim_destructive(&entry.path, true, None);
                            if !entry.writable {
                                self.write(entry.path, false);
                            }
                        }
                        (Some(entry), FdWriteKind::Sequential) if !entry.append => {
                            self.shim_stream_destructive(&entry.path);
                        }
                        (
                            Some(entry),
                            FdWriteKind::Positional
                            | FdWriteKind::ClearAppend
                            | FdWriteKind::SharedMapReadOnly,
                        ) => {
                            self.shim_stream_destructive(&entry.path);
                        }
                        (
                            None,
                            FdWriteKind::Metadata
                            | FdWriteKind::Truncate
                            | FdWriteKind::Positional
                            | FdWriteKind::SharedMapReadOnly,
                        ) => {
                            let guard = self
                                .members
                                .get(&pid)
                                .and_then(|member| member.forgotten_shared.get(&fd))
                                .copied()
                                .unwrap_or("unknown fd");
                            self.fd_write_unknown(fd, guard);
                        }
                        _ => {}
                    }
                }
            }
            Record::SpawnHeader {
                tid,
                size,
                count,
                other,
                aflags,
            } => {
                // A spawn that replaces the calling process has no child to follow, so its file
                // actions would apply to a process whose state this tracer still holds as before.
                if aflags & POSIX_SPAWN_SETEXEC != 0 {
                    self.flag(SPAWN_SETEXEC);
                }
                self.spawn_info.insert(
                    (pid, tid),
                    SpawnInfo {
                        size,
                        count,
                        other,
                        aflags,
                        actions: BTreeMap::new(),
                    },
                );
            }
            Record::SpawnAction { tid, index, action } => {
                if let Some(info) = self.spawn_info.get_mut(&(pid, tid)) {
                    info.actions.insert(index, action);
                }
            }
            Record::Net { destination } => {
                if self.network.len() < 8 && !self.network.contains(&destination) {
                    self.network.push(destination);
                }
            }
        }
    }

    /// The physical form of a directory path, when the file system still has it.
    fn physical(&mut self, path: &Path) -> PathBuf {
        if let Some(known) = self.canonical.get(path) {
            return known.clone().unwrap_or_else(|| path.to_path_buf());
        }
        let found = std::fs::canonicalize(path).ok();
        self.canonical.insert(path.to_path_buf(), found.clone());
        found.unwrap_or_else(|| path.to_path_buf())
    }

    /// A new process. A child of fork has its parent's working directory and descriptors. A
    /// child of posix_spawn has them after the file actions the call asked for.
    fn spawn(&mut self, parent: u32, child: u32, tid: Option<u32>) {
        let mut forgotten_shared = HashMap::new();
        let (mut cwd, mut fds) = match self.members.get(&parent) {
            Some(member) => {
                let mut fds = member.fds.clone();
                if tid.is_some()
                    || member.multiple_threads
                    || member.ambiguous
                    || member.thread.is_none()
                {
                    let guard = if tid.is_some() {
                        "spawn inheritance drop"
                    } else {
                        "thread guard: unsafe fork inheritance"
                    };
                    fds.retain(|fd, entry| {
                        if matches!(entry, Fd::SharedMemory { .. }) {
                            forgotten_shared.insert(*fd, guard);
                            false
                        } else {
                            true
                        }
                    });
                }
                (member.cwd.clone(), fds)
            }
            None => (None, HashMap::new()),
        };
        // Failed spawns can leave a header but no child or action records. Validate the
        // action count only when SPAWNX links the header to a child.
        if let Some(tid) = tid {
            match self.spawn_info.remove(&(parent, tid)) {
                Some(info) => self.file_actions(parent, &info, &mut cwd, &mut fds),
                None => {
                    // The call was not described: the child's state cannot be stated.
                    cwd = None;
                    fds.clear();
                    self.flag(SPAWN_ACTIONS);
                }
            }
        }
        forgotten_shared.retain(|fd, _| !fds.contains_key(fd));
        if self.members.get(&child).is_some_and(|m| !m.exited) {
            self.flag(PID_REUSED);
        }
        self.members.insert(
            child,
            Member {
                cwd,
                fds,
                forgotten_shared,
                thread: None,
                multiple_threads: false,
                image: 0,
                ambiguous: false,
                exited: false,
            },
        );
        self.spawns.push((parent, child));
        if let Some(held) = self.pending.remove(&child) {
            for (ts, record) in held {
                self.apply(child, ts, record);
            }
        }
    }

    /// Applies a spawn's file actions, in order, to the child's working directory and descriptors.
    /// An action this tracer cannot read leaves the child's state unknown and the run unsound.
    fn file_actions(
        &mut self,
        parent: u32,
        info: &SpawnInfo,
        cwd: &mut Option<PathBuf>,
        fds: &mut HashMap<i32, Fd>,
    ) {
        if info.aflags & POSIX_SPAWN_SETEXEC != 0 {
            self.flag(SPAWN_SETEXEC);
        }
        if info.other {
            self.flag(SPAWN_OTHER);
        }
        let expected = 8 + script::ACTION_SIZE as i64 * info.count;
        let complete = info.count >= 0
            && info.count as usize <= script::MAX_ACTIONS
            && (info.size == 0 && info.count == 0 || info.size == expected)
            && info.actions.len() as i64 == info.count;
        if !complete {
            *cwd = None;
            fds.clear();
            self.flag(SPAWN_ACTIONS);
            return;
        }
        for action in info.actions.values() {
            match action.kind {
                // PSFA_OPEN: the child opens a path before it runs.
                0 => {
                    let resolved = self.resolve_in(cwd.as_deref(), fds, None, &action.path);
                    let flags = action.x;
                    match resolved {
                        Some(path) => {
                            if let Some(old) = descriptor_alias(&path, flags) {
                                match fds
                                    .get(&old)
                                    .filter(|entry| matches!(entry, Fd::File(_)))
                                    .cloned()
                                {
                                    Some(entry) => {
                                        fds.insert(action.fd, entry);
                                    }
                                    None => {
                                        fds.remove(&action.fd);
                                    }
                                }
                                continue;
                            }
                            let writable = open_writable(flags);
                            let writes = writable || flags & (O_APPEND | O_CREAT | O_TRUNC) != 0;
                            self.shim_spawned_open(&path, flags);
                            if writes {
                                self.write(path.clone(), open_follows(flags));
                            } else {
                                self.content(path.clone(), flags & O_DIRECTORY != 0);
                            }
                            fds.insert(
                                action.fd,
                                Fd::File(FileFd {
                                    path,
                                    writable,
                                    append: flags & O_APPEND != 0,
                                }),
                            );
                        }
                        None => {
                            fds.remove(&action.fd);
                        }
                    }
                }
                // PSFA_CLOSE
                1 => {
                    fds.remove(&action.fd);
                }
                // PSFA_DUP2: descriptor `fd` becomes descriptor `x`.
                2 => match fds.get(&action.fd).cloned() {
                    Some(entry) => {
                        fds.insert(action.x, entry);
                    }
                    None => {
                        fds.remove(&action.x);
                    }
                },
                // PSFA_INHERIT
                3 => {}
                // PSFA_FILEPORT_DUP2: a descriptor made from a Mach port is unknown.
                4 => {
                    fds.remove(&action.x);
                }
                // PSFA_CHDIR
                5 => {
                    *cwd = self
                        .resolve_in(cwd.as_deref(), fds, None, &action.path)
                        .map(|path| self.physical(&path));
                    if let Some(path) = cwd.clone() {
                        self.read(path);
                    }
                }
                // PSFA_FCHDIR
                6 => {
                    *cwd = fds
                        .get(&action.fd)
                        .and_then(Fd::file)
                        .map(|entry| entry.path.clone());
                    *cwd = cwd.clone().map(|path| self.physical(&path));
                }
                _ => {
                    *cwd = None;
                    fds.clear();
                    self.flag(SPAWN_ACTIONS);
                    return;
                }
            }
        }
        let _ = parent;
    }

    fn path_event(
        &mut self,
        pid: u32,
        ts: u64,
        op: &str,
        dirfd: Option<i32>,
        value: Option<i32>,
        path: &str,
    ) {
        if path.len() >= STRSIZE - 1 {
            self.flag(CUT_OFF);
            return;
        }
        if path.is_empty() {
            return;
        }
        let Some(resolved) = self.resolve(pid, dirfd, path) else {
            return;
        };
        if self.pending_paths.len() >= MAX_PENDING_CALLS {
            self.pending_paths.clear();
            self.flag(TOO_MANY_CALLS);
        }
        // Two calls that began at one instant in one process cannot be told apart in the
        // records, so a failure could be matched to the wrong call.
        if self.recording
            && !op.ends_with(":2")
            && self
                .pending_paths
                .get(&(pid, ts))
                .is_some_and(|paths| !paths.is_empty())
        {
            self.flag(SAME_INSTANT);
        }
        self.pending_paths
            .entry((pid, ts))
            .or_default()
            .push(resolved.clone());
        let key = (pid, ts);
        let syscall = op.strip_suffix(":2").unwrap_or(op);
        if matches!(syscall, "symlink" | "symlinkat")
            || (op.ends_with(":2") && matches!(syscall, "rename" | "renameat" | "renameatx_np"))
        {
            self.shim_links.insert(resolved.clone());
        }
        if matches!(
            syscall,
            "unlink"
                | "unlinkat"
                | "rmdir"
                | "rename"
                | "renameat"
                | "renameatx_np"
                | "truncate"
                | "link"
                | "linkat"
                | "symlink"
                | "symlinkat"
        ) {
            let source = !op.ends_with(":2");
            let follows = syscall == "truncate"
                || (source
                    && match syscall {
                        "link" => true,
                        "linkat" => match value {
                            Some(flags) => flags & AT_SYMLINK_FOLLOW != 0,
                            None => {
                                if let Some(activity) = &mut self.trace.shim_activity {
                                    activity.uncertain = true;
                                }
                                false
                            }
                        },
                        _ => false,
                    });
            self.shim_destructive(&resolved, follows, Some(key));
        }
        let op = canonical_op(op);
        let op = op.as_str();
        match op {
            "stat" | "lstat" | "access" | "getattrlist" | "readlink" | "rd" => {
                self.read(resolved);
            }
            "exec" => {
                if pid == self.root {
                    self.saw_root_exec = true;
                }
                self.execs.push((pid, resolved.clone()));
                self.content(resolved, false);
            }
            "open" | "openat" => {
                let flags = value.unwrap_or(0);
                let writable = open_writable(flags);
                let writes = writable || flags & (O_APPEND | O_CREAT | O_TRUNC) != 0;
                let source = descriptor_alias(&resolved, flags).and_then(|old| {
                    self.members
                        .get(&pid)
                        .and_then(|member| member.fds.get(&old))
                        .cloned()
                });
                if matches!(source, Some(Fd::SharedMemory { .. })) {
                    self.flag(DESCRIPTOR_UNKNOWN);
                } else {
                    let file = source.as_ref().and_then(Fd::file);
                    let observed = file.map_or(&resolved, |entry| &entry.path);
                    if file.map_or(writes, |entry| entry.writable) {
                        self.write_at(key, observed.clone(), open_follows(flags), false);
                    } else {
                        self.content(observed.clone(), flags & O_DIRECTORY != 0);
                    }
                }
                let previous = self.pending_opens.insert(
                    (pid, ts),
                    PendingOpen {
                        path: resolved,
                        flags,
                        writable,
                    },
                );
                if previous.is_some() {
                    self.flag(SAME_INSTANT);
                }
            }
            "chdir" => {
                self.read(resolved.clone());
                if value == Some(-1) {
                    self.failed.insert(resolved);
                } else if value == Some(0) {
                    let cwd = self.physical(&resolved);
                    if let Some(member) = self.members.get_mut(&pid) {
                        member.cwd = Some(cwd);
                    }
                }
            }
            "mkdir" => {
                self.trace.created_dirs.push(resolved.clone());
                self.write_at(key, resolved, false, true);
            }
            "rmdir" | "unlink" | "renamefrom" | "renameto" => {
                self.write_at(key, resolved, false, false)
            }
            "wr" => {
                let follows = !matches!(syscall, "symlink" | "symlinkat" | "link" | "linkat");
                self.write_at(key, resolved, follows, false);
            }
            _ => self.flag(format!(
                "the tracer printed an operation this parser does not know: {}",
                shown_text(op)
            )),
        }
    }

    /// A call that may destroy runtime hook scratch. A call that has a result waits for it: the
    /// call may have failed, and a failed call destroyed nothing.
    fn shim_destructive(&mut self, path: &Path, follows: bool, key: Option<(u32, u64)>) {
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let pending = match scope.classify(path, follows, &self.shim_links) {
            Ok(ShimPath::Scratch | ShimPath::Event(_)) => {
                ShimPending::Destructive(path.to_path_buf())
            }
            Ok(ShimPath::Outside) => return,
            Err(()) => ShimPending::Unknown,
        };
        match key {
            Some(key) => {
                self.shim_pending.insert(key, pending);
            }
            None => {
                let Some(activity) = &mut self.trace.shim_activity else {
                    return;
                };
                match pending {
                    ShimPending::Destructive(path) => {
                        activity.destructive_paths.insert(path);
                    }
                    ShimPending::Unknown => activity.uncertain = true,
                }
            }
        }
    }

    /// A successful exclusive create starts a stream; other writable opens must preserve it.
    fn shim_open(&mut self, path: &Path, flags: i32) {
        let writable = open_writable(flags);
        if !writable && flags & (O_CREAT | O_TRUNC) == 0 {
            return;
        }
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let location = scope.classify(path, open_follows(flags), &self.shim_links);
        let Some(activity) = &mut self.trace.shim_activity else {
            return;
        };
        let exclusive = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
        match location {
            Ok(ShimPath::Event(name)) => {
                let started = activity.event_writes.contains_key(&name);
                if (exclusive && started)
                    || (!exclusive && (flags & O_TRUNC != 0 || (writable && flags & O_APPEND == 0)))
                {
                    activity.destructive_paths.insert(path.to_path_buf());
                }
                if exclusive {
                    activity.event_writes.entry(name).or_default();
                }
            }
            Ok(ShimPath::Scratch) => {
                if flags & O_TRUNC != 0 && !exclusive {
                    activity.destructive_paths.insert(path.to_path_buf());
                }
            }
            Ok(ShimPath::Outside) => {}
            Err(()) => activity.uncertain = true,
        }
    }

    /// An in-place data write damages an event stream, but not an unrelated auxiliary file.
    fn shim_stream_destructive(&mut self, path: &Path) {
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let placement = scope.classify(path, true, &self.shim_links);
        let Some(activity) = &mut self.trace.shim_activity else {
            return;
        };
        match placement {
            Ok(ShimPath::Event(_)) => {
                activity.destructive_paths.insert(path.to_path_buf());
            }
            Err(()) => activity.uncertain = true,
            _ => {}
        }
    }

    /// A file action of a spawn opens its path in the child, and the spawn may fail before that
    /// open runs. No result reaches the tracer, so an open of scratch cannot be counted as done.
    fn shim_spawned_open(&mut self, path: &Path, flags: i32) {
        if !open_writable(flags) && flags & (O_CREAT | O_TRUNC) == 0 {
            return;
        }
        let Some(scope) = &self.shim_scope else {
            return;
        };
        let inside = !matches!(
            scope.classify(path, open_follows(flags), &self.shim_links),
            Ok(ShimPath::Outside)
        );
        if inside {
            if let Some(activity) = &mut self.trace.shim_activity {
                activity.uncertain = true;
            }
        }
    }

    fn read(&mut self, path: PathBuf) {
        self.trace.touched.entry(path).or_default().read = true;
    }

    /// A path opened for its content (or executed). A directory is looked at, not read.
    fn content(&mut self, path: PathBuf, directory: bool) {
        let touch: &mut Touch = self.trace.touched.entry(path).or_default();
        touch.read = true;
        touch.content |= !directory;
    }

    /// A write a system call made, kept until the call's result says it did not fail.
    fn write_at(&mut self, key: (u32, u64), path: PathBuf, follows: bool, created: bool) {
        self.pending_writes
            .entry(key)
            .or_default()
            .push((path.clone(), created));
        self.write(path, follows);
    }

    fn write(&mut self, path: PathBuf, follows: bool) {
        *self.write_counts.entry(path.clone()).or_insert(0) += 1;
        if follows {
            self.follow_writes.insert(path.clone());
        }
        self.trace.written.insert(path);
    }

    fn resolve(&mut self, pid: u32, dirfd: Option<i32>, path: &str) -> Option<PathBuf> {
        let (cwd, entry) = match self.members.get(&pid) {
            Some(member) => (
                member.cwd.clone(),
                dirfd
                    .filter(|fd| *fd != AT_FDCWD)
                    .map(|fd| member.fds.get(&fd).and_then(Fd::file).cloned()),
            ),
            None => (None, None),
        };
        if path.starts_with('/') {
            return Some(join(Path::new("/"), Path::new(path)));
        }
        if let Some(entry) = entry {
            return match entry {
                Some(entry) => {
                    let base = self.physical(&entry.path);
                    self.fd_bases.insert(base.clone());
                    Some(join(&base, Path::new(path)))
                }
                None => {
                    self.unplaced
                        .insert((dirfd.unwrap_or(AT_FDCWD), path.to_owned()));
                    self.flag(DESCRIPTOR_UNKNOWN);
                    None
                }
            };
        }
        match cwd {
            Some(cwd) => Some(join(&cwd, Path::new(path))),
            None => {
                self.flag(UNKNOWN_CWD);
                None
            }
        }
    }

    /// `resolve` for a process that does not exist yet: its working directory and descriptors
    /// are given.
    fn resolve_in(
        &mut self,
        cwd: Option<&Path>,
        fds: &HashMap<i32, Fd>,
        dirfd: Option<i32>,
        path: &str,
    ) -> Option<PathBuf> {
        if path.starts_with('/') {
            return Some(join(Path::new("/"), Path::new(path)));
        }
        if let Some(fd) = dirfd.filter(|fd| *fd != AT_FDCWD) {
            let entry = fds.get(&fd).and_then(Fd::file)?;
            let base = self.physical(&entry.path);
            self.fd_bases.insert(base.clone());
            return Some(join(&base, Path::new(path)));
        }
        match cwd {
            Some(cwd) => Some(join(cwd, Path::new(path))),
            None => {
                self.flag(UNKNOWN_CWD);
                None
            }
        }
    }

    /// The observation, once the tracer's output has ended.
    pub fn finish(mut self, status: i32) -> Diagnostic {
        self.settle();
        if let Some(fd) = self
            .shared_pending
            .values()
            .next()
            .map(|pending| pending.fd)
        {
            self.fd_write_unknown(fd, "thread guard: missing syscall return");
        }
        if let Some(fd) = self
            .shared_example_fd
            .filter(|_| self.thread_count != Some(self.thread_records))
        {
            self.fd_write_unknown(fd, "thread guard: incomplete thread census");
        }
        let unresolved_scratch = self.shim_scope.as_ref().is_some_and(|scope| {
            self.pending_opens.iter().any(|((pid, _), open)| {
                if !open_writable(open.flags) && open.flags & (O_CREAT | O_TRUNC) == 0 {
                    return false;
                }
                let path = match descriptor_alias(&open.path, open.flags) {
                    Some(old) => match self
                        .members
                        .get(pid)
                        .and_then(|member| member.fds.get(&old))
                    {
                        Some(Fd::File(entry)) => &entry.path,
                        Some(Fd::SharedMemory { .. }) => return true,
                        None => return true,
                    },
                    None => &open.path,
                };
                !matches!(
                    scope.classify(path, open_follows(open.flags), &self.shim_links),
                    Ok(ShimPath::Outside)
                )
            })
        });
        if let Some(activity) = &mut self.trace.shim_activity {
            activity.uncertain |= unresolved_scratch;
            for pending in std::mem::take(&mut self.shim_pending).into_values() {
                match pending {
                    ShimPending::Destructive(path) => {
                        activity.destructive_paths.insert(path);
                    }
                    ShimPending::Unknown => activity.uncertain = true,
                }
            }
        }
        if self.losses == 0 && !self.fault_context.is_empty() {
            self.losses += 1;
            self.push_reason(format!(
                "the tracer reported a probe fault: {}",
                self.fault_context[0]
            ));
        }
        if !self.saw_root_exit {
            self.push_reason(ROOT_EXIT_UNSEEN);
        }
        if !self.saw_stop {
            self.push_reason(NO_CLEAN_STOP);
        }
        let unlinked = self.pending.len();
        if unlinked > 0 {
            self.push_reason(format!(
                "{unlinked} process(es) touched paths without a spawn edge from the command"
            ));
        }
        if self.members.values().any(|m| !m.exited) {
            self.push_reason(STILL_RUNNING);
        }
        if !self.saw_agg_end {
            self.push_reason(CENSUS_MISSING);
        }
        self.judge_census();
        if self.recording {
            self.judge_lookups();
        }
        self.trace.status = status;
        Diagnostic {
            processes: self.members.len(),
            events: self.events,
            failed: self.failed,
            errnos: self.errnos,
            losses: self.losses,
            raw: self.raw,
            spawns: self.spawns,
            execs: self.execs,
            unplaced: self.unplaced,
            follow_writes: self.follow_writes,
            fd_bases: self.fd_bases,
            network: self.network,
            started: None,
            trace: self.trace,
        }
    }

    /// Every system call the tree made that the program does not model makes the run unsound,
    /// and so does a use of the network unless it is allowed.
    fn judge_census(&mut self) {
        let mut unmodelled: Vec<&String> = Vec::new();
        let mut network: Vec<&String> = Vec::new();
        for (name, count) in &self.census {
            if *count == 0 {
                continue;
            }
            match script::classify(name) {
                script::Class::Known => {}
                script::Class::Network => network.push(name),
                script::Class::Unmodelled => unmodelled.push(name),
            }
        }
        let socket_calls = self.net_census.values().any(|count| *count > 0);
        let mut reasons = Vec::new();
        if self.recording && self.saw_agg_end {
            // The calls the tree made bound the events the tracer may report: an event with no
            // call behind it is a record that cannot be trusted. Failed calls are counted too,
            // so only this direction can be checked exactly.
            let calls = |names: &[&str]| -> u64 {
                names
                    .iter()
                    .map(|name| self.census.get(*name).copied().unwrap_or(0))
                    .sum()
            };
            let exec_calls = calls(&["execve", "__mac_execve", "posix_spawn"]);
            let spawn_calls = calls(&["fork", "vfork", "posix_spawn"]);
            if self.execs.len() as u64 > exec_calls {
                reasons.push(format!(
                    "the tracer reported {} exec(s) for {exec_calls} exec call(s)",
                    self.execs.len()
                ));
            }
            if self.spawns.len() as u64 > spawn_calls {
                reasons.push(format!(
                    "the tracer reported {} child process(es) for {spawn_calls} fork or spawn call(s)",
                    self.spawns.len()
                ));
            }
            // Every call that reports a path reports exactly one. A call with no path is a NULL
            // path or a return the tracer never saw, and a path with no call behind it is not
            // trusted. The census counts calls by name with no argument test, so it sees both.
            let names: BTreeSet<&str> = self
                .census
                .keys()
                .chain(self.reported.keys())
                .map(String::as_str)
                .filter(|name| script::op_of(name, 0).is_some() || *name == "chdir")
                .collect();
            let (mut missing, mut extra) = (0u64, 0u64);
            let mut unreported: Vec<&str> = Vec::new();
            let mut unmatched: Vec<&str> = Vec::new();
            for name in names {
                let made = self.census.get(name).copied().unwrap_or(0);
                let seen = self.reported.get(name).copied().unwrap_or(0);
                if made > seen {
                    missing += made - seen;
                    unreported.push(name);
                } else if seen > made {
                    extra += seen - made;
                    unmatched.push(name);
                }
            }
            if missing > 0 {
                reasons.push(format!(
                    "it made {missing} call(s) to {} whose path the tracer did not report",
                    Self::call_list(&unreported)
                ));
            }
            if extra > 0 {
                reasons.push(format!(
                    "the tracer reported {extra} path(s) for {} that no call in the tree made",
                    Self::call_list(&unmatched)
                ));
            }
            if !self.saw_root_exec {
                reasons.push(NO_ROOT_EXEC.to_owned());
            }
        }
        if !unmodelled.is_empty() {
            let named: Vec<&str> = unmodelled
                .iter()
                .take(MAX_NAMED_CALLS)
                .map(|name| name.as_str())
                .collect();
            let more = unmodelled.len().saturating_sub(MAX_NAMED_CALLS);
            let tail = if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            };
            reasons.push(format!(
                "it made system calls this tracer does not model: {}{tail}",
                named.join(", ")
            ));
        }
        if (!network.is_empty() || socket_calls) && !self.allow_network {
            let named: Vec<&str> = network.iter().map(|name| name.as_str()).collect();
            let destination = if self.network.is_empty() {
                String::new()
            } else {
                format!(" (connect to {})", self.network.join(", "))
            };
            let calls = if named.is_empty() {
                "a socket".to_owned()
            } else {
                named.join(", ")
            };
            reasons.push(format!(
                "it used the network or a local service through {calls}{destination}, whose behavior a file trace cannot see; pass --allow-network to record it anyway"
            ));
        }
        for reason in reasons {
            self.push_reason(reason);
        }
    }

    /// The first few call names a reason lists, then how many more there are.
    fn call_list(names: &[&str]) -> String {
        let named: Vec<&str> = names.iter().take(MAX_NAMED_CALLS).copied().collect();
        let more = names.len().saturating_sub(MAX_NAMED_CALLS);
        let tail = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        format!("{}{tail}", named.join(", "))
    }

    /// A lookup that failed for a reason other than absence depended on something a proof does
    /// not record, such as a permission.
    fn judge_lookups(&mut self) {
        let bad: Vec<(PathBuf, i32)> = self
            .errnos
            .iter()
            .filter(|(_, errno)| !TOLERATED_ERRNO.contains(errno))
            .map(|(path, errno)| (path.clone(), *errno))
            .take(3)
            .collect();
        for (path, errno) in bad {
            self.push_reason(format!(
                "a lookup of {} failed with error {errno}, which depends on more than the file's presence",
                shown_text(&path.to_string_lossy())
            ));
        }
    }
}

/// The operation a record names: the observer's own words, or a system call name the program
/// printed (`rename` for the first path, `rename:2` for the second).
fn canonical_op(op: &str) -> String {
    const OWN: &[&str] = &[
        "stat",
        "lstat",
        "access",
        "getattrlist",
        "readlink",
        "rd",
        "exec",
        "open",
        "openat",
        "chdir",
        "mkdir",
        "rmdir",
        "unlink",
        "renamefrom",
        "renameto",
        "wr",
    ];
    if OWN.contains(&op) {
        return op.to_owned();
    }
    let (name, slot) = match op.strip_suffix(":2") {
        Some(name) => (name, 1),
        None => (op, 0),
    };
    script::op_of(name, slot).map_or_else(|| op.to_owned(), str::to_owned)
}

fn open_writable(flags: i32) -> bool {
    matches!(flags & (O_WRONLY | O_RDWR), O_WRONLY | O_RDWR)
}

fn open_follows(flags: i32) -> bool {
    flags & (O_NOFOLLOW | O_SYMLINK) == 0 && !(flags & O_CREAT != 0 && flags & O_EXCL != 0)
}

fn descriptor_alias(path: &Path, flags: i32) -> Option<i32> {
    if !open_follows(flags) {
        return None;
    }
    match path.to_str()? {
        "/dev/stdin" => Some(0),
        "/dev/stdout" => Some(1),
        "/dev/stderr" => Some(2),
        name => name
            .strip_prefix("/dev/fd/")?
            .parse::<i32>()
            .ok()
            .filter(|fd| *fd >= 0),
    }
}

/// A timestamp `seconds.nanoseconds` as nanoseconds, or `None` when it is not one.
fn stamp(text: &str) -> Option<u64> {
    let Some((seconds, nanos)) = text.split_once('.') else {
        return text.parse().ok();
    };
    let seconds: u64 = seconds.parse().ok()?;
    let nanos: u64 = nanos.parse().ok()?;
    seconds.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// Text for a reason: control characters removed and the length capped.
fn shown_text(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(120).collect()
}

/// The device and inode of a path, following symbolic links.
fn identity_of(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.dev(), metadata.ino()))
}

/// `path` joined to `base` with `.` dropped. `..` stays: a name before it may be a symbolic link,
/// and the recorder resolves the whole path against the file system after the run.
fn join(base: &Path, path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::RootDir => out.push("/"),
            Component::CurDir | Component::Prefix(_) => {}
            // `..` is applied here only where the name before it is a real directory: through a
            // symbolic link it leads somewhere else, so it stays for the recorder to resolve.
            Component::ParentDir => {
                let real_dir =
                    std::fs::symlink_metadata(&out).is_ok_and(|md| md.file_type().is_dir());
                if !real_dir {
                    out.push("..");
                } else if out != Path::new("/") {
                    out.pop();
                }
            }
            Component::Normal(name) => out.push(name),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}
fn make_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((high_cloexec(read)?, high_cloexec(write)?))
}

/// A duplicate at fd 10 or above that closes on exec, so only the fd the wrapper gets leaks in.
fn high_cloexec(fd: OwnedFd) -> io::Result<OwnedFd> {
    let moved = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if moved < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(moved) })
}

fn sudo_usable() -> bool {
    Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn dtrace_command() -> Command {
    let mut command = Command::new("sudo");
    command.args([
        "-n",
        "/bin/sh",
        "-c",
        "echo \"TRACER $$\"; exec /usr/sbin/dtrace -q -s /dev/stdin \"$0\"",
    ]);
    command
}

/// Signals the DTrace process through sudo. sudo's no-pty relay drops signals that come from its
/// parent's process group, so a signal sent by stoop itself never reaches DTrace; a root `kill`
/// does. Best effort: whether DTrace stopped is checked separately.
fn signal_tracer(pid: u32, signal: &str) {
    let _ = Command::new("sudo")
        .args(["-n", "/bin/kill", signal, &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Whether the DTrace process still exists. Checked with `kill(pid, 0)` and no sudo: sudo only
/// signals, because `sudo -n` can refuse (an expired credential) and then exits 1 exactly as it
/// does when the process is gone, which would read a refusal as "stopped". EPERM means the
/// process exists and belongs to root, so it counts as alive; only ESRCH is gone.
fn tracer_alive(pid: u32) -> bool {
    // SAFETY: signal 0 only tests whether the pid exists.
    if unsafe { libc::kill(pid as i32, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

/// The system calls this host's DTrace can probe. A program that names a probe the host lacks
/// does not compile, so the program is built from this list.
fn available_syscalls() -> io::Result<std::collections::BTreeSet<String>> {
    let output = Command::new("sudo")
        .args(["-n", "/usr/sbin/dtrace", "-l", "-P", "syscall"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(
            "DTrace could not list its system call probes",
        ));
    }
    let available = script::parse_available(&String::from_utf8_lossy(&output.stdout));
    if available.is_empty() {
        return Err(io::Error::other("DTrace lists no system call probes"));
    }
    Ok(available)
}

/// Runs `argv` once under DTrace and returns what was observed. `Err` means the command was
/// not run and the caller should run it untraced.
pub fn diagnose(argv: &[OsString], cwd: &Path, raw: bool) -> io::Result<Diagnostic> {
    if !sudo_usable() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "DTrace diagnostics need passwordless sudo",
        ));
    }
    let program = script::build(&available_syscalls()?);
    dump_program(&program);
    run_with(
        dtrace_command(),
        &program,
        argv,
        cwd,
        READY_TIMEOUT,
        STOP_TIMEOUT,
        raw,
    )
}

/// `STOOP_DTRACE_SCRIPT_FILE` names a file that receives the program a run is about to use. It
/// is for reading what a host's DTrace was given, and it changes nothing about the run.
fn dump_program(program: &str) {
    if let Some(path) = std::env::var_os("STOOP_DTRACE_SCRIPT_FILE") {
        let _ = std::fs::write(path, program);
    }
}

/// How a run's observation is judged.
#[derive(Clone)]
enum Mode {
    Diagnostic,
    Record {
        allow_network: bool,
    },
    ShimRecord {
        allow_network: bool,
        scope: Option<ShimScope>,
    },
}

impl Mode {
    fn observer(&self, root: u32, cwd: &Path) -> Observer {
        match self {
            Self::Diagnostic => Observer::new(root, cwd),
            Self::Record { allow_network } => Observer::recording(root, cwd, *allow_network),
            Self::ShimRecord {
                allow_network,
                scope,
            } => Observer::recording_with_shim(root, cwd, *allow_network, scope.clone()),
        }
    }
}

/// Whether the child has exited within `timeout`.
fn wait_up_to(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => return false,
        }
    }
}

/// How the launcher signals DTrace and checks that it is gone. A real run uses sudo, because
/// sudo's no-pty relay drops signals from stoop's own process group. The unit tests have no
/// passwordless sudo, so they signal their own children directly.
#[derive(Clone, Copy)]
struct Control {
    signal: fn(u32, &str),
    alive: fn(u32) -> bool,
}

const SUDO: Control = Control {
    signal: signal_tracer,
    alive: tracer_alive,
};

const DIRECT: Control = Control {
    signal: signal_direct,
    alive: tracer_alive,
};

impl Control {
    fn for_run() -> Self {
        if cfg!(test) {
            DIRECT
        } else {
            SUDO
        }
    }
}

fn signal_direct(pid: u32, signal: &str) {
    let number = if signal == "-INT" {
        libc::SIGINT
    } else {
        libc::SIGKILL
    };
    unsafe { libc::kill(pid as i32, number) };
}

/// Stops DTrace by its own pid, through `control`, and reports whether it is gone. INT is sent
/// first and KILL follows if DTrace survives `timeout`. Returns `false` only when DTrace still
/// exists after KILL, which is the one fact LEFT_RUNNING reports. sudo's own exit is not
/// evidence: DTrace can outlive a killed sudo, so only the pid is checked.
fn reap(tracing: &mut Child, dtrace: u32, timeout: Duration, control: Control) -> bool {
    (control.signal)(dtrace, "-INT");
    let mut gone = wait_gone(tracing, dtrace, timeout, control);
    if !gone {
        (control.signal)(dtrace, "-KILL");
        gone = wait_gone(tracing, dtrace, timeout, control);
    }
    if gone {
        let _ = wait_up_to(tracing, timeout);
    }
    gone
}

/// For a tracer whose output has ended: DTrace has exited and sudo has reaped it, so its pid is
/// free and may already belong to another process. Nothing is signalled; this only waits for the
/// pid to disappear and for the launcher's child to exit.
fn settle(tracing: &mut Child, dtrace: u32, timeout: Duration, control: Control) -> bool {
    let gone = wait_gone(tracing, dtrace, timeout, control);
    if gone {
        let _ = wait_up_to(tracing, timeout);
    }
    gone
}

/// Whether DTrace is gone within `timeout`. The launcher's child is reaped while it is polled, so
/// an exited child is not mistaken for a process still running.
fn wait_gone(tracing: &mut Child, dtrace: u32, timeout: Duration, control: Control) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let _ = tracing.try_wait();
        if !(control.alive)(dtrace) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Stops a run that cannot continue: the command is killed if it has not run. DTrace is stopped
/// by its own pid when that pid was announced. Otherwise sudo is killed, and the tracer's own dead
/// man clause bounds whatever is left.
fn abort_run(
    command: &mut Child,
    tracing: &mut Child,
    dtrace: Option<u32>,
    timeout: Duration,
    reason: &str,
) -> io::Error {
    let _ = command.kill();
    let _ = command.wait();
    match dtrace {
        Some(pid) => {
            reap(tracing, pid, timeout, Control::for_run());
        }
        None => {
            let _ = tracing.kill();
            let _ = tracing.wait();
        }
    }
    io::Error::other(reason.to_owned())
}

/// The tracer's own words, when it said any: a program that does not compile is reported there.
fn with_tracer_message(error: io::Error, stderr: &mpsc::Receiver<StderrSeen>) -> io::Error {
    match stderr.recv_timeout(Duration::from_secs(5)) {
        Ok(seen) if seen.bytes > 0 => io::Error::other(format!(
            "{error}: {}",
            shown_text(seen.first.lines().next().unwrap_or(""))
        )),
        _ => error,
    }
}

/// Starts `argv` as a wrapper that does not run it until one byte arrives on fd 3, and returns
/// the command with that release. Dropping the release without writing makes the wrapper exit
/// 125 without running the command. The wrapper closes fd 3 before `exec -- "$@"`, so the
/// command never inherits the pipe, and `--` starts the command by its exact name even when that
/// name begins with `-`.
fn start_held(argv: &[OsString], cwd: &Path) -> io::Result<(Child, std::fs::File)> {
    let (release_read, release_write) = make_pipe()?;
    let mut wrapper = Command::new("/bin/sh");
    wrapper
        .arg("-c")
        .arg("read -r _ <&3 || exit 125; exec 3<&-; exec -- \"$@\"")
        .arg("stoop")
        .args(argv)
        .current_dir(cwd);
    let read_fd = release_read.as_raw_fd();
    // SAFETY: only dup2, which is async-signal-safe, runs between fork and exec.
    unsafe {
        wrapper.pre_exec(move || {
            if libc::dup2(read_fd, 3) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = wrapper.spawn()?;
    drop(release_read);
    Ok((child, std::fs::File::from(release_write)))
}

/// Reads the tracer's output to its end. Each complete line goes to the observer, and the first
/// line that reads `READY` releases `ready`. Bytes after the last newline are a line that never
/// ended, and a read error leaves the rest of the output unknown: both are unsound. Lines are
/// split in one pass per chunk, so a long run costs time in proportion to its output.
fn read_lines(
    mut reader: impl Read,
    observer: &mut Observer,
    ready: &mut Option<mpsc::Sender<()>>,
    tracer_pid: &mut Option<mpsc::Sender<u32>>,
    keep_raw: bool,
) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65536];
    let mut first = true;
    loop {
        let read = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                observer.push_reason(OUTPUT_LOST);
                break;
            }
        };
        pending.extend_from_slice(&chunk[..read]);
        let mut start = 0;
        while let Some(offset) = pending[start..].iter().position(|byte| *byte == b'\n') {
            let end = start + offset;
            let line = &pending[start..end];
            start = end + 1;
            // The announcement is the very first line the tracer prints, and counts once. Any
            // other `TRACER` line is not an announcement and goes to the observer as a line it
            // cannot read. Pids 0 and 1 are never DTrace.
            let first_line = first;
            first = false;
            if first_line && tracer_pid.is_some() {
                if let Some(pid) = line
                    .strip_prefix(b"TRACER ")
                    .and_then(|pid| std::str::from_utf8(pid).ok())
                    .and_then(|pid| pid.parse::<u32>().ok())
                    .filter(|pid| *pid > 1)
                {
                    if let Some(tx) = tracer_pid.take() {
                        let _ = tx.send(pid);
                    }
                    continue;
                }
            }
            let text = match std::str::from_utf8(line) {
                Ok(text) => text.to_owned(),
                Err(_) => {
                    observer.flag(NOT_UTF8);
                    String::from_utf8_lossy(line).into_owned()
                }
            };
            if text == "READY" {
                if let Some(tx) = ready.take() {
                    let _ = tx.send(());
                }
            }
            if keep_raw {
                observer.raw.push(text.clone());
            }
            observer.feed(&text);
        }
        pending.drain(..start);
    }
    if !pending.is_empty() {
        observer.push_reason(ENDED_IN_LINE);
    }
}

/// What the tracer wrote to its error stream.
#[derive(Default)]
struct StderrSeen {
    bytes: usize,
    lines: usize,
    /// The start of the output, for the reason text.
    first: String,
    /// A read failed, so the rest of the stream is unknown.
    failed: bool,
}

/// Reads the error stream to its end. Anything in it is DTrace or sudo reporting a loss or an
/// error, so every byte counts.
fn read_stderr(mut reader: impl Read) -> StderrSeen {
    let mut seen = StderrSeen::default();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                seen.bytes += read;
                seen.lines += chunk[..read].iter().filter(|byte| **byte == b'\n').count();
                if seen.first.len() < 256 {
                    seen.first
                        .push_str(&String::from_utf8_lossy(&chunk[..read]));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => {
                seen.failed = true;
                break;
            }
        }
    }
    seen
}

/// Records what the error stream held: any byte there is a loss, and a failed read leaves the
/// rest of the stream unknown.
fn note_stderr(observer: &mut Observer, seen: &StderrSeen) {
    if seen.bytes > 0 {
        observer.tracer_stderr(seen.lines, &seen.first);
    }
    if seen.failed {
        observer.push_reason(OUTPUT_LOST);
    }
}

/// The launcher, with the tracer program and its timeouts supplied.
pub(crate) fn run_with(
    tracer: Command,
    script: &str,
    argv: &[OsString],
    cwd: &Path,
    ready_timeout: Duration,
    stop_timeout: Duration,
    keep_raw: bool,
) -> io::Result<Diagnostic> {
    run_controlled(
        tracer,
        script,
        argv,
        cwd,
        ready_timeout,
        stop_timeout,
        keep_raw,
        Control::for_run(),
        Mode::Diagnostic,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_controlled(
    mut tracer: Command,
    script: &str,
    argv: &[OsString],
    cwd: &Path,
    ready_timeout: Duration,
    stop_timeout: Duration,
    keep_raw: bool,
    control: Control,
    mode: Mode,
) -> io::Result<Diagnostic> {
    let (mut command, mut release) = start_held(argv, cwd)?;
    let root = command.id();

    tracer
        .arg(root.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut tracing = match tracer.spawn() {
        Ok(child) => child,
        Err(error) => {
            let _ = command.kill();
            let _ = command.wait();
            return Err(error);
        }
    };
    let (stdin, stdout, stderr) = (
        tracing.stdin.take(),
        tracing.stdout.take(),
        tracing.stderr.take(),
    );
    let (Some(mut stdin), Some(stdout), Some(stderr)) = (stdin, stdout, stderr) else {
        return Err(abort_run(
            &mut command,
            &mut tracing,
            None,
            stop_timeout,
            "the tracer has no pipes",
        ));
    };
    if stdin.write_all(script.as_bytes()).is_err() {
        return Err(abort_run(
            &mut command,
            &mut tracing,
            None,
            stop_timeout,
            "the tracer closed before it read its script",
        ));
    }
    drop(stdin);

    let (ready_tx, ready_rx) = mpsc::channel::<()>();
    let (pid_tx, pid_rx) = mpsc::channel::<u32>();
    let (done_tx, done_rx) = mpsc::channel::<Observer>();
    let (err_tx, err_rx) = mpsc::channel::<StderrSeen>();
    let start_cwd = cwd.to_owned();
    let start_mode = mode.clone();
    std::thread::spawn(move || {
        let mut observer = start_mode.observer(root, &start_cwd);
        let mut ready = Some(ready_tx);
        let mut pid = Some(pid_tx);
        read_lines(stdout, &mut observer, &mut ready, &mut pid, keep_raw);
        drop(ready);
        drop(pid);
        let _ = done_tx.send(observer);
    });
    // The error stream is read on its own, so a message from DTrace cannot join a record.
    std::thread::spawn(move || {
        let _ = err_tx.send(read_stderr(stderr));
    });

    // DTrace announces its own pid before it arms. Every later signal goes to that pid, and the
    // command is not released until the pid is known: a tracer that cannot be stopped must not
    // run the command.
    let dtrace_pid = match pid_rx.recv_timeout(ready_timeout) {
        Ok(pid) => pid,
        Err(_) => {
            let error = abort_run(
                &mut command,
                &mut tracing,
                None,
                stop_timeout,
                "the tracer did not announce its pid, so the command was not run",
            );
            return Err(with_tracer_message(error, &err_rx));
        }
    };
    if ready_rx.recv_timeout(ready_timeout).is_err() {
        let error = abort_run(
            &mut command,
            &mut tracing,
            Some(dtrace_pid),
            stop_timeout,
            "the tracer did not report READY, so the command was not run",
        );
        return Err(with_tracer_message(error, &err_rx));
    }
    // Armed: release the command, which now runs exactly once.
    let started = std::time::SystemTime::now();
    let released = release.write_all(b"\n").is_ok();
    drop(release);
    if !released {
        let _ = command.wait();
        reap(&mut tracing, dtrace_pid, stop_timeout, control);
        return Err(io::Error::other(
            "the command could not be released, so it was not run",
        ));
    }
    // The command has started from here on. A failure is reported as unsound, never as `Err`:
    // the caller would run the command a second time.
    let code = match command.wait() {
        Ok(status) => Some(
            status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)),
        ),
        Err(_) => None,
    };

    let mut stopped_by_itself = true;
    let mut observer = match done_rx.recv_timeout(stop_timeout) {
        Ok(observer) => observer,
        Err(_) => {
            stopped_by_itself = false;
            (control.signal)(dtrace_pid, "-INT");
            match done_rx.recv_timeout(stop_timeout) {
                Ok(mut observer) => {
                    observer.push_reason(INTERRUPTED);
                    observer
                }
                Err(_) => {
                    let mut observer = mode.observer(root, cwd);
                    observer.push_reason(DID_NOT_STOP);
                    observer
                }
            }
        }
    };
    match err_rx.recv_timeout(stop_timeout) {
        Ok(seen) => note_stderr(&mut observer, &seen),
        Err(_) => observer.push_reason(STDERR_STALLED),
    }
    // Its output ended by itself, so DTrace has exited and its pid is not ours to signal.
    let gone = if stopped_by_itself {
        settle(&mut tracing, dtrace_pid, stop_timeout, control)
    } else {
        reap(&mut tracing, dtrace_pid, stop_timeout, control)
    };
    if !gone {
        observer.push_reason(LEFT_RUNNING);
    } else if stopped_by_itself {
        if let Ok(Some(status)) = tracing.try_wait() {
            if !status.success() {
                observer.push_reason(TRACER_FAILED);
            }
        }
    }
    if code.is_none() {
        observer.push_reason(STATUS_UNKNOWN);
    }
    let mut diagnostic = observer.finish(code.unwrap_or(1));
    diagnostic.started = Some(started);
    Ok(diagnostic)
}

/// Whether standard input is `/dev/null` (or closed), which supplies nothing to the command.
fn stdin_is_empty() -> bool {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(0, &mut stat) } != 0 {
        return true;
    }
    let Ok(null) = std::fs::metadata("/dev/null") else {
        return false;
    };
    null.file_type().is_char_device()
        && u64::try_from(stat.st_rdev).is_ok_and(|rdev| rdev == null.rdev())
        && (stat.st_mode & libc::S_IFMT) == libc::S_IFCHR
}

/// The opt-in for recording on macOS: `STOOP_MACOS_TRACE=dtrace`.
pub fn requested() -> bool {
    std::env::var_os("STOOP_MACOS_TRACE").is_some_and(|value| value == "dtrace")
}

/// The OS build (`kern.osversion`, such as `25G332`). The system libraries a command loads live
/// in a shared cache that only a new build changes, so the build is part of the tracer's name.
fn os_build() -> &'static str {
    static BUILD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BUILD.get_or_init(|| {
        Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.osversion"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .filter(|build| !build.is_empty() && build.chars().all(|c| c.is_ascii_alphanumeric()))
            .unwrap_or_else(|| "unknown".to_owned())
    })
}

/// The tracer name a macOS proof carries.
pub fn tracer_name() -> String {
    format!("{TRACER}-{}", os_build())
}

/// Whether this host can trace: passwordless `sudo`, and a DTrace that lists its system calls.
/// Answered once per process.
pub fn capability() -> Result<(), String> {
    static CAPABILITY: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    CAPABILITY
        .get_or_init(|| {
            if !sudo_usable() {
                return Err(
                    "DTrace tracing needs passwordless sudo (`sudo -n true` failed)".into(),
                );
            }
            available_syscalls()
                .map(|_| ())
                .map_err(|error| format!("DTrace is not usable: {error}"))
        })
        .clone()
}

/// What `stoop` reports about macOS tracing on this host, line by line: the opt-in, SIP, sudo,
/// and a probe of DTrace itself. It changes nothing.
pub fn doctor() -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "macOS tracing: STOOP_MACOS_TRACE is {}",
        if requested() {
            "dtrace (recording is on)"
        } else {
            "not set to dtrace (commands run untraced; set it to record)"
        }
    ));
    let sip = Command::new("/usr/bin/csrutil")
        .arg("status")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .filter(|text| !text.is_empty())
        .unwrap_or_else(|| "unknown".to_owned());
    out.push(format!("macOS tracing: {sip}"));
    out.push(format!("macOS tracing: OS build {}", os_build()));
    match capability() {
        Ok(()) => out.push(
            "macOS tracing: passwordless sudo works and DTrace lists its system call probes".into(),
        ),
        Err(reason) => out.push(format!("macOS tracing: unavailable: {reason}")),
    }
    out
}

/// Runs `argv` once under DTrace and returns the `Trace` the recorder reads. `Err` means the
/// command was not run and the caller runs it untraced. After the command starts, a failure of the
/// observation is never an `Err`: the trace comes back with `unsound` reasons instead.
pub fn record(
    argv: &[OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
) -> io::Result<Trace> {
    record_inner(argv, cwd, allow_network, scope, None)
}

pub(crate) fn record_with_shim(
    argv: &[OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
    events: &Path,
) -> io::Result<Trace> {
    record_inner(argv, cwd, allow_network, scope, Some(events))
}

fn record_inner(
    argv: &[OsString],
    cwd: &Path,
    allow_network: bool,
    scope: Option<&Scope<'_>>,
    events: Option<&Path>,
) -> io::Result<Trace> {
    let Some(scope) = scope else {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS DTrace tracing records commands; this run does not record",
        ));
    };
    if scope.unit_floor {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "macOS DTrace tracing does not support unit launches",
        ));
    }
    capability().map_err(|reason| io::Error::new(io::ErrorKind::Unsupported, reason))?;
    let available = available_syscalls()?;
    if let Some(name) = script::missing_name(&available).filter(|_| events.is_some()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("this host's DTrace has no probe for {name}, so runtime hook scratch cannot be observed"),
        ));
    }
    let program = if events.is_some() {
        script::build_with_shim(&available)
    } else {
        script::build(&available)
    };
    dump_program(&program);
    let inherits_input = !stdin_is_empty();
    let mut diagnostic = run_controlled(
        dtrace_command(),
        &program,
        argv,
        cwd,
        READY_TIMEOUT,
        STOP_TIMEOUT,
        false,
        Control::for_run(),
        match events {
            Some(events) => Mode::ShimRecord {
                allow_network,
                scope: ShimScope::capture(events).ok(),
            },
            None => Mode::Record { allow_network },
        },
    )?;
    if inherits_input {
        diagnostic.trace.unsound.push(
            "the command inherited standard input that is not /dev/null, and what it reads from a descriptor it did not open is not traced"
                .into(),
        );
    }
    finalize(&mut diagnostic, scope);
    Ok(diagnostic.trace)
}

/// How far before the command's release a change time still counts as inside the run. File
/// timestamps are read from the clock at the change, and the clock is read again at the release.
const CHANGE_MARGIN_NS: i128 = 20_000_000;

/// Ignore an actual character device only when its ignored route has no ignored symlink.
fn ignored_character_device(scope: &Scope<'_>, path: &Path, md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let ignored = |path: &Path| {
        path.strip_prefix(scope.root)
            .unwrap_or(path)
            .to_str()
            .is_some_and(|key| scope.ignore.is_ignored(key))
    };
    md.file_type().is_char_device()
        && ignored(path)
        && path.ancestors().skip(1).all(|ancestor| {
            !ignored(ancestor)
                || std::fs::symlink_metadata(ancestor)
                    .is_ok_and(|metadata| !metadata.file_type().is_symlink())
        })
}

/// What the recorder needs that the observer cannot know without the file system: the keys of
/// what the run wrote, the files it ran through `#!`, and a check that nothing it read changed
/// while it ran.
fn finalize(d: &mut Diagnostic, scope: &Scope<'_>) {
    use std::os::unix::fs::MetadataExt;
    let mut reasons: Vec<String> = Vec::new();
    let t = &mut d.trace;
    // Git attribute evidence and written priors need a synchronous look at the moment of a
    // write, which DTrace cannot give. The proof says so.
    t.oid_epoch = None;
    t.oid_attrs_changed = true;
    t.unplannable.push(
        "macOS DTrace traces do not capture what the written paths held before the run".into(),
    );

    // Interpreters named by `#!` lines are read by the kernel, not by a call the tree makes.
    let mut scripts: Vec<PathBuf> = d.execs.iter().map(|(_, path)| path.clone()).collect();
    scripts.sort();
    scripts.dedup();
    for program in scripts {
        let mut current = program;
        for _ in 0..4 {
            let Some(interpreter) = shebang(&current) else {
                break;
            };
            if !interpreter.is_absolute() {
                reasons.push(format!(
                    "it ran {} through a relative interpreter",
                    shown_text(&current.to_string_lossy())
                ));
                break;
            }
            let touch = t
                .touched
                .entry(join(Path::new("/"), &interpreter))
                .or_default();
            touch.read = true;
            touch.content = true;
            current = interpreter;
        }
        if shebang(&current).is_some() {
            reasons.push("it followed an interpreter chain this tracer could not inspect".into());
        }
    }
    // A dump of the whole environment makes every variable relevant.
    if d.execs.iter().any(|(_, path)| {
        matches!(
            path.file_name().and_then(|name| name.to_str()),
            Some("env" | "printenv")
        )
    }) {
        t.reads_full_environment = true;
    }

    // Keys of what the run wrote.
    let mut phys = crate::pathutil::Physical::new(scope.root, &scope.real_root);
    let mut raws: Vec<PathBuf> = t.written.iter().cloned().collect();
    raws.extend(t.created_dirs.iter().cloned());
    raws.sort();
    raws.dedup();
    let file_commands: Vec<PathBuf> = [
        "GITHUB_OUTPUT",
        "GITHUB_ENV",
        "GITHUB_PATH",
        "GITHUB_STATE",
        "GITHUB_STEP_SUMMARY",
    ]
    .iter()
    .filter_map(std::env::var_os)
    .map(PathBuf::from)
    .collect();
    for raw in &raws {
        t.file_command_writes.insert(raw.clone());
        if file_commands.iter().any(|target| {
            raw == target
                || match (std::fs::metadata(raw), std::fs::metadata(target)) {
                    (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
                    _ => false,
                }
        }) {
            reasons.push("it wrote a GitHub Actions file command".into());
        }
        let through_link = d.follow_writes.contains(raw)
            && std::fs::symlink_metadata(raw).is_ok_and(|m| m.file_type().is_symlink());
        let target = if through_link {
            t.touched.entry(raw.clone()).or_default().read = true;
            t.written.remove(raw);
            match std::fs::canonicalize(raw) {
                Ok(target) => {
                    t.unplannable.push(format!(
                        "it wrote through the symlink {}",
                        shown_text(&raw.to_string_lossy())
                    ));
                    target
                }
                Err(_) => {
                    reasons.push(format!(
                        "it wrote through a symlink with no target: {}",
                        shown_text(&raw.to_string_lossy())
                    ));
                    continue;
                }
            }
        } else {
            raw.clone()
        };
        let Some(location) = phys.locate(&target) else {
            continue;
        };
        let Some(relative) = phys.repo_rel(&location.path) else {
            continue;
        };
        if relative.components().any(|c| c.as_os_str() == ".git") {
            continue;
        }
        let Some(key) = relative.to_str() else {
            reasons.push("it used a path in the repository that is not valid UTF-8".into());
            continue;
        };
        if scope.ignore.is_ignored(key) {
            continue;
        }
        let key = key.to_owned();
        t.keys.insert(location.path, key);
    }
    // Created directories are physical paths, as the Linux tracer keeps them.
    let created: Vec<PathBuf> = std::mem::take(&mut t.created_dirs);
    for dir in created {
        let physical = phys.locate(&dir).map(|l| l.path).unwrap_or(dir);
        t.created_dirs.push(physical);
    }

    // Nothing the run read may have changed while it ran: the files are hashed afterwards.
    match d
        .started
        .and_then(|s| s.duration_since(std::time::UNIX_EPOCH).ok())
    {
        None => reasons.push(
            "the start of the run is unknown, so a change during it cannot be ruled out".into(),
        ),
        Some(since) => {
            let start = since.as_nanos() as i128 - CHANGE_MARGIN_NS;
            let changed = |md: &std::fs::Metadata| -> bool {
                i128::from(md.ctime()) * 1_000_000_000 + i128::from(md.ctime_nsec()) >= start
            };
            let own_parents: HashSet<PathBuf> = t
                .written
                .iter()
                .chain(&t.created_dirs)
                .filter_map(|path| path.parent().map(Path::to_path_buf))
                .collect();
            let mut links: HashMap<PathBuf, bool> = HashMap::new();
            let mut moved: Vec<String> = Vec::new();
            let mut paths: Vec<(&PathBuf, &Touch)> = t.touched.iter().collect();
            paths.sort_by(|a, b| a.0.cmp(b.0));
            for (path, touch) in paths {
                if t.written.contains(path) || t.is_output(path) {
                    continue;
                }
                if path.components().any(|c| c == Component::ParentDir) {
                    reasons.push(format!(
                        "it named {} through `..` after a symbolic link or a name that is not there, which a proof cannot place",
                        shown_text(&path.to_string_lossy())
                    ));
                }
                if touch.listed && (path == scope.root || *path == scope.real_root) {
                    reasons.push(
                        "it listed the repository root, which a whole-command proof does not fingerprint"
                            .into(),
                    );
                }
                let shown = || shown_text(&path.to_string_lossy());
                match std::fs::symlink_metadata(path) {
                    Ok(md) if ignored_character_device(scope, path, &md) => {}
                    Ok(md) => {
                        // A directory used only to look things up, or listed by the command's own
                        // writes, changes without the command having depended on it; one a
                        // descriptor-relative lookup was resolved against is the route to what
                        // was read.
                        let skip = md.file_type().is_dir()
                            && (!(touch.listed || d.fd_bases.contains(path))
                                || own_parents.contains(path));
                        if !skip && changed(&md) {
                            moved.push(shown());
                        }
                        if md.file_type().is_symlink() {
                            // What the link led to is what was read.
                            match std::fs::metadata(path) {
                                Ok(target) => {
                                    let skip_target = target.is_dir()
                                        && (!(touch.listed || d.fd_bases.contains(path))
                                            || own_parents.contains(path));
                                    if !skip_target && changed(&target) {
                                        moved.push(shown());
                                    }
                                }
                                Err(_) if touch.content && !d.failed.contains(path) => {
                                    reasons.push(format!(
                                        "{} was read through a link that no longer leads anywhere",
                                        shown()
                                    ));
                                }
                                Err(_) => {}
                            }
                        }
                    }
                    Err(error) => {
                        // A path the command found must still be there. One it looked for and did
                        // not find is allowed to stay missing.
                        if touch.read && !d.failed.contains(path) {
                            let why = if error.kind() == io::ErrorKind::NotFound {
                                "disappeared while the command ran or is no longer where it was read"
                            } else {
                                "could not be examined after the run"
                            };
                            reasons.push(format!("{} {why}", shown()));
                        }
                    }
                }
                let mut parent = path.parent();
                while let Some(dir) = parent {
                    let moved_link = *links.entry(dir.to_path_buf()).or_insert_with(|| {
                        std::fs::symlink_metadata(dir)
                            .is_ok_and(|md| md.file_type().is_symlink() && changed(&md))
                    });
                    if moved_link {
                        moved.push(shown_text(&dir.to_string_lossy()));
                    }
                    parent = dir.parent();
                }
            }
            moved.sort();
            moved.dedup();
            for name in moved.iter().take(3) {
                reasons.push(format!("{name} changed while the command ran"));
            }
        }
    }
    for reason in reasons {
        if !t.unsound.contains(&reason) {
            t.unsound.push(reason);
        }
    }
}

/// The interpreter a `#!` line names, when the file starts with one.
fn shebang(path: &Path) -> Option<PathBuf> {
    let mut head = [0u8; 256];
    let read = std::fs::File::open(path).ok()?.read(&mut head).ok()?;
    let line = head[..read].strip_prefix(b"#!")?;
    let line = &line[..line.iter().position(|b| *b == b'\n').unwrap_or(line.len())];
    let start = line.iter().position(|b| *b != b' ' && *b != b'\t')?;
    let line = &line[start..];
    let end = line
        .iter()
        .position(|b| *b == b' ' || *b == b'\t')
        .unwrap_or(line.len());
    use std::os::unix::ffi::OsStrExt;
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&line[..end])))
}

/// The lines `stoop run` prints for a diagnostic run, without the `stoop: ` prefix. `paths`
/// adds what each path was (read, failed, written, unplaced) and the tree; `raw` adds every
/// tracer line. The verdict is UNSOUND for any reason. Otherwise it says that no loss was
/// announced, and that calls the script does not trace are not seen: that is not a claim that
/// the observation is complete.
pub(crate) fn report(d: &Diagnostic, paths: bool, raw: bool) -> Vec<String> {
    let t = &d.trace;
    let read: BTreeSet<&PathBuf> = t
        .touched
        .keys()
        .filter(|p| !d.failed.contains(*p))
        .collect();
    let written: BTreeSet<PathBuf> = t.written.iter().chain(&t.created_dirs).cloned().collect();
    let mut out = vec![format!(
        "DTrace diagnostic: {} process(es), {} path event(s), {} read, {} failed, {} written or attempted; not recorded",
        d.processes,
        d.events,
        read.len(),
        d.failed.len(),
        written.len()
    )];
    let reasons: Vec<&String> = t
        .unsound
        .iter()
        .filter(|reason| reason.as_str() != DIAGNOSTIC_ONLY)
        .collect();
    if reasons.is_empty() {
        out.push(
            "DTrace diagnostic verdict: no loss announced; calls the script does not trace are not seen; not recorded"
                .into(),
        );
    } else {
        out.push(format!(
            "DTrace diagnostic verdict: UNSOUND ({} reason(s), {} tracer loss or error line(s), {} descriptor-relative path(s) not placed); not recorded",
            reasons.len(),
            d.losses,
            d.unplaced.len()
        ));
        for reason in reasons {
            out.push(format!(
                "DTrace diagnostic UNSOUND: {}",
                crate::run::safe(reason)
            ));
        }
    }
    if paths {
        for path in &read {
            out.push(format!("dtrace read {}", shown_path(path)));
        }
        for path in &d.failed {
            out.push(format!("dtrace failed {}", shown_path(path)));
        }
        for path in &written {
            out.push(format!("dtrace wrote {}", shown_path(path)));
        }
        for (parent, child) in &d.spawns {
            out.push(format!("dtrace spawn {parent} {child}"));
        }
        for (pid, path) in &d.execs {
            out.push(format!("dtrace exec {pid} {}", shown_path(path)));
        }
        for (fd, path) in &d.unplaced {
            out.push(format!("dtrace unplaced {fd} {}", crate::run::safe(path)));
        }
        for (path, errno) in &d.errnos {
            if *errno != 2 {
                out.push(format!("dtrace error {errno} {}", shown_path(path)));
            }
        }
        for destination in &d.network {
            out.push(format!("dtrace connect {}", crate::run::safe(destination)));
        }
    }
    if raw {
        for line in &d.raw {
            out.push(format!("dtrace raw {}", crate::run::safe(line)));
        }
    }
    out
}

fn shown_path(path: &Path) -> String {
    crate::run::safe(&path.to_string_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observer() -> Observer {
        Observer::new(100, Path::new("/work"))
    }

    /// One path record, as the script prints it at timestamp 1.
    fn ev(pid: u32, op: &str, dirfd: &str, value: &str, path: &str) -> String {
        ev_at(1, pid, op, dirfd, value, path)
    }

    fn ev_at(ts: u64, pid: u32, op: &str, dirfd: &str, value: &str, path: &str) -> String {
        format!(
            "EV\t0.{ts}\t{pid}\t{op}\t{dirfd}\t{value}\t{}\t{path}",
            path.len()
        )
    }

    fn shm(ts: u64, pid: u32, fd: i32, name: &str) -> String {
        format!("SHM\t0.{ts}\t{pid}\t{fd}\t{}\t{name}", name.len())
    }

    fn fail_with(pid: u32, errno: i32, entry: u64, _path: &str) -> String {
        format!("FAIL\t0.{}\t{pid}\t{errno}\t0.{entry}", entry + 1)
    }

    fn feed(observer: &mut Observer, lines: &[&str]) {
        for line in lines {
            observer.feed(line);
        }
    }

    fn clean_end(observer: &mut Observer) {
        feed(observer, &["EXIT\t0.100\t100", "STOP", "AGGEND"]);
    }

    fn reasons(diagnostic: &Diagnostic) -> Vec<&str> {
        diagnostic
            .trace
            .unsound
            .iter()
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn a_clean_run_is_unsound_only_because_it_is_diagnostic() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev(100, "stat", "-", "-", "in.txt"),
                &ev(100, "open", "-", "1537", "/work/out.txt"),
                &ev(100, "mkdir", "-", "-", "../work/build"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
        assert!(d.trace.touched[Path::new("/work/in.txt")].read);
        assert!(d.trace.written.contains(Path::new("/work/out.txt")));
        assert_eq!(d.trace.created_dirs, [PathBuf::from("/work/../work/build")]);
        assert_eq!(d.events, 3);
    }

    #[test]
    fn open_flags_tell_reads_from_writes() {
        let mut o = observer();
        for (flags, writes) in [
            (0, false),
            (1, true),
            (2, true),
            (8, true),
            (0x200, true),
            (0x400, true),
        ] {
            let path = format!("/f{flags}");
            feed(&mut o, &[&ev(100, "open", "-", &flags.to_string(), &path)]);
            o.settle();
            assert_eq!(
                o.trace.written.contains(Path::new(&path)),
                writes,
                "flags {flags}"
            );
        }
    }

    #[test]
    fn children_join_through_spawn_edges_and_inherit_the_directory() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev(100, "chdir", "-", "0", "sub"),
                "SPAWN\t0.1\t100\t200",
                &ev(200, "stat", "-", "-", "a.txt"),
                "EXIT\t0.1\t200",
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.trace.touched.contains_key(Path::new("/work/sub/a.txt")));
        assert_eq!(d.processes, 2);
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn a_failed_chdir_leaves_the_directory_alone() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev(100, "chdir", "-", "-1", "missing"),
                &ev(100, "stat", "-", "-", "a"),
            ],
        );
        o.settle();
        assert!(o.trace.touched.contains_key(Path::new("/work/a")));
        assert!(o.trace.touched.contains_key(Path::new("/work/missing")));
    }

    #[test]
    fn a_failed_chdir_is_a_failed_lookup() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "chdir", "-", "-1", "missing")]);
        o.settle();
        assert!(o.failed.contains(Path::new("/work/missing")));
    }

    #[test]
    fn events_that_arrive_before_their_spawn_edge_are_held_then_placed() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev(300, "stat", "-", "-", "early"),
                "SPAWN\t0.1\t100\t300",
                "EXIT\t0.1\t300",
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.trace.touched.contains_key(Path::new("/work/early")));
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn a_pid_that_never_links_to_the_tree_is_unsound() {
        let mut o = observer();
        feed(&mut o, &[&ev(999, "stat", "-", "-", "x")]);
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.trace.touched.is_empty());
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("without a spawn edge")));
    }

    #[test]
    fn dtrace_loss_and_error_lines_are_unsound() {
        for line in [
            "dtrace: 81747 dynamic variable drops with non-empty dirty list",
            "dtrace: 12 drops on CPU 0",
            "dtrace: error on enabled probe ID 5 (ID 99: syscall::stat64:entry): invalid address (0x0) in action #2 at DIF offset 28",
            "dtrace: error on enabled probe ID 5 (ID 99: syscall::open:entry): invalid address (0x7ffd1000) in action #2",
        ] {
            let mut o = observer();
            o.feed(line);
            clean_end(&mut o);
            let d = o.finish(0);
            assert!(
                reasons(&d).iter().any(|r| r.contains("loss or error")),
                "{line}: {:?}",
                reasons(&d)
            );
        }
    }

    #[test]
    fn a_null_pointer_error_is_unsound_on_every_probe() {
        for line in [
            "dtrace: error on enabled probe ID 7 (ID 12: proc:::create): invalid address (0x0) in action #1",
            "dtrace: error on enabled probe ID 8 (ID 13: syscall::fstatat64:entry): invalid address (0x0) in action #2",
        ] {
            let mut o = observer();
            o.feed(line);
            clean_end(&mut o);
            let d = o.finish(0);
            assert!(
                reasons(&d).iter().any(|r| r.contains("loss or error")),
                "{line}: {:?}",
                reasons(&d)
            );
        }
    }

    #[test]
    fn failed_lookups_are_listed_as_failed_and_still_touched() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev_at(1, 100, "stat", "-", "-", "missing/x"),
                &fail_with(100, 2, 1, "missing/x"),
                &ev_at(3, 100, "stat", "-", "-", "in.txt"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.failed.contains(Path::new("/work/missing/x")));
        assert!(!d.failed.contains(Path::new("/work/in.txt")));
        assert!(d.trace.touched.contains_key(Path::new("/work/missing/x")));
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn a_failed_lookup_relative_to_a_descriptor_is_unsound_and_not_placed() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev_at(1, 100, "stat", "7", "-", "rel.txt"),
                &fail_with(100, 2, 1, "rel.txt"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.failed.is_empty());
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("directory descriptor")));
    }

    #[test]
    fn descriptor_relative_paths_are_listed_as_unplaced_and_share_one_reason() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                "SPAWN\t0.1\t100\t200",
                &ev(100, "openat", "7", "0", "rel.txt"),
                &ev(200, "openat", "7", "0", "rel.txt"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(
            d.unplaced.contains(&(7, "rel.txt".to_string())),
            "{:?}",
            d.unplaced
        );
        let descriptor_reasons = reasons(&d)
            .iter()
            .filter(|r| r.contains("directory descriptor"))
            .count();
        assert_eq!(descriptor_reasons, 1, "{:?}", reasons(&d));
        assert!(report(&d, true, false)
            .iter()
            .any(|l| l == "dtrace unplaced 7 rel.txt"));
    }

    #[test]
    fn paths_that_cannot_be_placed_are_unsound() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "openat", "7", "0", "rel.txt")]);
        o.settle();
        assert!(o.trace.unsound.iter().any(|r| r.contains("descriptor")));
        let mut o = observer();
        feed(
            &mut o,
            &["FCHDIR\t0.1\t100\t9\t0", &ev(100, "stat", "-", "-", "rel")],
        );
        o.settle();
        assert!(o.trace.unsound.iter().any(|r| r.contains("unknown")));
        let mut o = observer();
        let long = format!("/{}", "a".repeat(STRSIZE));
        feed(&mut o, &[&ev(100, "stat", "-", "-", &long)]);
        o.settle();
        assert!(o.trace.unsound.iter().any(|r| r.contains("cut off")));
    }

    #[test]
    fn at_fdcwd_paths_resolve_against_the_directory() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "openat", "-2", "0", "rel.txt")]);
        o.settle();
        assert!(o.trace.touched.contains_key(Path::new("/work/rel.txt")));
    }

    #[test]
    fn paths_are_joined_and_dots_that_may_cross_a_link_are_kept() {
        assert_eq!(
            join(Path::new("/a/b"), Path::new("../c/./d")),
            PathBuf::from("/a/b/../c/d")
        );
        assert_eq!(
            join(Path::new("/a"), Path::new("/x//y/..")),
            PathBuf::from("/x/y/..")
        );
        assert_eq!(join(Path::new("/a"), Path::new(".")), PathBuf::from("/a"));
    }

    #[test]
    fn tracer_losses_are_counted_and_the_first_is_named() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                "dtrace: 3 drops on CPU 1",
                "dtrace: 9 dynamic variable drops with non-empty dirty list",
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert_eq!(d.losses, 2);
        assert_eq!(
            reasons(&d)
                .iter()
                .filter(|r| r.contains("loss or error"))
                .count(),
            1
        );
    }

    #[test]
    fn a_path_whose_length_does_not_match_is_unsound_and_not_applied() {
        let mut o = observer();
        feed(&mut o, &["EV\t0.1\t100\tstat\t-\t-\t7\tx"]);
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.trace.touched.is_empty());
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("did not match the length")));
    }

    #[test]
    fn a_newline_in_a_path_makes_the_run_unsound_even_when_the_rest_looks_like_a_clean_end() {
        let mut o = observer();
        feed(
            &mut o,
            &["EV\t0.1\t100\tstat\t-\t-\t7\tx", "EXIT\t0.1\t100", "STOP"],
        );
        let d = o.finish(0);
        assert!(d.trace.touched.is_empty());
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("did not match the length")));
    }

    #[test]
    fn a_path_with_a_trailing_carriage_return_keeps_it() {
        let mut o = observer();
        feed(&mut o, &["EV\t0.1\t100\tstat\t-\t-\t4\tfoo\r"]);
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(d.trace.touched.contains_key(Path::new("/work/foo\r")));
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn an_empty_line_is_not_a_record_and_hides_nothing() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                "EV\t0.1\t100\tstat\t-\t-\t1\tx",
                "",
                "EXIT\t0.2\t100",
                "STOP",
                "AGGEND",
            ],
        );
        let d = o.finish(0);
        assert!(d.trace.touched.contains_key(Path::new("/work/x")));
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn records_are_applied_in_timestamp_order_not_arrival_order() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev_at(20, 100, "stat", "-", "-", "a"),
                &ev_at(10, 100, "chdir", "-", "0", "sub"),
            ],
        );
        o.settle();
        assert!(o.trace.touched.contains_key(Path::new("/work/sub")));
        assert!(o.trace.touched.contains_key(Path::new("/work/sub/a")));
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "stat", "-", "-", "a"),
                &ev_at(20, 100, "chdir", "-", "0", "sub"),
            ],
        );
        o.settle();
        assert!(o.trace.touched.contains_key(Path::new("/work/a")));
        assert!(!o.trace.touched.contains_key(Path::new("/work/sub/a")));
    }

    #[test]
    fn a_pid_reused_while_its_process_is_alive_is_unsound() {
        let mut o = observer();
        feed(&mut o, &["SPAWN\t0.1\t100\t200", "SPAWN\t0.2\t100\t200"]);
        clean_end(&mut o);
        assert!(reasons(&o.finish(0)).iter().any(|r| r.contains("reused")));
    }

    #[test]
    fn an_event_after_its_process_exited_is_unsound_and_not_applied() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                "SPAWN\t0.1\t100\t200",
                "EXIT\t0.2\t200",
                &ev_at(3, 200, "stat", "-", "-", "late"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(!d.trace.touched.contains_key(Path::new("/work/late")));
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("after its process had exited")));
    }

    #[test]
    fn a_posix_spawn_child_has_no_known_working_directory() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                "SPAWNX\t0.1\t100\t200\t7",
                &ev(200, "stat", "-", "-", "rel"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(!d.trace.touched.contains_key(Path::new("/work/rel")));
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("working directory is unknown")));
    }

    #[test]
    fn a_pthread_chdir_makes_the_working_directory_unknown() {
        let mut o = observer();
        feed(
            &mut o,
            &["PTHCHDIR\t0.1\t100", &ev(100, "stat", "-", "-", "rel")],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(!d.trace.touched.contains_key(Path::new("/work/rel")));
        assert!(reasons(&d).iter().any(|r| r.contains("pthread chdir")));
    }

    #[test]
    fn reasons_are_capped_but_the_end_of_run_reasons_are_kept() {
        let mut o = observer();
        for n in 0..40 {
            o.feed(&format!("frobnicate{n}\t1"));
        }
        let d = o.finish(0);
        assert!(reasons(&d).len() <= MAX_REASONS + 4, "{:?}", reasons(&d));
        assert!(reasons(&d).iter().any(|r| r.contains("clean stop")));
        assert!(reasons(&d).iter().any(|r| r.contains("exit was not seen")));
    }

    #[test]
    fn unreadable_lines_and_unknown_operations_are_unsound() {
        for line in [
            "garbage",
            "EV\tnotapid\tstat\t-\t-\t1\tx",
            "EV\t0.1\t100\tstat\t-\t-\t1",
            "SPAWN\t0.1\t100",
            "EV\t0.1\t100\tfrobnicate\t-\t-\t1\tx",
        ] {
            let mut o = observer();
            o.feed(line);
            clean_end(&mut o);
            let d = o.finish(0);
            assert!(reasons(&d).len() >= 2, "{line}: {:?}", reasons(&d));
        }
    }

    #[test]
    fn markers_and_running_processes_are_checked_at_the_end() {
        let d = observer().finish(0);
        assert!(reasons(&d).iter().any(|r| r.contains("exit was not seen")));
        assert!(reasons(&d).iter().any(|r| r.contains("clean stop")));
        let mut o = observer();
        feed(&mut o, &["SPAWN\t0.1\t100\t200", "EXIT\t0.2\t100", "STOP"]);
        let d = o.finish(0);
        assert!(reasons(&d).iter().any(|r| r.contains("still running")));
    }

    #[test]
    fn the_recorder_refuses_a_diagnostic_trace() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "stat", "-", "-", "in.txt")]);
        clean_end(&mut o);
        let d = o.finish(0);
        let root = Path::new("/work");
        let mut phys = crate::pathutil::Physical::new(root, root);
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        match crate::run::build_inputs(
            root,
            &mut phys,
            &d.trace,
            &ignore,
            &std::collections::BTreeSet::new(),
        ) {
            Err(reason) => assert!(
                reason.to_string().contains("diagnostic backend"),
                "{reason}"
            ),
            Ok(_) => panic!("the recorder accepted a diagnostic trace"),
        }
    }

    #[test]
    fn the_report_says_no_loss_is_announced_and_never_claims_completeness() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "stat", "-", "-", "in.txt")]);
        clean_end(&mut o);
        let lines = report(&o.finish(0), false, false);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("no loss announced") && l.contains("not seen")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("UNSOUND")), "{lines:?}");
    }

    #[test]
    fn a_loss_is_reported_as_unsound_with_its_text() {
        let mut o = observer();
        feed(&mut o, &["dtrace: 3 drops on CPU 1"]);
        clean_end(&mut o);
        let lines = report(&o.finish(0), false, false);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("DTrace diagnostic verdict: UNSOUND")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("DTrace diagnostic UNSOUND: ")
                    && l.contains("3 drops on CPU 1")),
            "{lines:?}"
        );
    }

    #[test]
    fn listings_separate_reads_failed_lookups_writes_and_the_tree() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev_at(1, 100, "stat", "-", "-", "in.txt"),
                &ev_at(3, 100, "stat", "-", "-", "missing"),
                &fail_with(100, 2, 3, "missing"),
                &ev_at(5, 100, "open", "-", "1537", "/work/out.txt"),
                "SPAWN\t0.1\t100\t200",
                &ev(200, "exec", "-", "-", "/usr/bin/true"),
                "EXIT\t0.2\t200",
            ],
        );
        clean_end(&mut o);
        let lines = report(&o.finish(0), true, false);
        for expected in [
            "dtrace read /work/in.txt",
            "dtrace failed /work/missing",
            "dtrace wrote /work/out.txt",
            "dtrace spawn 100 200",
            "dtrace exec 200 /usr/bin/true",
        ] {
            assert!(lines.iter().any(|l| l == expected), "{expected}: {lines:?}");
        }
        assert!(
            !lines.iter().any(|l| l == "dtrace read /work/missing"),
            "{lines:?}"
        );
    }

    #[test]
    fn raw_lines_are_printed_only_in_raw_mode_and_paths_only_when_asked() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "stat", "-", "-", "in.txt")]);
        o.raw.push("EV\t0.1\t100\tstat\t-\t-\t6\tin.txt".into());
        clean_end(&mut o);
        let d = o.finish(0);
        let summary_only = report(&d, false, false);
        assert!(
            !summary_only.iter().any(|l| l.starts_with("dtrace ")),
            "{summary_only:?}"
        );
        let with_paths = report(&d, true, false);
        assert!(with_paths.iter().any(|l| l == "dtrace read /work/in.txt"));
        assert!(!with_paths.iter().any(|l| l.starts_with("dtrace raw")));
        let with_raw = report(&d, true, true);
        assert!(
            with_raw.iter().any(|l| l.starts_with("dtrace raw EV")),
            "{with_raw:?}"
        );
    }

    #[test]
    fn control_characters_in_paths_are_escaped_on_the_report() {
        let mut o = observer();
        feed(&mut o, &["EV\t0.1\t100\tstat\t-\t-\t3\ta\u{1b}b"]);
        clean_end(&mut o);
        let lines = report(&o.finish(0), true, false);
        assert!(
            lines.iter().any(|l| l == "dtrace read /work/a\\u{1b}b"),
            "{lines:?}"
        );
    }

    /// The fake tracer: a shell script that stands in for DTrace. It announces its own pid first,
    /// as the real tracer does. The root pid is `$0`.
    fn fake(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", &format!("echo \"TRACER $$\"; {script}")]);
        command
    }

    fn marker(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("stoop-macos-{name}-{}", std::process::id()))
    }

    #[test]
    fn a_tracer_that_never_arms_stops_the_command_from_running() {
        let file = marker("never");
        let _ = std::fs::remove_file(&file);
        let argv = [
            OsString::from("/usr/bin/touch"),
            file.clone().into_os_string(),
        ];
        let started = run_with(
            fake("cat >/dev/null; sleep 30"),
            "",
            &argv,
            Path::new("/"),
            Duration::from_millis(400),
            Duration::from_secs(1),
            false,
        );
        assert!(started.is_err());
        assert!(
            !file.exists(),
            "the command ran although the tracer never armed"
        );
    }

    #[test]
    fn a_tracer_that_exits_at_once_never_runs_the_command() {
        let file = marker("exits");
        let _ = std::fs::remove_file(&file);
        let argv = [
            OsString::from("/usr/bin/touch"),
            file.clone().into_os_string(),
        ];
        let started = run_with(
            fake("exit 1"),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(1),
            false,
        );
        assert!(started.is_err());
        assert!(!file.exists());
    }

    #[test]
    fn a_tracer_that_dies_after_arming_returns_the_status_unsound() {
        let file = marker("dies");
        let _ = std::fs::remove_file(&file);
        let argv = [
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from(format!("echo x >> '{}'; exit 7", file.display())),
        ];
        let d = run_with(
            fake("echo READY"),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(d.trace.status, 7);
        assert!(reasons(&d).iter().any(|r| r.contains("exit was not seen")));
        assert!(reasons(&d).iter().any(|r| r.contains("clean stop")));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "x\n");
        let _ = std::fs::remove_file(&file);
    }

    #[test]
    fn a_tracer_that_reports_a_loss_marks_the_run_unsound() {
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            fake("echo READY; echo 'dtrace: 3 drops on CPU 1'; printf 'EXIT\\t0.1\\t%s\\nSTOP\\nAGGEND\\n' \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(d.trace.status, 0);
        assert!(reasons(&d).iter().any(|r| r.contains("drops on CPU")));
        assert!(!reasons(&d).iter().any(|r| r.contains("clean stop")));
    }

    #[test]
    fn stderr_output_is_a_loss_and_makes_the_run_unsound() {
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            fake("echo READY; echo 'dtrace: 12 drops on CPU 0' >&2; printf 'EXIT\\t0.1\\t%s\\nSTOP\\nAGGEND\\n' \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert!(d.losses >= 1);
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("error stream") && r.contains("12 drops")));
    }

    #[test]
    fn an_unreadable_syscall_buffer_is_a_named_loss() {
        let mut o = recorder();
        o.feed("DFAULT\tpid=100\ttid=7\terrno=14\tepid=124\taction=1\toffset=12\tfault=1\taddress=0x1234\texec=sh");
        o.tracer_stderr(
            1,
            "dtrace: error on enabled probe ID 1 (syscall::open:return): invalid address",
        );
        let d = finished(o);
        assert_eq!(d.losses, 1);
        let first = reasons(&d)[0];
        assert!(first.starts_with(USER_BUFFER_UNREADABLE));
        assert!(first.contains("error stream") && first.contains("syscall::open:return"));
        assert!(first.contains("errno=14") && first.contains("exec=sh"));
    }

    #[test]
    fn a_fault_context_without_stderr_still_refuses_recording() {
        let mut o = recorder();
        o.feed("DFAULT\tpid=100\ttid=7\terrno=14");
        let d = finished(o);
        assert_eq!(d.losses, 1);
        assert!(reasons(&d)
            .iter()
            .any(|reason| reason.contains("probe fault") && reason.contains("errno=14")));
    }

    #[test]
    fn a_complete_fake_run_sees_the_commands_paths() {
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            fake("echo READY; printf 'EV\\t0.1\\t%s\\tstat\\t-\\t-\\t10\\t/etc/hosts\\nEXIT\\t0.2\\t%s\\nSTOP\\nAGGEND\\n' \"$0\" \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
        assert!(d.trace.touched.contains_key(Path::new("/etc/hosts")));
        assert_eq!(d.trace.status, 0);
    }

    #[test]
    fn raw_mode_keeps_every_line_the_tracer_printed() {
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            fake("echo READY; printf 'EV\\t0.1\\t%s\\tstat\\t-\\t-\\t10\\t/etc/hosts\\nEXIT\\t0.2\\t%s\\nSTOP\\nAGGEND\\n' \"$0\" \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            true,
        )
        .unwrap();
        assert_eq!(d.raw.len(), 5, "{:?}", d.raw);
    }

    #[test]
    fn a_non_utf8_path_makes_the_run_unsound() {
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            fake("echo READY; printf 'EV\\t0.1\\t%s\\tstat\\t-\\t-\\t1\\t\\377\\nEXIT\\t0.2\\t%s\\nSTOP\\nAGGEND\\n' \"$0\" \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert!(
            reasons(&d).iter().any(|r| r.contains("not valid UTF-8")),
            "{:?}",
            reasons(&d)
        );
    }

    #[test]
    fn a_command_named_with_a_dash_runs_as_it_does_untraced() {
        let argv = [OsString::from("-a")];
        let d = run_with(
            fake("echo READY; printf 'EXIT\\t0.1\\t%s\\nSTOP\\nAGGEND\\n' \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
        )
        .unwrap();
        assert_eq!(d.trace.status, 127);
    }

    #[test]
    fn a_tracer_that_ignores_interrupts_does_not_hold_the_run() {
        let argv = [OsString::from("/usr/bin/true")];
        let started = Instant::now();
        let d = run_with(
            fake("echo READY; trap '' INT; sleep 30"),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_millis(300),
            false,
        )
        .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the run waited {:?} for a tracer that never exits",
            started.elapsed()
        );
        assert_eq!(d.trace.status, 0);
        assert!(
            reasons(&d).iter().any(|r| r.contains("did not stop")),
            "{:?}",
            reasons(&d)
        );
    }

    /// A reader whose first read fails, as a broken pipe does.
    struct Broken;

    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("the pipe is broken"))
        }
    }

    #[test]
    fn a_wrapper_whose_release_is_dropped_exits_without_running_the_command() {
        let file = marker("released");
        let _ = std::fs::remove_file(&file);
        let argv = [
            OsString::from("/usr/bin/touch"),
            file.clone().into_os_string(),
        ];
        let (mut child, release) = start_held(&argv, Path::new("/")).unwrap();
        drop(release);
        assert_eq!(child.wait().unwrap().code(), Some(125));
        assert!(!file.exists(), "the command ran without its release");
    }

    #[test]
    fn a_released_command_starts_without_the_release_pipe() {
        let argv = [
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from("test -e /dev/fd/3 && exit 9; exit 0"),
        ];
        let (mut child, mut release) = start_held(&argv, Path::new("/")).unwrap();
        release.write_all(b"\n").unwrap();
        drop(release);
        assert_eq!(child.wait().unwrap().code(), Some(0));
    }

    #[test]
    fn a_line_that_never_ends_is_unsound() {
        let mut o = observer();
        let mut ready = None;
        read_lines(
            &b"EXIT\t0.1\t100\nSTOP"[..],
            &mut o,
            &mut ready,
            &mut None,
            false,
        );
        let d = o.finish(0);
        assert!(
            reasons(&d)
                .iter()
                .any(|r| r.contains("ended inside a line")),
            "{:?}",
            reasons(&d)
        );
    }

    #[test]
    fn a_read_error_on_the_tracers_output_is_unsound() {
        let mut o = observer();
        let mut ready = None;
        read_lines(Broken, &mut o, &mut ready, &mut None, false);
        let d = o.finish(0);
        assert!(
            reasons(&d).iter().any(|r| r.contains("could not be read")),
            "{:?}",
            reasons(&d)
        );
    }

    #[test]
    fn a_read_error_on_the_error_stream_is_unsound() {
        let mut o = observer();
        note_stderr(&mut o, &read_stderr(Broken));
        clean_end(&mut o);
        let d = o.finish(0);
        assert!(
            reasons(&d).iter().any(|r| r.contains("could not be read")),
            "{:?}",
            reasons(&d)
        );
    }

    #[test]
    fn every_byte_on_the_error_stream_is_a_loss_even_without_a_newline() {
        let mut o = observer();
        note_stderr(&mut o, &read_stderr(&b"drop"[..]));
        clean_end(&mut o);
        let d = o.finish(0);
        assert_eq!(d.losses, 1);
        assert!(reasons(&d).iter().any(|r| r.contains("error stream")));
    }

    #[test]
    fn an_exec_is_listed_and_counts_as_a_read() {
        let mut o = observer();
        feed(&mut o, &[&ev(100, "exec", "-", "-", "/usr/bin/true")]);
        clean_end(&mut o);
        let d = o.finish(0);
        assert_eq!(d.execs, [(100, PathBuf::from("/usr/bin/true"))]);
        assert!(d.trace.touched[Path::new("/usr/bin/true")].read);
    }

    fn never_dies(_pid: u32) -> bool {
        true
    }

    fn ignores_signals(_pid: u32, _signal: &str) {}

    static SIGNALS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn counts_signals(_pid: u32, _signal: &str) {
        SIGNALS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    #[test]
    fn a_tracer_that_stopped_by_itself_is_never_signalled() {
        // Its output ended and it exited, so its pid is free and may belong to another process.
        // A signal now, sent as root, could hit that process.
        SIGNALS.store(0, std::sync::atomic::Ordering::SeqCst);
        let control = Control {
            signal: counts_signals,
            alive: tracer_alive,
        };
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_controlled(
            fake("echo \"TRACER $$\"; echo READY; printf 'EXIT\\t0.2\\t%s\\nSTOP\\nAGGEND\\n' \"$0\""),
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_secs(5),
            false,
            control,
            Mode::Diagnostic,
        )
        .unwrap();
        assert_eq!(SIGNALS.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!reasons(&d).iter().any(|r| r.contains("still running")));
    }

    #[test]
    fn a_pid_that_does_not_exist_is_gone_and_a_live_one_is_not() {
        assert!(tracer_alive(std::process::id()));
        // launchd is owned by root: as a normal user kill(1, 0) fails with EPERM, which means
        // the process exists. Reading that as "gone" is the sudo-refusal mistake again.
        assert!(tracer_alive(1), "a root-owned process read as gone");
        let mut child = Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        assert!(!tracer_alive(pid), "an exited, reaped pid reads as alive");
    }

    #[test]
    fn only_the_first_tracer_announcement_counts_and_pids_0_and_1_never_do() {
        for (input, expect) in [
            (&b"TRACER 42\nREADY\n"[..], Some(42)),
            (&b"TRACER 0\nTRACER 42\n"[..], None),
            (&b"TRACER 1\n"[..], None),
            (&b"TRACER 42\nTRACER 43\n"[..], Some(42)),
        ] {
            let (tx, rx) = mpsc::channel();
            let mut o = observer();
            let mut ready = None;
            let mut pid = Some(tx);
            read_lines(input, &mut o, &mut ready, &mut pid, false);
            drop(pid);
            assert_eq!(
                rx.try_recv().ok(),
                expect,
                "{:?}",
                String::from_utf8_lossy(input)
            );
            if input.starts_with(b"TRACER 42\nTRACER 43") {
                let d = o.finish(0);
                assert!(
                    reasons(&d).iter().any(|r| r.contains("could not be read")),
                    "a second announcement was not reported: {:?}",
                    reasons(&d)
                );
            }
        }
    }

    #[test]
    fn a_tracer_that_survives_kill_is_reported_as_left_running() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let control = Control {
            signal: ignores_signals,
            alive: never_dies,
        };
        let started = Instant::now();
        let gone = reap(&mut child, pid, Duration::from_millis(200), control);
        assert!(!gone, "a tracer that survives KILL was reported gone");
        assert!(started.elapsed() < Duration::from_secs(5));
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn the_launcher_stops_the_pid_the_tracer_announced_not_the_process_it_started() {
        let marker = marker("announced");
        let _ = std::fs::remove_file(&marker);
        // The announced process is a background sleep. A background job of a non-interactive
        // shell ignores SIGINT, so only the launcher's escalation to KILL, sent to that pid, stops
        // it. Signalling the shell instead would leave the sleep running.
        let mut tracer = Command::new("/bin/sh");
        tracer.args([
            "-c",
            &format!(
                "sleep 30 & echo $! > '{}'; echo \"TRACER $!\"; echo READY; wait",
                marker.display()
            ),
        ]);
        let argv = [OsString::from("/usr/bin/true")];
        let d = run_with(
            tracer,
            "",
            &argv,
            Path::new("/"),
            Duration::from_secs(5),
            Duration::from_millis(300),
            false,
        )
        .unwrap();
        assert!(
            !reasons(&d).iter().any(|r| r.contains("left running")),
            "{:?}",
            reasons(&d)
        );
        let pid: i32 = std::fs::read_to_string(&marker)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(!alive, "the announced process {pid} is still running");
        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn a_command_is_not_released_when_the_tracer_announces_no_pid() {
        let file = marker("nopid");
        let _ = std::fs::remove_file(&file);
        let argv = [
            OsString::from("/usr/bin/touch"),
            file.clone().into_os_string(),
        ];
        let mut tracer = Command::new("/bin/sh");
        tracer.args(["-c", "echo READY; sleep 30"]);
        let error = run_with(
            tracer,
            "",
            &argv,
            Path::new("/"),
            Duration::from_millis(400),
            Duration::from_secs(1),
            false,
        )
        .err()
        .expect("a tracer that announces no pid must not run the command");
        assert!(
            error.to_string().contains("did not announce its pid"),
            "{error}"
        );
        assert!(!file.exists(), "the command ran without a known tracer pid");
    }

    #[test]
    fn the_tracer_pid_line_is_consumed_and_is_not_a_record_or_raw_output() {
        let mut o = observer();
        let (tx, rx) = mpsc::channel::<u32>();
        let mut ready = None;
        let mut pid = Some(tx);
        read_lines(
            &b"TRACER 42\nEXIT\t0.1\t100\nSTOP\nAGGEND\n"[..],
            &mut o,
            &mut ready,
            &mut pid,
            true,
        );
        assert_eq!(rx.try_recv().ok(), Some(42));
        let d = o.finish(0);
        assert_eq!(d.raw, ["EXIT\t0.1\t100", "STOP", "AGGEND"]);
        assert!(!reasons(&d).iter().any(|r| r.contains("could not be read")));
    }

    // The recording observer and the descriptor, spawn and census rules.

    fn recorder() -> Observer {
        let mut observer = Observer::recording(100, Path::new("/work"), false);
        observer.saw_root_exec = true;
        observer
    }

    fn ret(pid: u32, ts: u64, entry: u64, fd: i32) -> String {
        format!("RET\t0.{ts}\t{pid}\t0.{entry}\t{fd}")
    }

    /// The footer of a run whose calls account for every event it reported.
    fn end(observer: &mut Observer) {
        observer.settle();
        let mut census = vec![
            format!(
                "AGG\tfork\t{}",
                observer.spawns.len() + observer.pending.len()
            ),
            format!("AGG\texecve\t{}", observer.execs.len()),
        ];
        // A reported path is a call the tree made, so the census of a synthetic run counts it.
        census.extend(
            observer
                .reported
                .iter()
                .map(|(name, count)| format!("AGG\t{name}\t{count}")),
        );
        for line in &census {
            observer.feed(line);
        }
        feed(observer, &["EXIT\t0.900\t100", "STOP", "AGGEND"]);
    }

    fn finished(mut observer: Observer) -> Diagnostic {
        end(&mut observer);
        observer.finish(0)
    }

    #[test]
    fn a_recording_run_has_no_standing_reason() {
        let d = finished(recorder());
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_path_call_that_reported_no_path_makes_the_run_unsound() {
        // A NULL path: the call is in the census, and no record carries its path.
        let mut o = recorder();
        feed(&mut o, &["AGG\taccess\t1"]);
        let d = finished(o);
        assert!(reasons(&d)
            .contains(&"it made 1 call(s) to access whose path the tracer did not report"));
    }

    #[test]
    fn a_reported_path_with_no_call_behind_it_makes_the_run_unsound() {
        let mut o = recorder();
        feed(&mut o, &[&ev_at(10, 100, "access", "-", "-", "/work/x")]);
        o.settle();
        feed(
            &mut o,
            &[
                "AGG\tfork\t0",
                "AGG\texecve\t0",
                "EXIT\t0.900\t100",
                "STOP",
                "AGGEND",
            ],
        );
        let d = o.finish(0);
        assert!(reasons(&d)
            .contains(&"the tracer reported 1 path(s) for access that no call in the tree made"));
    }

    #[test]
    fn a_second_path_is_not_a_second_call() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "rename", "-", "-", "/work/a"),
                &ev_at(10, 100, "rename:2", "-", "-", "/work/b"),
            ],
        );
        o.settle();
        feed(
            &mut o,
            &[
                "AGG\tfork\t0",
                "AGG\texecve\t0",
                "AGG\trename\t1",
                "EXIT\t0.900\t100",
                "STOP",
                "AGGEND",
            ],
        );
        let d = o.finish(0);
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_return_seen_before_its_path_record_still_places_the_descriptor() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ret(100, 11, 10, 3),
                &ev_at(10, 100, "open", "-", "1048576", "/work/a"),
                &ev_at(12, 100, "openat", "3", "0", "child"),
            ],
        );
        let d = finished(o);
        assert!(d.trace.touched.contains_key(Path::new("/work/a/child")));
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_failure_seen_before_its_path_record_still_marks_the_lookup_failed() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &fail_with(100, 2, 10, "/work/missing"),
                &ev_at(10, 100, "stat", "-", "-", "/work/missing"),
            ],
        );
        let d = finished(o);
        assert!(d.failed.contains(Path::new("/work/missing")));
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn the_system_loaders_descriptor_lookups_are_placed() {
        // The shape of every dyld start on a current macOS: open the root, then walk down by
        // descriptor.
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "537919488", "/work/a"),
                &ret(100, 11, 10, 3),
                &ev_at(12, 100, "openat", "3", "1048576", "b/c"),
                &ret(100, 13, 12, 4),
                &ev_at(14, 100, "stat", "4", "-", "d/"),
                &ev_at(15, 100, "openat", "4", "1048576", "d/"),
                &ret(100, 16, 15, 6),
            ],
        );
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new(), "{:?}", d.unplaced);
        assert!(d.trace.touched.contains_key(Path::new("/work/a/b/c")));
        assert!(d.trace.touched.contains_key(Path::new("/work/a/b/c/d")));
        assert!(d.unplaced.is_empty());
    }

    #[test]
    fn a_descriptor_that_was_never_seen_opened_is_unknown() {
        let mut o = recorder();
        feed(&mut o, &[&ev(100, "openat", "9", "0", "x")]);
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("did not see opened")));
        assert!(d.unplaced.contains(&(9, "x".into())));
    }

    #[test]
    fn a_closed_descriptor_is_unknown_again() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/a"),
                &ret(100, 11, 10, 3),
                "CLOSE\t0.12\t100\t3",
                &ev_at(13, 100, "openat", "3", "0", "x"),
            ],
        );
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("did not see opened")));
    }

    #[test]
    fn a_duplicate_names_the_same_directory() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/a"),
                &ret(100, 11, 10, 3),
                "DUP\t0.12\t100\t3\t5\tdup",
                "CLOSE\t0.13\t100\t3",
                &ev_at(14, 100, "openat", "5", "0", "x"),
            ],
        );
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.trace.touched.contains_key(Path::new("/work/a/x")));
    }

    #[test]
    fn a_duplicate_of_an_unknown_descriptor_forgets_the_target() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/a"),
                &ret(100, 11, 10, 5),
                "DUP\t0.12\t100\t7\t5\tdup2",
                &ev_at(14, 100, "openat", "5", "0", "x"),
            ],
        );
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("did not see opened")));
    }

    #[test]
    fn a_descriptor_the_tracer_could_not_name_replaces_the_old_meaning_of_its_number() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/a"),
                &ret(100, 11, 10, 3),
                // A return with no open the tracer reported: the number now means something else.
                &ret(100, 12, 11, 3),
                &ev_at(14, 100, "openat", "3", "0", "x"),
            ],
        );
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("did not see opened")));
    }

    #[test]
    fn a_failed_mkdir_does_not_turn_an_existing_directory_into_an_output() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "mkdir", "-", "-", "/work/existing"),
                &fail_with(100, 17, 10, "/work/existing"),
                &ev_at(20, 100, "mkdir", "-", "-", "/work/fresh"),
            ],
        );
        let d = finished(o);
        assert_eq!(d.trace.created_dirs, [PathBuf::from("/work/fresh")]);
        assert!(!d.trace.written.contains(Path::new("/work/existing")));
        assert!(d.trace.written.contains(Path::new("/work/fresh")));
        assert!(d.trace.touched.contains_key(Path::new("/work/existing")));
    }

    #[test]
    fn a_tolerated_error_does_not_erase_an_earlier_permission_error_for_the_same_path() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "access", "-", "-", "/work/file"),
                &fail_with(100, 13, 10, "/work/file"),
                &ev_at(20, 100, "readlink", "-", "-", "/work/file"),
                &fail_with(100, 22, 20, "/work/file"),
            ],
        );
        let d = finished(o);
        assert!(
            reasons(&d).iter().any(|r| r.contains("error 13")),
            "{:?}",
            reasons(&d)
        );
    }

    #[test]
    fn a_setexec_spawn_is_refused_without_any_child_edge() {
        let mut o = recorder();
        feed(&mut o, &["SFAH\t0.5\t100\t7\t0\t0\t0\t64"]);
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("replaced itself")));
    }

    #[test]
    fn two_calls_that_began_at_one_instant_are_refused_when_recording() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "stat", "-", "-", "/work/a"),
                &ev_at(10, 100, "stat", "-", "-", "/work/b"),
            ],
        );
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("same instant")));
    }

    #[test]
    fn dot_dot_is_applied_after_a_real_directory_and_kept_after_anything_else() {
        assert_eq!(
            join(Path::new("/"), Path::new("/usr/bin/../lib")),
            PathBuf::from("/usr/lib")
        );
        assert_eq!(
            join(Path::new("/"), Path::new("/no/such/dir/../x")),
            PathBuf::from("/no/such/dir/../x")
        );
    }

    #[test]
    fn a_failed_open_leaves_no_descriptor() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/missing"),
                &fail_with(100, 2, 10, "/work/missing"),
            ],
        );
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.failed.contains(Path::new("/work/missing")));
        assert!(d.trace.touched.contains_key(Path::new("/work/missing")));
    }

    #[test]
    fn listing_a_directory_through_its_descriptor_marks_it_listed() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "1048576", "/work/dir"),
                &ret(100, 11, 10, 3),
                "LIST\t0.12\t100\t3",
            ],
        );
        let d = finished(o);
        assert!(d.trace.touched[Path::new("/work/dir")].listed);
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn listing_through_an_unknown_descriptor_is_unsound() {
        let mut o = recorder();
        feed(&mut o, &["LIST\t0.12\t100\t3"]);
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("listed")));
    }

    #[test]
    fn fchdir_moves_the_working_directory_to_the_descriptors_directory() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "1048576", "/work/sub"),
                &ret(100, 11, 10, 3),
                "FCHDIR\t0.12\t100\t3\t0",
                &ev_at(13, 100, "stat", "-", "-", "file"),
            ],
        );
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.trace.touched.contains_key(Path::new("/work/sub/file")));
    }

    #[test]
    fn a_failed_fchdir_leaves_the_directory_alone() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                "FCHDIR\t0.12\t100\t3\t-1",
                &ev_at(13, 100, "stat", "-", "-", "file"),
            ],
        );
        let d = finished(o);
        assert!(d.trace.touched.contains_key(Path::new("/work/file")));
    }

    #[test]
    fn a_change_through_a_read_only_descriptor_is_a_write() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "0", "/work/f"),
                &ret(100, 11, 10, 3),
                "FDW\t0.12\t100\t3\tfchmod\t10",
            ],
        );
        let d = finished(o);
        assert!(d.trace.written.contains(Path::new("/work/f")));
    }

    #[test]
    fn a_change_through_a_writable_descriptor_adds_nothing() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "2", "/work/f"),
                &ret(100, 11, 10, 3),
                "FDW\t0.12\t100\t3\tftruncate\t10",
            ],
        );
        let d = finished(o);
        assert_eq!(d.trace.written.len(), 1);
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_change_through_an_unknown_descriptor_is_unsound() {
        let mut o = recorder();
        feed(&mut o, &["FDW\t0.12\t100\t3\tfchmod\t10"]);
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("changed through")));
    }

    #[test]
    fn a_forked_child_inherits_the_descriptors() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "open", "-", "1048576", "/work/a"),
                &ret(100, 11, 10, 3),
                "SPAWN\t0.12\t100\t200",
                &ev_at(13, 200, "openat", "3", "0", "x"),
                "EXIT\t0.14\t200",
            ],
        );
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.trace.touched.contains_key(Path::new("/work/a/x")));
    }

    fn spawn_with(actions: &[&str], header: &str) -> Diagnostic {
        let mut o = recorder();
        let mut lines = vec![
            ev_at(10, 100, "open", "-", "1048576", "/work/a"),
            ret(100, 11, 10, 3),
            header.to_owned(),
        ];
        lines.extend(actions.iter().map(|line| (*line).to_owned()));
        lines.push("SPAWNX\t0.20\t100\t200\t7".to_owned());
        lines.push(ev_at(21, 200, "stat", "-", "-", "rel"));
        lines.push(ev_at(22, 200, "openat", "3", "0", "inherited"));
        lines.push("EXIT\t0.23\t200".to_owned());
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        feed(&mut o, &refs);
        finished(o)
    }

    fn action(index: u32, kind: i32, fd: i32, x: i32, path: &str) -> String {
        format!(
            "SFA\t0.15\t100\t7\t{index}\t{kind}\t{fd}\t{x}\t{}\t{path}",
            path.len()
        )
    }

    #[test]
    fn a_spawn_without_file_actions_inherits_the_directory_and_descriptors() {
        let d = spawn_with(&[], "SFAH\t0.14\t100\t7\t0\t0\t0\t0");
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.trace.touched.contains_key(Path::new("/work/rel")));
        assert!(d.trace.touched.contains_key(Path::new("/work/a/inherited")));
    }

    #[test]
    fn a_failed_spawn_without_a_child_does_not_require_action_records() {
        let header = format!("SFAH\t0.14\t100\t7\t{}\t1\t0\t0", 8 + script::ACTION_SIZE);
        let mut o = recorder();
        feed(&mut o, &[&header]);
        let failed = finished(o);
        assert_eq!(reasons(&failed), Vec::<&str>::new());
        assert_eq!(failed.processes, 1);

        // Once a child exists, the same missing action must make the run unsound.
        let linked = spawn_with(&[], &header);
        assert!(reasons(&linked).contains(&SPAWN_ACTIONS));
    }

    #[test]
    fn spawn_actions_seen_before_their_header_still_describe_the_child() {
        let mut o = recorder();
        let a = action(0, 5, 0, 0, "/work/elsewhere");
        let header = format!("SFAH\t0.14\t100\t7\t{}\t1\t0\t0", 8 + script::ACTION_SIZE);
        feed(
            &mut o,
            &[
                &a,
                &header,
                "SPAWNX\t0.20\t100\t200\t7",
                &ev_at(21, 200, "stat", "-", "-", "rel"),
                "EXIT\t0.23\t200",
            ],
        );
        let d = finished(o);
        assert!(d
            .trace
            .touched
            .contains_key(Path::new("/work/elsewhere/rel")));
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_spawn_path_at_the_string_limit_is_refused_as_cut_off() {
        let long = format!("/work/{}", "a".repeat(STRSIZE - 1 - "/work/".len()));
        let a = action(0, 5, 0, 0, &long);
        let header = format!("SFAH\t0.14\t100\t7\t{}\t1\t0\t0", 8 + script::ACTION_SIZE);
        let d = spawn_with(&[&a], &header);
        assert!(reasons(&d).contains(&CUT_OFF));
    }

    #[test]
    fn a_spawn_path_just_under_the_string_limit_is_kept() {
        let long = format!("/work/{}", "a".repeat(STRSIZE - 2 - "/work/".len()));
        let a = action(0, 5, 0, 0, &long);
        let header = format!("SFAH\t0.14\t100\t7\t{}\t1\t0\t0", 8 + script::ACTION_SIZE);
        let d = spawn_with(&[&a], &header);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d
            .trace
            .touched
            .contains_key(Path::new(&format!("{long}/rel"))));
    }

    #[test]
    fn the_script_reads_strings_at_the_decoders_limit() {
        let program = script::build(&std::collections::BTreeSet::new());
        assert!(program.contains(&format!("#pragma D option strsize={STRSIZE}\n")));
    }

    #[test]
    fn a_spawn_with_a_chdir_action_changes_the_childs_directory() {
        let size = 8 + script::ACTION_SIZE;
        let a = action(0, 5, 0, 0, "/work/elsewhere");
        let d = spawn_with(&[&a], &format!("SFAH\t0.14\t100\t7\t{size}\t1\t0\t0"));
        assert!(d
            .trace
            .touched
            .contains_key(Path::new("/work/elsewhere/rel")));
        assert!(!d.trace.touched.contains_key(Path::new("/work/rel")));
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_spawn_with_open_close_and_dup_actions_updates_the_childs_descriptors() {
        let size = 8 + 4 * script::ACTION_SIZE;
        let actions = [
            action(0, 0, 7, 0, "/work/dir"),
            action(1, 2, 7, 8, ""),
            action(2, 1, 7, 0, ""),
            action(3, 1, 3, 0, ""),
        ];
        let refs: Vec<&str> = actions.iter().map(String::as_str).collect();
        let d = spawn_with(&refs, &format!("SFAH\t0.14\t100\t7\t{size}\t4\t0\t0"));
        // The child's open of /work/dir was read, and descriptor 3 was closed in the child, so
        // the lookup relative to it cannot be placed.
        assert!(d.trace.touched.contains_key(Path::new("/work/dir")));
        assert!(reasons(&d).iter().any(|r| r.contains("did not see opened")));
    }

    #[test]
    fn a_spawn_fileport_invalidates_the_replaced_destination() {
        let size = 8 + script::ACTION_SIZE;
        let header = format!("SFAH\t0.14\t100\t7\t{size}\t1\t0\t0");
        let action = action(0, 4, 77, 3, "");
        let d = spawn_with(&[&action], &header);
        assert!(reasons(&d).contains(&DESCRIPTOR_UNKNOWN));
        assert!(!d.trace.touched.contains_key(Path::new("/work/a/inherited")));
    }

    #[test]
    fn a_spawn_fileport_keeps_a_descriptor_equal_to_the_port_name() {
        let size = 8 + script::ACTION_SIZE;
        let header = format!("SFAH\t0.14\t100\t7\t{size}\t1\t0\t0");
        let action = action(0, 4, 3, 77, "");
        let d = spawn_with(&[&action], &header);
        assert_eq!(reasons(&d), Vec::<&str>::new());
        assert!(d.trace.touched.contains_key(Path::new("/work/a/inherited")));
    }

    #[test]
    fn a_spawn_open_action_that_writes_is_a_write() {
        let size = 8 + script::ACTION_SIZE;
        let a = action(0, 0, 1, 0x601, "/work/out.log");
        let d = spawn_with(&[&a], &format!("SFAH\t0.14\t100\t7\t{size}\t1\t0\t0"));
        assert!(d.trace.written.contains(Path::new("/work/out.log")));
    }

    #[test]
    fn a_spawn_whose_actions_do_not_add_up_is_unsound() {
        for header in [
            // A size that is not eight bytes plus one action per count.
            "SFAH\t0.14\t100\t7\t99\t1\t0\t0".to_owned(),
            // More actions than the tracer reports.
            format!(
                "SFAH\t0.14\t100\t7\t{}\t17\t0\t0",
                8 + 17 * script::ACTION_SIZE
            ),
            // An action that was not reported.
            format!("SFAH\t0.14\t100\t7\t{}\t1\t0\t0", 8 + script::ACTION_SIZE),
        ] {
            let d = spawn_with(&[], &header);
            assert!(
                reasons(&d).iter().any(|r| r.contains("file actions")),
                "{header}: {:?}",
                reasons(&d)
            );
            assert!(!d.trace.touched.contains_key(Path::new("/work/rel")));
        }
    }

    #[test]
    fn a_spawn_that_replaces_its_own_process_or_uses_other_attributes_is_unsound() {
        let setexec = spawn_with(&[], "SFAH\t0.14\t100\t7\t0\t0\t0\t64");
        assert!(reasons(&setexec)
            .iter()
            .any(|r| r.contains("replaced itself")));
        let other = spawn_with(&[], "SFAH\t0.14\t100\t7\t0\t0\t1\t0");
        assert!(reasons(&other).iter().any(|r| r.contains("attributes")));
    }

    #[test]
    fn a_spawn_nobody_described_leaves_the_child_unknown() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                "SPAWNX\t0.20\t100\t200\t7",
                &ev_at(21, 200, "stat", "-", "-", "rel"),
                "EXIT\t0.23\t200",
            ],
        );
        let d = finished(o);
        assert!(reasons(&d).iter().any(|r| r.contains("file actions")));
    }

    #[test]
    fn the_census_accepts_known_calls_and_names_the_others() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                "AGG\tread\t10",
                "AGG\tmmap\t3",
                "AGG\tstat64\t4",
                "AGG\tfsctl\t1",
                "AGG\tclonefile_made_up\t2",
                "AGG\tfcntl\t0",
            ],
        );
        let d = finished(o);
        let all = reasons(&d);
        let named: Vec<&&str> = all
            .iter()
            .filter(|r| r.contains("does not model"))
            .collect();
        assert_eq!(named.len(), 1, "{:?}", reasons(&d));
        assert!(named[0].contains("fsctl") && named[0].contains("clonefile_made_up"));
        assert!(!named[0].contains("read") && !named[0].contains("mmap"));
    }

    #[test]
    fn a_call_with_a_zero_count_is_not_a_call() {
        let mut o = recorder();
        feed(&mut o, &["AGG\tfsctl\t0"]);
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn an_exec_or_child_with_no_call_behind_it_is_unsound() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                "SPAWN\t0.1\t100\t200",
                &ev_at(2, 200, "exec", "-", "-", "/usr/bin/true"),
                "EXIT\t0.3\t200",
                "EXIT\t0.900\t100",
                "STOP",
                "AGGEND",
            ],
        );
        let text = reasons(&o.finish(0)).join(" | ");
        assert!(text.contains("1 exec(s) for 0 exec call(s)"), "{text}");
        assert!(text.contains("1 child process(es) for 0"), "{text}");
    }

    #[test]
    fn a_run_whose_launched_command_was_never_seen_executing_is_unsound() {
        let mut o = Observer::recording(100, Path::new("/work"), false);
        feed(&mut o, &["EXIT\t0.900\t100", "STOP", "AGGEND"]);
        let d = o.finish(0);
        assert!(reasons(&d)
            .iter()
            .any(|r| r.contains("no exec of the launched")));
    }

    #[test]
    fn calls_that_account_for_the_events_are_accepted() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                "AGG\tposix_spawn\t1",
                "AGG\texecve\t1",
                "SPAWN\t0.1\t100\t200",
                &ev_at(2, 200, "exec", "-", "-", "/usr/bin/true"),
                "EXIT\t0.3\t200",
                "EXIT\t0.900\t100",
                "STOP",
                "AGGEND",
            ],
        );
        assert_eq!(reasons(&o.finish(0)), Vec::<&str>::new());
    }

    #[test]
    fn a_run_without_its_census_is_unsound() {
        let mut o = recorder();
        feed(&mut o, &["EXIT\t0.900\t100", "STOP"]);
        let d = o.finish(0);
        assert!(reasons(&d).iter().any(|r| r.contains("census")));
    }

    #[test]
    fn the_network_is_a_reason_unless_it_is_allowed() {
        for (line, allow) in [
            ("AGG\tconnect\t1", false),
            ("AGG\tsendto\t2", false),
            ("NETAGG\tsocket\t1", false),
        ] {
            let mut o = Observer::recording(100, Path::new("/work"), allow);
            o.saw_root_exec = true;
            feed(&mut o, &[line, "NET\t0.5\t100\t2\t8765\t127.0.0.1"]);
            let d = finished(o);
            let text = reasons(&d).join(" | ");
            assert!(text.contains("network"), "{line}: {text}");
            assert!(text.contains("127.0.0.1:8765"), "{line}: {text}");
        }
        let mut o = Observer::recording(100, Path::new("/work"), true);
        o.saw_root_exec = true;
        feed(&mut o, &["AGG\tconnect\t1", "NETAGG\tsocket\t1"]);
        let d = finished(o);
        assert_eq!(reasons(&d), Vec::<&str>::new());
    }

    #[test]
    fn a_lookup_that_failed_for_a_reason_other_than_absence_is_unsound_when_recording() {
        let mut o = recorder();
        feed(
            &mut o,
            &[
                &ev_at(10, 100, "stat", "-", "-", "/work/secret"),
                &fail_with(100, 13, 10, "/work/secret"),
                &ev_at(11, 100, "stat", "-", "-", "/work/gone"),
                &fail_with(100, 2, 11, "/work/gone"),
                &ev_at(12, 100, "readlink", "-", "-", "/work/plain"),
                &fail_with(100, 22, 12, "/work/plain"),
            ],
        );
        let d = finished(o);
        let text = reasons(&d).join(" | ");
        assert!(
            text.contains("/work/secret") && text.contains("error 13"),
            "{text}"
        );
        assert!(
            !text.contains("/work/gone") && !text.contains("/work/plain"),
            "{text}"
        );
        assert_eq!(d.errnos[Path::new("/work/secret")], 13);
    }

    #[test]
    fn the_diagnostic_does_not_judge_error_codes() {
        let mut o = observer();
        feed(
            &mut o,
            &[
                &ev(100, "stat", "-", "-", "/work/secret"),
                &fail_with(100, 13, 1, "/work/secret"),
            ],
        );
        clean_end(&mut o);
        let d = o.finish(0);
        assert_eq!(reasons(&d), [DIAGNOSTIC_ONLY]);
    }

    #[test]
    fn a_path_with_dots_keeps_them_for_the_recorder() {
        let mut o = recorder();
        feed(&mut o, &[&ev(100, "stat", "-", "-", "link/../x")]);
        let d = finished(o);
        assert!(d.trace.touched.contains_key(Path::new("/work/link/../x")));
    }

    #[test]
    fn the_dtrace_program_names_the_tracer_with_the_os_build() {
        assert!(tracer_name().starts_with("dtrace-"));
    }

    // What `finalize` adds from the file system.

    struct Tree {
        root: PathBuf,
    }

    impl Tree {
        fn new(name: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("stoop-fin-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Self {
                root: std::fs::canonicalize(root).unwrap(),
            }
        }

        fn diagnostic(&self, started_after_ms: u64) -> Diagnostic {
            let mut d = finished({
                let mut o = Observer::recording(100, &self.root, false);
                o.saw_root_exec = true;
                o
            });
            std::thread::sleep(Duration::from_millis(started_after_ms));
            d.started = Some(std::time::SystemTime::now());
            d
        }

        fn finalize(&self, d: &mut Diagnostic) {
            self.finalize_ignoring(d, &[]);
        }

        fn finalize_ignoring(&self, d: &mut Diagnostic, patterns: &[&str]) {
            let patterns = patterns.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
            let ignore = crate::ignore::Ignore::new(&patterns, None, &[]);
            let scope = Scope {
                root: &self.root,
                real_root: self.root.clone(),
                ignore: &ignore,
                oid_epoch: None,
                observe_reads: false,
                consumption_candidates: None,
                unit_floor: false,
            };
            finalize(d, &scope);
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn finalize_keys_what_the_run_wrote_inside_the_repository() {
        let tree = Tree::new("keys");
        std::fs::write(tree.root.join("out.txt"), "x").unwrap();
        std::fs::create_dir(tree.root.join("build")).unwrap();
        let mut d = tree.diagnostic(60);
        d.trace.written.insert(tree.root.join("out.txt"));
        d.trace.written.insert(tree.root.join("build"));
        d.trace.created_dirs.push(tree.root.join("build"));
        d.trace.written.insert(PathBuf::from("/tmp/elsewhere"));
        d.trace.written.insert(tree.root.join(".git/config"));
        tree.finalize(&mut d);
        let keys: BTreeSet<&str> = d.trace.keys.values().map(String::as_str).collect();
        assert_eq!(keys, BTreeSet::from(["build", "out.txt"]));
        assert!(d
            .trace
            .file_command_writes
            .contains(Path::new("/tmp/elsewhere")));
        assert!(d.trace.oid_attrs_changed);
        assert!(d
            .trace
            .unplannable
            .iter()
            .any(|r| r.contains("before the run")));
        assert_eq!(d.trace.unsound, Vec::<String>::new());
    }

    #[test]
    fn finalize_follows_a_write_through_a_symlink_to_its_target() {
        let tree = Tree::new("through");
        std::fs::write(tree.root.join("real.txt"), "x").unwrap();
        std::os::unix::fs::symlink("real.txt", tree.root.join("alias")).unwrap();
        let mut d = tree.diagnostic(60);
        d.trace.written.insert(tree.root.join("alias"));
        d.follow_writes.insert(tree.root.join("alias"));
        tree.finalize(&mut d);
        let keys: BTreeSet<&str> = d.trace.keys.values().map(String::as_str).collect();
        assert_eq!(keys, BTreeSet::from(["real.txt"]));
        assert!(!d.trace.written.contains(&tree.root.join("alias")));
        assert!(d.trace.touched[&tree.root.join("alias")].read);
        assert!(d
            .trace
            .unplannable
            .iter()
            .any(|r| r.contains("through the symlink")));
    }

    #[test]
    fn finalize_follows_an_interpreter_named_by_a_hash_bang_line() {
        let tree = Tree::new("shebang");
        let script = tree.root.join("run.sh");
        std::fs::write(&script, "#!/bin/sh -e\necho hi\n").unwrap();
        let mut d = tree.diagnostic(60);
        d.execs.push((100, script));
        tree.finalize(&mut d);
        let touch = d.trace.touched[Path::new("/bin/sh")];
        assert!(touch.read && touch.content);
    }

    #[test]
    fn finalize_refuses_a_relative_interpreter() {
        let tree = Tree::new("relative");
        let script = tree.root.join("run.sh");
        std::fs::write(&script, "#!interp\n").unwrap();
        let mut d = tree.diagnostic(60);
        d.execs.push((100, script));
        tree.finalize(&mut d);
        assert!(d
            .trace
            .unsound
            .iter()
            .any(|r| r.contains("relative interpreter")));
    }

    #[test]
    fn running_env_or_printenv_reads_the_whole_environment() {
        let tree = Tree::new("env");
        let mut d = tree.diagnostic(60);
        d.execs.push((100, PathBuf::from("/usr/bin/env")));
        tree.finalize(&mut d);
        assert!(d.trace.reads_full_environment);
        let mut d = tree.diagnostic(60);
        d.execs.push((100, PathBuf::from("/bin/cat")));
        tree.finalize(&mut d);
        assert!(!d.trace.reads_full_environment);
    }

    #[test]
    fn a_file_that_changed_during_the_run_is_a_reason_not_to_record() {
        let tree = Tree::new("change");
        let steady = tree.root.join("steady.txt");
        let moving = tree.root.join("moving.txt");
        std::fs::write(&steady, "a").unwrap();
        std::fs::write(&moving, "a").unwrap();
        let mut d = tree.diagnostic(80);
        std::thread::sleep(Duration::from_millis(5));
        std::fs::write(&moving, "b").unwrap();
        d.trace.touched.insert(steady.clone(), Touch::default());
        d.trace.touched.insert(moving.clone(), Touch::default());
        tree.finalize(&mut d);
        let text = d.trace.unsound.join(" | ");
        assert!(
            text.contains("moving.txt changed while the command ran"),
            "{text}"
        );
        assert!(!text.contains("steady.txt"), "{text}");
    }

    #[test]
    fn a_file_the_run_wrote_is_not_judged_by_its_change_time() {
        let tree = Tree::new("own");
        let out = tree.root.join("out.txt");
        let mut d = tree.diagnostic(80);
        std::fs::write(&out, "b").unwrap();
        d.trace.touched.insert(out.clone(), Touch::default());
        d.trace.written.insert(out);
        tree.finalize(&mut d);
        assert_eq!(d.trace.unsound, Vec::<String>::new());
    }

    #[test]
    fn a_symlink_that_moved_during_the_run_taints_what_was_read_through_it() {
        let tree = Tree::new("link");
        std::fs::create_dir(tree.root.join("one")).unwrap();
        std::fs::create_dir(tree.root.join("two")).unwrap();
        std::fs::write(tree.root.join("one/f"), "1").unwrap();
        std::fs::write(tree.root.join("two/f"), "2").unwrap();
        std::os::unix::fs::symlink("one", tree.root.join("cur")).unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::remove_file(tree.root.join("cur")).unwrap();
        std::os::unix::fs::symlink("two", tree.root.join("cur")).unwrap();
        d.trace
            .touched
            .insert(tree.root.join("cur/f"), Touch::default());
        tree.finalize(&mut d);
        assert!(
            d.trace.unsound.iter().any(|r| r.contains("cur changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn a_listed_directory_the_run_wrote_into_is_not_judged_by_its_change_time() {
        let tree = Tree::new("listed");
        std::fs::create_dir(tree.root.join("dir")).unwrap();
        std::fs::create_dir(tree.root.join("other")).unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::write(tree.root.join("dir/new"), "x").unwrap();
        std::fs::write(tree.root.join("other/new"), "x").unwrap();
        for name in ["dir", "other"] {
            let touch = d.trace.touched.entry(tree.root.join(name)).or_default();
            touch.listed = true;
            touch.read = true;
        }
        d.trace.written.insert(tree.root.join("dir/new"));
        tree.finalize(&mut d);
        let text = d.trace.unsound.join(" | ");
        assert!(text.contains("other changed"), "{text}");
        assert!(!text.contains("dir changed"), "{text}");
    }

    #[test]
    fn an_ignored_device_change_does_not_hide_a_changed_input() {
        let tree = Tree::new("ignore-device");
        let moving = tree.root.join("moving.txt");
        std::fs::write(&moving, "a").unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::write("/dev/null", "noise").unwrap();
        std::fs::write(&moving, "b").unwrap();
        for path in [PathBuf::from("/dev/null"), moving] {
            let touch = d.trace.touched.entry(path).or_default();
            touch.read = true;
            touch.content = true;
        }
        tree.finalize(&mut d);
        let text = d.trace.unsound.join(" | ");
        assert!(
            text.contains("moving.txt changed while the command ran"),
            "{text}"
        );
        assert!(!text.contains("/dev/null"), "{text}");
    }

    #[test]
    fn an_ignored_regular_file_that_changes_is_still_judged() {
        let tree = Tree::new("ignored-file");
        std::fs::create_dir(tree.root.join("scratch")).unwrap();
        let path = tree.root.join("scratch/input");
        std::fs::write(&path, "a").unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::write(&path, "b").unwrap();
        let touch = d.trace.touched.entry(path).or_default();
        touch.read = true;
        touch.content = true;
        tree.finalize_ignoring(&mut d, &["scratch"]);
        assert!(
            d.trace
                .unsound
                .iter()
                .any(|r| r.contains("scratch/input changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn an_ignored_non_device_under_dev_is_still_judged() {
        let tree = Tree::new("ignored-dev-directory");
        let mut d = tree.diagnostic(0);
        d.started = Some(std::time::UNIX_EPOCH);
        let touch = d.trace.touched.entry(PathBuf::from("/dev")).or_default();
        touch.read = true;
        touch.listed = true;
        tree.finalize(&mut d);
        assert!(
            d.trace.unsound.iter().any(|r| r.contains("/dev changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn a_nonignored_device_is_still_judged() {
        let tree = Tree::new("nonignored-device");
        std::os::unix::fs::symlink("/dev", tree.root.join("device")).unwrap();
        let path = tree.root.join("device/null");
        let mut d = tree.diagnostic(80);
        std::fs::write("/dev/null", "noise").unwrap();
        let touch = d.trace.touched.entry(path).or_default();
        touch.read = true;
        touch.content = true;
        tree.finalize(&mut d);
        assert!(
            d.trace
                .unsound
                .iter()
                .any(|r| r.contains("device/null changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn a_device_reached_through_an_ignored_symlink_is_still_judged() {
        let tree = Tree::new("ignored-device-alias");
        std::fs::create_dir(tree.root.join("scratch")).unwrap();
        std::os::unix::fs::symlink("/dev", tree.root.join("scratch/link")).unwrap();
        let path = tree.root.join("scratch/link/null");
        let mut d = tree.diagnostic(80);
        std::fs::write("/dev/null", "noise").unwrap();
        let touch = d.trace.touched.entry(path).or_default();
        touch.read = true;
        touch.content = true;
        tree.finalize_ignoring(&mut d, &["scratch"]);
        assert!(
            d.trace
                .unsound
                .iter()
                .any(|r| r.contains("scratch/link/null changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn an_ignored_symlink_to_a_device_is_still_judged() {
        let tree = Tree::new("ignored-link-to-device");
        std::fs::create_dir(tree.root.join("scratch")).unwrap();
        let path = tree.root.join("scratch/link");
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::write("/dev/null", "noise").unwrap();
        let touch = d.trace.touched.entry(path).or_default();
        touch.read = true;
        touch.content = true;
        tree.finalize_ignoring(&mut d, &["scratch"]);
        assert!(
            d.trace
                .unsound
                .iter()
                .any(|r| r.contains("scratch/link changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn a_replaced_ignored_symlink_is_still_judged() {
        let tree = Tree::new("replaced-ignored-link");
        std::fs::create_dir(tree.root.join("scratch")).unwrap();
        std::fs::write(tree.root.join("input.txt"), "original").unwrap();
        let alias = tree.root.join("scratch/link");
        std::os::unix::fs::symlink("../input.txt", &alias).unwrap();
        let mut d = tree.diagnostic(80);
        std::fs::remove_file(&alias).unwrap();
        std::fs::write(&alias, "replacement").unwrap();
        let touch = d.trace.touched.entry(alias).or_default();
        touch.read = true;
        touch.content = true;
        tree.finalize_ignoring(&mut d, &["scratch"]);
        assert!(
            d.trace
                .unsound
                .iter()
                .any(|r| r.contains("scratch/link changed")),
            "{:?}",
            d.trace.unsound
        );
    }

    #[test]
    fn a_run_whose_start_is_unknown_cannot_rule_out_a_change() {
        let tree = Tree::new("nostart");
        let mut d = tree.diagnostic(0);
        d.started = None;
        tree.finalize(&mut d);
        assert!(d
            .trace
            .unsound
            .iter()
            .any(|r| r.contains("start of the run")));
    }

    fn shim_observer(name: &str) -> (Tree, Observer, PathBuf) {
        let tree = Tree::new(name);
        let events = tree.root.join("run/events");
        std::fs::create_dir_all(&events).unwrap();
        let scope = ShimScope::capture(&events).unwrap();
        let observer = Observer::recording_with_shim(100, &tree.root, false, Some(scope));
        (tree, observer, events)
    }

    #[test]
    fn shim_stream_starts_require_a_successful_create_and_do_not_count_reopens() {
        let (_tree, mut observer, events) = shim_observer("shim-starts");
        let event = events.join("1-0123456789abcdef.ndjson");
        let path = event.to_str().unwrap();
        let create = (O_WRONLY | O_CREAT | O_EXCL | O_TRUNC).to_string();
        let append = (O_WRONLY | O_CREAT | O_APPEND).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &create, path),
                &ret(100, 11, 10, 3),
                &ev_at(12, 100, "open", "-", &append, path),
                &ret(100, 13, 12, 4),
                &ev_at(
                    14,
                    100,
                    "open",
                    "-",
                    &create,
                    events.join("failed").to_str().unwrap(),
                ),
                &fail_with(100, 17, 14, ""),
                &ev_at(
                    16,
                    999,
                    "open",
                    "-",
                    &create,
                    events.join("outsider").to_str().unwrap(),
                ),
            ],
        );
        observer.settle();
        let activity = observer.trace.shim_activity.as_ref().unwrap();
        assert_eq!(activity.event_writes.len(), 1);
        assert!(activity
            .event_writes
            .contains_key(event.file_name().unwrap()));
        assert!(activity.destructive_paths.is_empty());
        assert!(!activity.uncertain);
    }

    #[test]
    fn shim_open_result_arriving_before_path_is_ordered_by_entry_time() {
        for succeeded in [false, true] {
            let (_tree, mut observer, events) = shim_observer("shim-return-first");
            let event = events.join("1-0123456789abcdef.ndjson");
            let flags = (O_WRONLY | O_CREAT | O_EXCL | O_APPEND).to_string();
            let path_record = ev_at(10, 100, "open", "-", &flags, event.to_str().unwrap());
            let result = if succeeded {
                ret(100, 11, 10, 3)
            } else {
                fail_with(100, 2, 10, "")
            };
            feed(&mut observer, &[&result, &path_record]);
            let diagnostic = finished(observer);
            let activity = diagnostic.trace.shim_activity.unwrap();
            assert_eq!(
                activity
                    .event_writes
                    .contains_key(event.file_name().unwrap()),
                succeeded
            );
            assert!(!activity.uncertain);
            assert!(activity.destructive_paths.is_empty());
        }
    }

    #[test]
    fn shim_records_each_destructive_syscall_path() {
        for syscall in [
            "unlink",
            "unlinkat",
            "rmdir",
            "rename",
            "rename:2",
            "renameat",
            "renameat:2",
            "renameatx_np",
            "renameatx_np:2",
            "truncate",
            "link",
            "link:2",
            "linkat",
            "linkat:2",
            "symlink",
            "symlinkat",
        ] {
            let (_tree, mut observer, events) = shim_observer("shim-destructive");
            let event = events.join("1-0123456789abcdef.ndjson");
            observer.path_event(100, 10, syscall, None, Some(0), event.to_str().unwrap());
            assert!(
                observer.shim_pending.values().any(|pending| matches!(
                    pending,
                    ShimPending::Destructive(path) if *path == event
                )),
                "{syscall}"
            );
        }
    }

    #[test]
    fn shim_detects_truncation_through_open_and_a_known_descriptor() {
        let (_tree, mut observer, events) = shim_observer("shim-truncations");
        let event = events.join("1-0123456789abcdef.ndjson");
        let flags = (O_WRONLY | O_CREAT | O_EXCL).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &flags, event.to_str().unwrap()),
                &ret(100, 11, 10, 3),
                "FDW\t0.12\t100\t3\tftruncate\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));

        let (_tree, mut observer, events) = shim_observer("shim-open-truncation");
        let event = events.join("1-0123456789abcdef.ndjson");
        let flags = (O_WRONLY | O_TRUNC).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &flags, event.to_str().unwrap()),
                &ret(100, 11, 10, 3),
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));
    }

    #[test]
    fn shim_refuses_a_stream_reached_through_an_alias_that_was_removed() {
        let (tree, mut observer, events) = shim_observer("shim-alias");
        let alias = tree.root.join("alias");
        observer.path_event(100, 10, "symlink", None, None, alias.to_str().unwrap());
        std::os::unix::fs::symlink(&events, &alias).unwrap();
        let event = alias.join("1-0123456789abcdef.ndjson");
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_EXCL);
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .event_writes
            .contains_key(event.file_name().unwrap()));
        std::fs::remove_file(&alias).unwrap();
        observer.shim_open(&event, O_WRONLY | O_TRUNC);
        assert!(observer.trace.shim_activity.as_ref().unwrap().uncertain);
    }

    #[test]
    fn a_truncation_through_a_live_alias_destroys_the_stream() {
        let (tree, mut observer, events) = shim_observer("shim-live-alias");
        let alias = tree.root.join("alias");
        std::os::unix::fs::symlink(&events, &alias).unwrap();
        let event = alias.join("1-0123456789abcdef.ndjson");
        std::fs::write(events.join("1-0123456789abcdef.ndjson"), b"{}\n").unwrap();
        observer.shim_open(&event, O_WRONLY | O_APPEND | O_CREAT | O_EXCL);
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_TRUNC);
        let activity = observer.trace.shim_activity.as_ref().unwrap();
        assert!(activity.destructive_paths.contains(&event));
        assert!(!activity.uncertain);
    }

    #[test]
    fn shim_stream_creation_requires_exclusive_creation() {
        let (_tree, mut observer, events) = shim_observer("shim-exclusive-start");
        let event = events.join("1-0123456789abcdef.ndjson");
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_TRUNC);
        let activity = observer.trace.shim_activity.as_ref().unwrap();
        assert!(activity.event_writes.is_empty());
        assert!(activity.destructive_paths.contains(&event));
    }

    #[test]
    fn shim_append_reopen_needs_an_exclusive_start() {
        let (_tree, mut observer, events) = shim_observer("shim-append-start");
        let event = events.join("1-0123456789abcdef.ndjson");
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_APPEND);
        let activity = observer.trace.shim_activity.as_ref().unwrap();
        assert!(activity.event_writes.is_empty());
        assert!(activity.destructive_paths.is_empty());
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_EXCL | O_APPEND);
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_EXCL | O_APPEND);
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));
    }

    #[test]
    fn shim_append_reopen_and_sequential_write_preserve_a_stream() {
        let (_tree, mut observer, events) = shim_observer("shim-safe-append");
        let event = events.join("1-0123456789abcdef.ndjson");
        let create = (O_WRONLY | O_CREAT | O_EXCL | O_APPEND).to_string();
        let append = (O_WRONLY | O_CREAT | O_APPEND).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &create, event.to_str().unwrap()),
                &ret(100, 11, 10, 3),
                &ev_at(12, 100, "open", "-", &append, event.to_str().unwrap()),
                &ret(100, 13, 12, 4),
                "FDW\t0.14\t100\t4\twrite\t10",
            ],
        );
        observer.settle();
        let activity = observer.trace.shim_activity.as_ref().unwrap();
        assert_eq!(activity.event_writes.len(), 1);
        assert!(activity.destructive_paths.is_empty());
        assert!(!activity.uncertain);
    }

    #[test]
    fn shim_nonappend_reopen_can_overwrite_a_stream() {
        let (_tree, mut observer, events) = shim_observer("shim-nonappend");
        let event = events.join("1-0123456789abcdef.ndjson");
        observer.shim_open(&event, O_WRONLY | O_CREAT | O_EXCL | O_APPEND);
        observer.shim_open(&event, O_WRONLY);
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));
    }

    #[test]
    fn shim_exclusive_auxiliary_create_does_not_truncate_scratch() {
        let (_tree, mut observer, events) = shim_observer("shim-auxiliary-create");
        let auxiliary = events.parent().unwrap().join("auxiliary");
        observer.shim_open(&auxiliary, O_WRONLY | O_CREAT | O_EXCL | O_TRUNC);
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .is_empty());
    }

    #[test]
    fn shim_unresolved_writable_open_refuses_recording() {
        let (_tree, mut observer, events) = shim_observer("shim-open-no-result");
        let event = events.join("1-0123456789abcdef.ndjson");
        let flags = (O_WRONLY | O_TRUNC).to_string();
        feed(
            &mut observer,
            &[&ev_at(
                10,
                100,
                "open",
                "-",
                &flags,
                event.to_str().unwrap(),
            )],
        );
        assert!(finished(observer).trace.shim_activity.unwrap().uncertain);
    }

    #[test]
    fn shim_failed_outside_and_readonly_opens_do_not_leave_uncertainty() {
        for case in ["failed", "outside", "readonly"] {
            let (tree, mut observer, events) = shim_observer(case);
            let event = events.join("1-0123456789abcdef.ndjson");
            let outside = tree.root.join("unrelated");
            let path = if case == "outside" { &outside } else { &event };
            let flags = if case == "readonly" {
                0
            } else {
                O_WRONLY | O_TRUNC
            };
            let flags = flags.to_string();
            feed(
                &mut observer,
                &[&ev_at(10, 100, "open", "-", &flags, path.to_str().unwrap())],
            );
            if case == "failed" {
                feed(&mut observer, &[&fail_with(100, 2, 10, "")]);
            }
            assert!(
                !finished(observer).trace.shim_activity.unwrap().uncertain,
                "{case}"
            );
        }
    }

    #[test]
    fn shim_dev_fd_duplicate_retains_the_stream_identity() {
        let (_tree, mut observer, events) = shim_observer("shim-dev-fd");
        let event = events.join("1-0123456789abcdef.ndjson");
        let create = (O_WRONLY | O_CREAT | O_EXCL | O_APPEND).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &create, event.to_str().unwrap()),
                &ret(100, 11, 10, 3),
                &ev_at(12, 100, "open", "-", "1", "/dev/fd/3"),
                &ret(100, 13, 12, 4),
                "CLOSE\t0.14\t100\t3",
                "FDW\t0.15\t100\t4\tftruncate\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));
    }

    #[test]
    fn shim_positional_write_or_cleared_append_refuses() {
        for operation in [
            "pwrite",
            "pwrite_nocancel",
            "pwritev",
            "pwritev_nocancel",
            "clear-append",
            "mmap-shared",
            "mmap-shared-read-only",
        ] {
            let (_tree, mut observer, events) = shim_observer(operation);
            let event = events.join("1-0123456789abcdef.ndjson");
            let create = (O_WRONLY | O_CREAT | O_EXCL | O_APPEND).to_string();
            feed(
                &mut observer,
                &[
                    &ev_at(10, 100, "open", "-", &create, event.to_str().unwrap()),
                    &ret(100, 11, 10, 3),
                    &format!("FDW\t0.12\t100\t3\t{operation}\t10"),
                ],
            );
            observer.settle();
            assert!(
                observer
                    .trace
                    .shim_activity
                    .as_ref()
                    .unwrap()
                    .destructive_paths
                    .contains(&event),
                "{operation}"
            );
        }
    }

    #[test]
    fn shim_unseen_file_backed_mapping_remains_unsound() {
        for operation in ["mmap-shared", "mmap-shared-read-only"] {
            let (_tree, mut observer, _events) = shim_observer("shim-unseen-mapping");
            feed(
                &mut observer,
                &[&format!("FDW\t0.10\t100\t77\t{operation}\t10")],
            );
            observer.settle();
            assert!(observer
                .trace
                .unsound
                .iter()
                .any(|reason| reason.contains("fd 77; guard: unknown fd")));
        }
    }

    #[test]
    fn shim_shared_memory_kind_follows_duplicates_and_children() {
        let (_tree, mut observer, _events) = shim_observer("shim-shared-memory");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "FDW\t0.11\t100\t3\tftruncate\t10",
                "FDEND\t0.12\t100\t10",
                "DUP\t0.13\t100\t3\t4\tdup",
                "DUP\t0.14\t100\t3\t5\tfcntl",
                "CLOSE\t0.15\t100\t3",
                "FDW\t0.16\t100\t4\tmmap-shared\t10",
                "FDEND\t0.17\t100\t10",
                "SPAWN\t0.18\t100\t200",
                "THREAD\t0.19\t200\t20",
                "FDW\t0.20\t200\t5\tmmap-shared\t20",
                "FDEND\t0.21\t200\t20",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
        assert!(observer.trace.written.is_empty());
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .is_empty());
    }

    #[test]
    fn read_only_shared_memory_mapping_is_exempt_after_a_second_thread() {
        let (_tree, mut observer, _events) = shim_observer("shared-read-only");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "THREAD\t0.11\t100\t20",
                "FDW\t0.12\t100\t3\tmmap-shared-read-only\t10",
                "FDEND\t0.13\t100\t10",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
        assert!(observer.shared_pending.is_empty());
    }

    #[test]
    fn first_thread_record_at_mapping_entry_is_not_a_descriptor_tie() {
        let (_tree, mut observer, _events) = shim_observer("shared-thread-tie");
        feed(
            &mut observer,
            &[
                &shm(10, 100, 3, "object"),
                "THREAD\t0.11\t100\t10",
                "FDW\t0.11\t100\t3\tmmap-shared-read-only\t10",
                "FDEND\t0.12\t100\t10",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.contains("equal timestamps")));
    }

    #[test]
    fn read_only_mapping_refuses_an_ambiguous_duplicate_source() {
        for second in [9, 12] {
            let (_tree, mut observer, _events) = shim_observer("shared-duplicate-source");
            feed(
                &mut observer,
                &[
                    "THREAD\t0.1\t100\t10",
                    &format!("THREAD\t0.{second}\t100\t20"),
                    &shm(10, 100, 3, "object"),
                    "DUP\t0.11\t100\t3\t4\tdup",
                    "FDW\t0.13\t100\t4\tmmap-shared-read-only\t10",
                    "FDEND\t0.14\t100\t10",
                ],
            );
            observer.settle();
            assert!(observer
                .trace
                .unsound
                .iter()
                .any(|reason| reason.contains("fd 4; guard: ambiguous duplication")));
        }
    }

    #[test]
    fn ambiguous_duplicate_refuses_even_before_a_sequential_write() {
        let (_tree, mut observer, _events) = shim_observer("shared-duplicate-write");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "THREAD\t0.11\t100\t20",
                "DUP\t0.12\t100\t3\t4\tdup",
                "FDW\t0.13\t100\t4\twrite\t10",
                "FDEND\t0.14\t100\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.contains("fd 4; guard: ambiguous duplication")));
    }

    #[test]
    fn self_dup_preserves_shared_memory_after_a_second_thread() {
        let (_tree, mut observer, _events) = shim_observer("shared-self-dup");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "THREAD\t0.11\t100\t20",
                "DUP\t0.12\t100\t3\t3\tdup2",
                "FDW\t0.13\t100\t3\tmmap-shared-read-only\t10",
                "FDEND\t0.14\t100\t10",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
    }

    #[test]
    fn non_dup2_returning_its_source_is_ambiguous() {
        for operation in ["dup", "fcntl", "fcntl_nocancel"] {
            let (_tree, mut observer, _events) = shim_observer("shared-ambiguous-self-dup");
            feed(
                &mut observer,
                &[
                    "THREAD\t0.1\t100\t10",
                    &shm(10, 100, 3, "object"),
                    &format!("DUP\t0.11\t100\t3\t3\t{operation}"),
                    "FDW\t0.12\t100\t3\tmmap-shared-read-only\t10",
                    "FDEND\t0.13\t100\t10",
                ],
            );
            observer.settle();
            assert!(!observer.members[&100].fds.contains_key(&3));
            assert!(observer
                .trace
                .unsound
                .iter()
                .any(|reason| reason.contains("fd 3; guard: ambiguous duplication")));
        }
    }

    #[test]
    fn dup_record_without_a_known_operation_is_unsound() {
        for record in ["DUP\t0.11\t100\t3\t3", "DUP\t0.11\t100\t3\t3\tunknown"] {
            let (_tree, mut observer, _events) = shim_observer("unknown-dup-operation");
            feed(&mut observer, &[record]);
            assert!(observer
                .trace
                .unsound
                .iter()
                .any(|reason| reason.contains("could not be read")));
        }
    }

    #[test]
    fn read_only_mapping_refuses_an_ambiguous_descriptor_order() {
        let (_tree, mut observer, _events) = shim_observer("shared-read-only-tie");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                "CLOSE\t0.10\t100\t3",
                &shm(10, 100, 3, "object"),
                "FDW\t0.11\t100\t3\tmmap-shared-read-only\t10",
                "FDEND\t0.12\t100\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.contains("fd 3; guard: thread guard: equal timestamps")));
    }

    #[test]
    fn shared_mapping_refuses_if_another_thread_appears_before_return() {
        for operation in ["mmap-shared", "ftruncate", "pwrite", "write"] {
            for second in [11, 13] {
                let (_tree, mut observer, _events) = shim_observer("shared-thread-race");
                feed(
                    &mut observer,
                    &[
                        "THREAD\t0.1\t100\t10",
                        &shm(10, 100, 3, "object"),
                        &format!("FDW\t0.12\t100\t3\t{operation}\t10"),
                        &format!("THREAD\t0.{second}\t100\t20"),
                        "FDEND\t0.14\t100\t10",
                    ],
                );
                observer.settle();
                assert!(
                    observer.trace.unsound.iter().any(|reason| reason
                        .contains("fd 3; guard: thread guard: second syscall thread")),
                    "{operation}: second thread at {second}"
                );
            }
        }
    }

    #[test]
    fn later_threads_do_not_invalidate_a_completed_startup_mapping() {
        let (_tree, mut observer, _events) = shim_observer("shared-later-thread");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "FDW\t0.12\t100\t3\tmmap-shared\t10",
                "FDEND\t0.14\t100\t10",
                "THREAD\t0.15\t100\t20",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
        assert!(observer.shared_pending.is_empty());
    }

    #[test]
    fn ambiguous_descriptor_timestamps_never_exempt_a_mapping() {
        let (_tree, mut observer, _events) = shim_observer("shared-tied-time");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                "CLOSE\t0.10\t100\t3",
                &shm(10, 100, 3, "object"),
                "FDW\t0.11\t100\t3\tmmap-shared\t10",
                "FDEND\t0.12\t100\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.contains("fd 3; guard: thread guard: equal timestamps")));
    }

    #[test]
    fn failed_dup_or_descriptor_flag_change_forgets_shared_memory() {
        for (event, guard) in [
            ("DUP\t0.11\t100\t3\t-1\tdup", "failed duplication"),
            ("SHMFORGET\t0.11\t100\t3", "F_SETFD invalidation"),
        ] {
            let (_tree, mut observer, _events) = shim_observer("shared-invalidation");
            feed(
                &mut observer,
                &[
                    "THREAD\t0.1\t100\t10",
                    &shm(10, 100, 3, "object"),
                    event,
                    "FDW\t0.12\t100\t3\tmmap-shared\t10",
                ],
            );
            observer.settle();
            assert!(observer
                .trace
                .unsound
                .iter()
                .any(|reason| reason.contains(&format!("fd 3; guard: {guard}"))));
            assert!(!observer.members[&100].fds.contains_key(&-1));
        }
    }

    #[test]
    fn failed_exec_attempt_leaves_shared_memory_bound() {
        let (_tree, mut observer, _events) = shim_observer("shared-failed-exec");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                &ev_at(11, 100, "exec", "-", "-", "/missing"),
                "FDW\t0.12\t100\t3\tmmap-shared\t10",
                "FDEND\t0.13\t100\t10",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
    }

    #[test]
    fn successful_spawn_exec_does_not_clear_the_parents_shared_memory() {
        let (_tree, mut observer, _events) = shim_observer("shared-spawn-exec");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "SFAH\t0.11\t100\t7\t0\t0\t0\t0",
                "SPAWNX\t0.12\t100\t200\t7",
                &ev_at(13, 100, "exec", "-", "-", "/bin/true"),
                "EXECOK\t0.14\t200",
                "FDW\t0.15\t100\t3\tmmap-shared\t10",
                "FDEND\t0.16\t100\t10",
            ],
        );
        observer.settle();
        assert!(!observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
        assert!(matches!(
            observer.members[&100].fds.get(&3),
            Some(Fd::SharedMemory { .. })
        ));
        assert!(!observer.members[&200].fds.contains_key(&3));
    }

    #[test]
    fn missing_thread_census_refuses_a_shared_exemption() {
        let (_tree, mut observer, _events) = shim_observer("shared-census");
        feed(
            &mut observer,
            &[
                "THREAD\t0.1\t100\t10",
                &shm(10, 100, 3, "object"),
                "FDW\t0.12\t100\t3\tmmap-shared\t10",
                "FDEND\t0.13\t100\t10",
                "THREADCOUNT\t0",
            ],
        );
        let diagnostic = finished(observer);
        assert!(diagnostic
            .trace
            .unsound
            .iter()
            .any(|reason| reason.contains("fd 3; guard: thread guard: incomplete thread census")));
    }

    #[test]
    fn shim_shared_memory_closed_or_exec_reuse_is_unknown() {
        for transition in ["close", "exec"] {
            let (_tree, mut observer, _events) = shim_observer(transition);
            let event = if transition == "close" {
                "CLOSE\t0.11\t100\t3".to_owned()
            } else {
                "EXECOK\t0.11\t100".to_owned()
            };
            feed(
                &mut observer,
                &[
                    &shm(10, 100, 3, "object"),
                    &event,
                    "FDW\t0.12\t100\t3\tmmap-shared\t10",
                ],
            );
            observer.settle();
            assert!(
                observer.trace.unsound.iter().any(|reason| reason.contains(
                    if transition == "close" {
                        "fd 3; guard: close-entry drop"
                    } else {
                        "fd 3; guard: exec-success drop"
                    }
                )),
                "{transition}"
            );
        }
    }

    #[test]
    fn malformed_shared_memory_record_never_marks_a_descriptor_known() {
        let (_tree, mut observer, _events) = shim_observer("bad-shm");
        feed(
            &mut observer,
            &[
                "SHM\t0.10\t100\t3\t99\tobject",
                "FDW\t0.11\t100\t3\tmmap-shared\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason == LENGTH_MISMATCH));
        assert!(observer
            .trace
            .unsound
            .iter()
            .any(|reason| reason.starts_with(FD_WRITE_UNKNOWN)));
    }

    #[test]
    fn shim_shared_mapping_of_duplicated_file_is_destructive() {
        let (_tree, mut observer, events) = shim_observer("shim-duplicate-mapping");
        let event = events.join("1-0123456789abcdef.ndjson");
        let create = (O_WRONLY | O_CREAT | O_EXCL | O_APPEND).to_string();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "open", "-", &create, event.to_str().unwrap()),
                &ret(100, 11, 10, 3),
                "DUP\t0.12\t100\t3\t4\tdup",
                "CLOSE\t0.13\t100\t3",
                "FDW\t0.14\t100\t4\tmmap-shared\t10",
            ],
        );
        observer.settle();
        assert!(observer
            .trace
            .shim_activity
            .as_ref()
            .unwrap()
            .destructive_paths
            .contains(&event));
    }

    #[test]
    fn shim_outside_symlink_is_not_scratch_but_its_child_is() {
        let (tree, mut observer, events) = shim_observer("shim-outside-link");
        let alias = tree.root.join("alias");
        std::os::unix::fs::symlink(&events, &alias).unwrap();
        observer.path_event(100, 10, "symlink", None, None, alias.to_str().unwrap());
        assert!(observer.shim_pending.is_empty());
        assert!(!observer.follow_writes.contains(&alias));
        let stream = alias.join("1-0123456789abcdef.ndjson");
        let scope = observer.shim_scope.as_ref().unwrap();
        assert!(matches!(
            scope.classify(&stream, true, &observer.shim_links),
            Ok(ShimPath::Event(name)) if name == "1-0123456789abcdef.ndjson"
        ));
    }

    #[test]
    fn shim_linkat_follows_its_source_only_when_requested() {
        let (tree, mut observer, events) = shim_observer("shim-linkat-follow");
        let stream = events.join("1-0123456789abcdef.ndjson");
        std::fs::write(&stream, b"{}\n").unwrap();
        let alias = tree.root.join("alias");
        std::os::unix::fs::symlink(&stream, &alias).unwrap();
        observer.path_event(100, 10, "linkat", None, Some(0), alias.to_str().unwrap());
        assert!(observer.shim_pending.is_empty());
        observer.path_event(100, 20, "linkat", None, Some(0x40), alias.to_str().unwrap());
        assert!(matches!(
            observer.shim_pending.get(&(100, 20)),
            Some(ShimPending::Destructive(path)) if *path == alias
        ));
    }

    #[test]
    fn a_directory_reached_through_a_symbolic_link_is_placed_by_identity() {
        let (tree, observer, events) = shim_observer("shim-identity");
        let alias = tree.root.join("alias");
        std::os::unix::fs::symlink(&events, &alias).unwrap();
        let scope = observer.shim_scope.as_ref().unwrap();
        let stream = alias.join("1-0123456789abcdef.ndjson");
        assert!(matches!(
            scope.place_by_identity(&stream, true),
            ShimPath::Event(name) if name.to_str() == Some("1-0123456789abcdef.ndjson")
        ));
        assert!(matches!(
            scope.place_by_identity(&alias.join("sub/1-0123456789abcdef.ndjson"), true),
            ShimPath::Scratch
        ));
    }

    #[test]
    fn a_removed_real_directory_still_places_what_was_removed_from_it() {
        let (tree, mut observer, _events) = shim_observer("shim-removed-directory");
        let scratch = tree.root.join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let object = scratch.join("object.o");
        std::fs::write(&object, b"x").unwrap();
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "unlink", "-", "-", object.to_str().unwrap()),
                &ev_at(11, 100, "rmdir", "-", "-", scratch.to_str().unwrap()),
            ],
        );
        std::fs::remove_file(&object).unwrap();
        std::fs::remove_dir(&scratch).unwrap();
        let d = finished(observer);
        let activity = d.trace.shim_activity.as_ref().unwrap();
        assert!(!activity.uncertain);
        assert!(activity.destructive_paths.is_empty());
    }

    #[test]
    fn an_unlink_through_a_symbolic_link_the_command_removed_is_unplaceable() {
        let (tree, mut observer, _events) = shim_observer("shim-removed-alias");
        let alias = tree.root.join("alias");
        let stream = alias.join("1-0123456789abcdef.ndjson");
        feed(
            &mut observer,
            &[
                &ev_at(10, 100, "symlink", "-", "-", alias.to_str().unwrap()),
                &ev_at(11, 100, "unlink", "-", "-", stream.to_str().unwrap()),
            ],
        );
        let d = finished(observer);
        assert!(d.trace.shim_activity.as_ref().unwrap().uncertain);
    }
}

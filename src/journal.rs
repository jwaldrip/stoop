use crate::attest;
use crate::gha::{actions, context::GhCtx, resolve, workflow};
use crate::job::{JobRecord, JobStore, RecordStatus, StepHow, StepRecord};
use crate::plan::spec::StepSpec;
use crate::proof::{now, Store};
use crate::run::{self, How, Outcome};
use crate::sync::Remote;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

pub(crate) static RAW_ENV_CHILDREN: std::sync::Mutex<Vec<i32>> = std::sync::Mutex::new(Vec::new());

thread_local! {
    static JOURNAL_HELPERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct HelperScope(bool);

impl HelperScope {
    fn enter() -> Self {
        Self(JOURNAL_HELPERS.with(|active| active.replace(true)))
    }
}

impl Drop for HelperScope {
    fn drop(&mut self) {
        JOURNAL_HELPERS.with(|active| active.set(self.0));
    }
}

pub(crate) fn configure_locked_helper(command: &mut Command) {
    JOURNAL_HELPERS.with(|active| {
        if active.get() {
            command.env("STOOP_OFF", "1");
        }
    });
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct JobState {
    path: PathBuf,
    #[cfg(unix)]
    runner_path: PathBuf,
    #[cfg(unix)]
    runner: std::fs::File,
    #[cfg(unix)]
    directory: std::fs::File,
}
#[cfg(unix)]
static NEXT_JOURNAL_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(all(test, unix))]
type AfterStatHook = Box<dyn FnOnce()>;

#[cfg(all(test, unix))]
std::thread_local! {
    static MARKER_SYNC_FAILURE: std::cell::Cell<Option<&'static str>> =
        const { std::cell::Cell::new(None) };
    static OPEN_REGULAR_AFTER_STAT: std::cell::RefCell<Option<AfterStatHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(unix)]
impl JobState {
    pub fn open() -> Result<Arc<Self>, String> {
        let temp = std::env::var_os("RUNNER_TEMP").ok_or("missing RUNNER_TEMP")?;
        Self::open_at(PathBuf::from(temp))
    }

    fn open_at(temp: PathBuf) -> Result<Arc<Self>, String> {
        use std::ffi::CString;
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        use std::os::unix::io::{AsRawFd, FromRawFd};
        // A trailing slash or dot would make a symlink an intermediate component.
        let mut bytes = temp.into_os_string().into_vec();
        let mut end = bytes.len();
        loop {
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            if end >= 2 && bytes[end - 1] == b'.' && bytes[end - 2] == b'/' {
                end -= 1;
            } else {
                break;
            }
        }
        bytes.truncate(end);
        let temp = PathBuf::from(std::ffi::OsString::from_vec(bytes));
        let name = CString::new(temp.as_os_str().as_bytes()).map_err(|_| "invalid RUNNER_TEMP")?;
        // SAFETY: name is NUL-terminated and open returns a new owned descriptor.
        let fd = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("cannot open RUNNER_TEMP as a private directory".into());
        }
        // SAFETY: fd was returned by open and is now owned by this File.
        let runner = unsafe { std::fs::File::from_raw_fd(fd) };
        safe_runner_directory(&runner)?;
        // SAFETY: the directory descriptor and constant NUL-terminated name are valid.
        let created = unsafe { libc::mkdirat(runner.as_raw_fd(), c"stoop".as_ptr(), 0o700) };
        if created < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
            return Err("cannot create job state directory".into());
        }
        // SAFETY: openat is relative to the pinned runner directory and does not follow links.
        let fd = unsafe {
            libc::openat(
                runner.as_raw_fd(),
                c"stoop".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("cannot open job state directory".into());
        }
        // SAFETY: fd was returned by openat and is now owned by this File.
        let directory = unsafe { std::fs::File::from_raw_fd(fd) };
        private_directory(&directory)?;
        if created == 0 {
            runner
                .sync_all()
                .map_err(|_| "cannot sync runner directory")?;
        }
        Ok(Arc::new(Self {
            path: temp.join("stoop/journal.json"),
            runner_path: temp,
            runner,
            directory,
        }))
    }

    pub fn lock(&self) -> Result<std::fs::File, String> {
        self.acquire_lock(false)
    }

    pub fn try_lock(&self) -> Result<std::fs::File, String> {
        self.acquire_lock(true)
    }

    #[allow(clippy::unnecessary_cast)] // Unix stat field widths differ across targets.
    fn ensure_directory(&self) -> Result<(), String> {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;

        let runner = self
            .runner
            .metadata()
            .map_err(|_| "cannot inspect runner directory")?;
        let current = std::fs::symlink_metadata(&self.runner_path)
            .map_err(|_| "runner directory was replaced")?;
        let directory = self
            .directory
            .metadata()
            .map_err(|_| "cannot inspect job state directory")?;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if !current.is_dir()
            || runner.dev() != current.dev()
            || runner.ino() != current.ino()
            || runner.uid() != uid
            || runner.mode() & 0o022 != 0
            || !directory.is_dir()
            || directory.uid() != uid
            || directory.mode() & 0o7777 != 0o700
        {
            return Err("job state directory is no longer private".into());
        }
        let mut child = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the parent descriptor, constant name, and stat storage are valid.
        if unsafe {
            libc::fstatat(
                self.runner.as_raw_fd(),
                c"stoop".as_ptr(),
                child.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err("job state directory was replaced".into());
        }
        // SAFETY: successful fstatat initialized child.
        let child = unsafe { child.assume_init() };
        if child.st_mode & libc::S_IFMT != libc::S_IFDIR
            || child.st_dev as u64 != directory.dev()
            || child.st_ino as u64 != directory.ino()
        {
            return Err("job state directory was replaced".into());
        }
        Ok(())
    }

    fn acquire_lock(&self, nonblocking: bool) -> Result<std::fs::File, String> {
        use std::os::unix::io::AsRawFd;

        let file = self
            .open_regular(b"journal.lock\0", libc::O_RDWR | libc::O_CREAT)?
            .ok_or("cannot open journal lock")?;
        let mut operation = libc::LOCK_EX;
        if nonblocking {
            operation |= libc::LOCK_NB;
        }
        loop {
            // SAFETY: file owns this descriptor for the entire lock operation.
            if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
                self.ensure_entry_matches(b"journal.lock\0", &file)?;
                return Ok(file);
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(if nonblocking {
                    format!("cannot acquire journal lock immediately: {error}").into()
                } else {
                    "cannot acquire journal lock".into()
                });
            }
        }
    }

    pub fn blocked(&self) -> Result<bool, String> {
        Ok(self.entry(b"journal.blocked\0")?.is_some())
    }

    pub fn block_locked(&self, reason: &[u8]) -> Result<(), String> {
        use std::io::Write;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let name = b"journal.blocked\0";
        let existing = self.entry(name)?;
        if let Some(metadata) = existing.as_ref() {
            regular_entry(metadata)?;
        }
        // SAFETY: the name is NUL-terminated and the file is opened exclusively.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr().cast(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        let (mut file, created) = if fd >= 0 {
            // SAFETY: fd was returned by openat and is now owned by this File.
            (unsafe { std::fs::File::from_raw_fd(fd) }, true)
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
            (
                self.open_regular(name, libc::O_RDWR)?
                    .ok_or("journal marker disappeared")?,
                false,
            )
        } else {
            return Err("cannot create journal marker".into());
        };
        private_regular(&file)?;
        if created {
            file.write_all(reason)
                .map_err(|_| "cannot write journal marker")?;
        }
        sync_marker(&file, "cannot sync journal marker")?;
        self.ensure_entry_matches(name, &file)?;
        sync_marker(&self.directory, "cannot sync job state directory")?;
        self.ensure_entry_matches(name, &file)
    }

    pub fn block(&self, reason: &[u8]) -> Result<(), String> {
        let _guard = self.lock()?;
        self.block_locked(reason)
    }

    pub fn try_block(&self, reason: &[u8]) -> Result<(), String> {
        let _guard = self.try_lock()?;
        self.block_locked(reason)
    }

    fn entry(&self, name: &[u8]) -> Result<Option<libc::stat>, String> {
        use std::os::unix::io::AsRawFd;
        self.ensure_directory()?;

        let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: name is NUL-terminated and metadata points to writable stat storage.
        let result = unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr().cast(),
                metadata.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result == 0 {
            // SAFETY: successful fstatat initialized metadata.
            Ok(Some(unsafe { metadata.assume_init() }))
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err("cannot inspect job state entry".into())
        }
    }

    #[allow(clippy::unnecessary_cast)] // Unix stat field widths differ across targets.
    fn ensure_entry_matches(&self, name: &[u8], file: &std::fs::File) -> Result<(), String> {
        private_mode(file, false, false)?;
        use std::os::unix::fs::MetadataExt;
        let entry = self.entry(name)?.ok_or("job state file disappeared")?;
        regular_entry(&entry)?;
        let metadata = file
            .metadata()
            .map_err(|_| "cannot inspect job state file")?;
        if entry.st_dev as u64 != metadata.dev() || entry.st_ino as u64 != metadata.ino() {
            return Err("job state file was replaced".into());
        }
        Ok(())
    }

    fn open_regular(
        &self,
        name: &[u8],
        flags: libc::c_int,
    ) -> Result<Option<std::fs::File>, String> {
        use std::os::unix::io::{AsRawFd, FromRawFd};

        if let Some(metadata) = self.entry(name)? {
            regular_entry(&metadata)?;
        }
        #[cfg(test)]
        if let Some(hook) = OPEN_REGULAR_AFTER_STAT.with(|hook| hook.borrow_mut().take()) {
            hook();
        }
        // SAFETY: name is NUL-terminated and openat never follows the final component.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr().cast(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
                && flags & libc::O_CREAT == 0
            {
                Ok(None)
            } else {
                Err(format!(
                    "cannot open job state file: {}",
                    std::io::Error::last_os_error()
                )
                .into())
            };
        }
        // SAFETY: fd was returned by openat and is now owned by this File.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if flags & libc::O_ACCMODE == libc::O_RDONLY && flags & libc::O_CREAT == 0 {
            private_mode(&file, false, false)?;
        } else {
            private_regular(&file)?;
        }
        Ok(Some(file))
    }

    fn read_journal(&self) -> Result<Option<Vec<u8>>, String> {
        use std::io::Read;

        let Some(mut file) = self.open_regular(b"journal.json\0", libc::O_RDONLY)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|_| "cannot read job journal")?;
        self.ensure_entry_matches(b"journal.json\0", &file)?;
        Ok(Some(bytes))
    }

    fn write_journal(&self, bytes: &[u8]) -> Result<(), String> {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::io::{AsRawFd, FromRawFd};
        use std::sync::atomic::Ordering;
        self.ensure_directory()?;
        for _ in 0..128 {
            let name = CString::new(format!(
                "journal.{}.{}.tmp",
                std::process::id(),
                NEXT_JOURNAL_TEMP.fetch_add(1, Ordering::Relaxed)
            ))
            .map_err(|_| "invalid journal temporary name")?;
            // SAFETY: the generated name is NUL-terminated and O_EXCL prevents reuse.
            let fd = unsafe {
                libc::openat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EEXIST) {
                    continue;
                }
                return Err("cannot create temporary journal".into());
            }
            // SAFETY: fd was returned by openat and is now owned by this File.
            let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
            let result = (|| {
                private_regular(&file)?;
                file.write_all(bytes).map_err(|_| "cannot write journal")?;
                file.sync_all().map_err(|_| "cannot sync journal")?;
                self.ensure_entry_matches(name.as_bytes_with_nul(), &file)?;
                if let Some(metadata) = self.entry(b"journal.json\0")? {
                    regular_entry(&metadata)?;
                    self.open_regular(b"journal.json\0", libc::O_RDONLY)?
                        .ok_or("journal disappeared before replacement")?;
                }
                // SAFETY: both names are relative to the same pinned directory.
                if unsafe {
                    libc::renameat(
                        self.directory.as_raw_fd(),
                        name.as_ptr(),
                        self.directory.as_raw_fd(),
                        c"journal.json".as_ptr(),
                    )
                } != 0
                {
                    return Err("cannot replace journal".into());
                }
                self.ensure_entry_matches(b"journal.json\0", &file)?;
                self.directory
                    .sync_all()
                    .map_err(|_| "cannot sync job state directory")?;
                Ok(())
            })();
            if result.is_err()
                && self
                    .ensure_entry_matches(name.as_bytes_with_nul(), &file)
                    .is_ok()
            {
                // SAFETY: the name still identifies the file created by this call.
                unsafe { libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0) };
            }
            return result;
        }
        Err("cannot allocate a unique journal temporary file".into())
    }
}

#[cfg(unix)]
fn sync_marker(file: &std::fs::File, error: &'static str) -> Result<(), String> {
    #[cfg(test)]
    if MARKER_SYNC_FAILURE.with(|failure| failure.get() == Some(error)) {
        return Err(error.into());
    }
    file.sync_all().map_err(|_| error.into())
}

#[cfg(unix)]
fn regular_entry(metadata: &libc::stat) -> Result<(), String> {
    // SAFETY: geteuid has no preconditions.
    if metadata.st_mode & libc::S_IFMT != libc::S_IFREG
        || metadata.st_uid != unsafe { libc::geteuid() }
        || metadata.st_nlink != 1
    {
        return Err("job state entry is not a private owned regular file".into());
    }
    Ok(())
}

#[cfg(unix)]
fn safe_runner_directory(file: &std::fs::File) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect runner directory")?;
    // SAFETY: geteuid has no preconditions.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err("runner directory is not owned and protected from writes".into());
    }
    Ok(())
}

#[cfg(unix)]
fn private_directory(file: &std::fs::File) -> Result<(), String> {
    private_mode(file, true, true)
}

#[cfg(unix)]
fn private_regular(file: &std::fs::File) -> Result<(), String> {
    private_mode(file, false, true)
}

#[cfg(unix)]
fn private_mode(file: &std::fs::File, directory: bool, repair: bool) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::io::AsRawFd;

    let metadata = file.metadata().map_err(|_| "cannot inspect job state")?;
    // SAFETY: geteuid has no preconditions.
    if metadata.uid() != unsafe { libc::geteuid() }
        || if directory {
            !metadata.is_dir()
        } else {
            !metadata.is_file() || metadata.nlink() != 1
        }
    {
        return Err("job state has an unsafe type or owner".into());
    }
    let mode = if directory { 0o700 } else { 0o600 };
    if metadata.mode() & 0o7777 != mode {
        if !repair {
            return Err("job state permissions are not private".into());
        }
        // SAFETY: ownership and type have been checked on this open descriptor.
        if unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) } != 0 {
            return Err("cannot secure job state permissions".into());
        }
        if file
            .metadata()
            .map_err(|_| "cannot inspect job state")?
            .mode()
            & 0o7777
            != mode
        {
            return Err("job state permissions are not private".into());
        }
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(dead_code)]
impl JobState {
    pub fn open() -> Result<Arc<Self>, String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn lock(&self) -> Result<std::fs::File, String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn try_lock(&self) -> Result<std::fs::File, String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn blocked(&self) -> Result<bool, String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn block_locked(&self, _reason: &[u8]) -> Result<(), String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn block(&self, _reason: &[u8]) -> Result<(), String> {
        Err("private job state is unavailable on this platform".into())
    }

    pub fn try_block(&self, _reason: &[u8]) -> Result<(), String> {
        Err("private job state is unavailable on this platform".into())
    }

    fn read_journal(&self) -> Result<Option<Vec<u8>>, String> {
        Err("private job state is unavailable on this platform".into())
    }

    fn write_journal(&self, _bytes: &[u8]) -> Result<(), String> {
        Err("private job state is unavailable on this platform".into())
    }
}

/// Strict action policy is an opt-in that only adds caution. An unreadable value turns it on, so a
/// non-UTF-8 value can never switch strictness off.
pub(crate) fn strict_actions() -> bool {
    run::env_switch("STOOP_STRICT_ACTIONS", true)
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Serialize, Deserialize)]
pub struct Journal {
    path: PathBuf,
    key: String,
    expected: Vec<String>,
    record: JobRecord,
    blocked: bool,
    #[serde(default)]
    claim: Option<String>,
    #[serde(skip)]
    state: Option<Arc<JobState>>,
}

#[cfg_attr(not(unix), allow(dead_code))]
impl Journal {
    #[cfg(test)]
    pub fn open(
        root: &Path,
        matrix: Option<&str>,
        publishing: bool,
    ) -> Result<Option<Self>, String> {
        if !publishing || !run::env_switch("GITHUB_ACTIONS", true) {
            return Ok(None);
        }
        let state = JobState::open()?;
        let _guard = state.lock()?;
        Self::open_in(root, matrix, &state)
    }

    pub fn open_in(
        root: &Path,
        matrix: Option<&str>,
        state: &Arc<JobState>,
    ) -> Result<Option<Self>, String> {
        let _helpers = HelperScope::enter();
        if let Some(journal) = Self::reload_in(state)? {
            return Ok(Some(journal));
        }
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().min(u128::from(u64::MAX)) as u64)
            .unwrap_or_else(|_| now().saturating_mul(1000));
        let repository = run::env_str("GITHUB_REPOSITORY").ok_or("missing GITHUB_REPOSITORY")?;
        let workflow_ref =
            run::env_str("GITHUB_WORKFLOW_REF").ok_or("missing GITHUB_WORKFLOW_REF")?;
        let job_workflow_ref = run::env_str("STOOP_JOB_WORKFLOW_REF");
        if job_workflow_ref
            .as_ref()
            .is_some_and(|value| value != &workflow_ref)
        {
            return Err("job workflow ref differs from caller workflow ref".into());
        }
        let name = workflow_ref
            .strip_prefix(&format!("{repository}/"))
            .ok_or("workflow repository differs")?;
        let (workflow_path, _) = name.rsplit_once('@').ok_or("invalid workflow ref")?;
        if workflow_path.starts_with('-')
            || workflow_path
                .split('/')
                .any(|part| part == ".." || part.is_empty())
        {
            return Err("invalid workflow path".into());
        }
        let output = Command::new("git")
            .arg("-C")
            .arg(root)
            .env("STOOP_OFF", "1")
            .args(["show", &format!("HEAD:{workflow_path}")])
            .output()
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err("cannot read committed workflow".into());
        }
        let text = std::str::from_utf8(&output.stdout).map_err(|e| e.to_string())?;
        let workflow = workflow::parse(workflow_path, text)?;
        let cx = GhCtx::from_env()?;
        let job = run::env_str("GITHUB_JOB").ok_or("missing GITHUB_JOB")?;
        let allowed =
            workflow::parse_allow_uses(&std::env::var("STOOP_ALLOW_USES").unwrap_or_default())?;
        let spec = workflow::job_spec_with_allow(&workflow, &cx, &job, matrix, &allowed);
        if let Some(blocked) = spec.blocked {
            return Err(blocked.detail);
        }
        let key = spec.key.ok_or("job has no key")?;
        let refs = spec.actions.clone();
        let actions = record_actions(&refs, &resolve::Git::from_env(root), strict_actions());
        let expected = spec
            .steps
            .into_iter()
            .filter_map(|s| match s {
                StepSpec::Traced { key, .. } => Some(key),
                _ => None,
            })
            .collect();
        let head = Command::new("git")
            .arg("-C")
            .arg(root)
            .env("STOOP_OFF", "1")
            .args(["rev-parse", "HEAD"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_string());
        let commit = head.filter(|h| run::env_str("GITHUB_SHA").as_ref() == Some(h));
        let mut host = BTreeMap::new();
        for (env, key) in [
            ("RUNNER_OS", "os"),
            ("RUNNER_ARCH", "arch"),
            ("ImageOS", "image_os"),
            ("ImageVersion", "image_version"),
        ] {
            if let Some(value) = run::env_str(env) {
                host.insert(key.into(), value);
            }
        }
        if let Ok(output) = Command::new("uname")
            .env("STOOP_OFF", "1")
            .arg("-r")
            .output()
        {
            if output.status.success() {
                host.insert(
                    "kernel".into(),
                    String::from_utf8_lossy(&output.stdout).trim().into(),
                );
            }
        }
        let run = match (
            run::env_str("GITHUB_RUN_ID"),
            run::env_str("GITHUB_RUN_ATTEMPT"),
        ) {
            (Some(id), Some(attempt)) => Some(format!("{id}/{attempt}")),
            _ => return Err("missing run identity".into()),
        };
        Ok(Some(Self {
            path: state.path.clone(),
            key,
            expected,
            blocked: false,
            claim: None,
            state: Some(Arc::clone(state)),
            record: JobRecord {
                created: 0,
                started,
                status: Some(RecordStatus::Running),
                failed: None,
                actions,
                commit,
                host,
                event_path: run::env_str("GITHUB_EVENT_PATH"),
                run,
                steps: Vec::new(),
                attest: None,
                workflow_ref: Some(workflow_ref),
                job_workflow_ref,
            },
        }))
    }

    pub fn reload_in(state: &Arc<JobState>) -> Result<Option<Self>, String> {
        let Some(bytes) = state.read_journal()? else {
            return Ok(None);
        };
        let mut journal: Self =
            serde_json::from_slice(&bytes).map_err(|_| "invalid job journal")?;
        journal.path = state.path.clone();
        journal.state = Some(Arc::clone(state));
        Ok(Some(journal))
    }

    pub fn claim(&self) -> Option<&str> {
        self.claim.as_deref()
    }

    pub fn set_claim(&mut self, claim: Option<String>) {
        self.claim = claim;
    }

    fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec(self).map_err(|_| "cannot serialize job journal")?;
        self.state
            .as_ref()
            .ok_or("job journal has no pinned state")?
            .write_journal(&bytes)
    }

    pub fn before(&mut self, key: &str) -> Result<(), String> {
        if self.record.status == Some(RecordStatus::Failed) {
            self.blocked = true;
        }
        if !self.blocked
            && self
                .expected
                .get(self.record.steps.len())
                .map(String::as_str)
                != Some(key)
        {
            self.blocked = true;
            eprintln!("stoop: job record not written: step {}'s script does not match the workflow as stoop reads it", self.record.steps.len() + 1);
        }
        self.save()
    }
    pub fn eligible(&self) -> bool {
        !self.blocked
    }

    pub fn after(
        &mut self,
        outcome: &Outcome,
        jobs: &JobStore,
        proofs: &Store,
        remote: Option<&Remote>,
    ) -> Result<(), String> {
        let _helpers = HelperScope::enter();
        self.claim = None;
        if !self.blocked
            && outcome.status != 0
            && matches!(&outcome.how, How::Skipped { .. } | How::Recorded { .. })
        {
            self.blocked = true;
        }
        if self.blocked {
            return self.save();
        }
        let publish_proof = match &outcome.how {
            How::Skipped { proof, .. } | How::Recorded { proof } => {
                self.record.steps.push(StepRecord {
                    key: outcome.key.clone(),
                    proof: proof.clone(),
                    how: if matches!(outcome.how, How::Skipped { .. }) {
                        StepHow::Skipped
                    } else {
                        StepHow::Ran
                    },
                });
                self.record.status = Some(if self.record.steps.len() == self.expected.len() {
                    RecordStatus::Passed
                } else {
                    RecordStatus::Running
                });
                matches!(outcome.how, How::Recorded { .. })
            }
            How::Failed => {
                self.record.status = Some(RecordStatus::Failed);
                self.record.failed = Some(outcome.key.clone());
                false
            }
            // `stoop sh` never activates hooks, so a unit outcome cannot reach the journal. If one
            // did, it would be blocked like any unrecorded step.
            How::Units | How::UnitsSkipped => {
                self.blocked = true;
                self.save()?;
                return Ok(());
            }
            How::Unrecorded(reason) => {
                let _ = reason;
                self.blocked = true;
                self.save()?;
                return Ok(());
            }
            How::Untraced if outcome.status != 0 => {
                self.record.status = Some(RecordStatus::Failed);
                self.record.failed = Some(outcome.key.clone());
                false
            }
            How::Untraced => {
                self.blocked = true;
                self.save()?;
                return Ok(());
            }
        };
        if let Some(remote) = remote.filter(|r| r.write) {
            let timestamp = now().max(self.record.created.saturating_add(1));
            self.record.created = timestamp;
            self.record.attest = attest::mint(&self.key, &self.record);
            // Persist the observed outcome before publishing it to the remote.
            self.save()?;
            if publish_proof && run::env_salt().is_none() {
                eprintln!("stoop: sync: publishing environment hashes without {}. In a public repository set it from a repository secret so low-entropy values cannot be guessed offline.", run::SALT_VAR);
            }
            let mut last_error = String::new();
            for _ in 0..3 {
                let snapshot = match remote.pull_job(&self.key) {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        last_error = error;
                        break;
                    }
                };
                let proof_oid = if publish_proof {
                    match remote.pull_proof_snapshot(proofs, &outcome.key) {
                        Ok((oid, _)) => oid,
                        Err(error) => {
                            last_error = error;
                            break;
                        }
                    }
                } else {
                    None
                };
                let bytes = JobStore::merge_remote(
                    &self.key,
                    snapshot.as_ref().map(|(_, bytes)| bytes.as_slice()),
                    self.record.clone(),
                )
                .map_err(|e| e.to_string())?;
                match remote.push_job(
                    &self.key,
                    &bytes,
                    snapshot.as_ref().map(|(oid, _)| oid.as_str()),
                    publish_proof.then_some((proofs, outcome.key.as_str(), proof_oid.as_deref())),
                ) {
                    Ok(()) => {
                        jobs.import(&self.key, &bytes).map_err(|e| e.to_string())?;
                        return self.save();
                    }
                    Err(error) => last_error = error,
                }
            }
            self.blocked = true;
            self.save()?;
            return Err(last_error);
        } else {
            self.save()?;
        }
        Ok(())
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
fn record_actions(
    refs: &[String],
    resolver: &dyn resolve::Resolver,
    strict: bool,
) -> BTreeMap<String, String> {
    let memo = resolve::Memo::new(resolver);
    match actions::capture(refs, &memo, strict) {
        Ok(actions) => actions,
        Err(reason) => {
            eprintln!(
                "stoop: action unverifiable at journal open: {}",
                run::safe(&reason)
            );
            BTreeMap::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gha::resolve::fake::Fake;
    const A: &str = "1111111111111111111111111111111111111111";
    #[test]
    fn nonpublishing_journal_never_opens() {
        const CHILD: &str = "STOOP_TEST_JOURNAL_READ_ONLY";
        if std::env::var_os(CHILD).is_some() {
            assert!(Journal::open(Path::new("."), None, false)
                .unwrap()
                .is_none());
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "journal::tests::nonpublishing_journal_never_opens",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("GITHUB_ACTIONS", "true")
            .env_remove("RUNNER_TEMP")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[test]
    fn a_failed_action_prevents_a_witness_for_the_entire_job() {
        let fake = Fake::new();
        fake.set("actions/checkout@v4", Ok(A));
        fake.set("x/y@v9", Err("unavailable"));
        let refs = vec!["actions/checkout@v4".into(), "x/y@v9".into()];
        let actions = record_actions(&refs, &fake, false);
        assert!(actions.is_empty());
        assert_eq!(fake.calls(), 2);
    }
    #[test]
    fn strict_recording_refuses_floating_refs_without_network() {
        let fake = Fake::new();
        let pin = format!("actions/checkout@{A}");
        let actions = record_actions(&["actions/checkout@v4".into(), pin.clone()], &fake, true);
        assert!(actions.is_empty());
        assert_eq!(fake.calls(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn local_action_recording_requires_matching_workspace_copy() {
        const CHILD: &str = "STOOP_LOCAL_RECORD_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "journal::tests::local_action_recording_requires_matching_workspace_copy",
                    "--nocapture",
                ])
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap())
                .env("HOME", std::env::temp_dir())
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

        let base = std::env::temp_dir().join(format!("stoop-local-record-{}", std::process::id()));
        let root = base.join("work/repo");
        let action = root.join(".github/actions/local");
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::create_dir_all(&action).unwrap();
        let workflow_path = ".github/workflows/ci.yml";
        let text = format!("name: fixture\ndefaults:\n  run:\n    shell: stoop sh {{0}}\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@{A}\n      - uses: ./.github/actions/local\n        env: {{STOOP_PLAN: neutral}}\n      - run: echo ok\n");
        std::fs::write(root.join(workflow_path), &text).unwrap();
        std::fs::write(
            action.join("action.yml"),
            "runs:\n  using: node20\n  main: index.js\n",
        )
        .unwrap();
        std::fs::write(action.join("index.js"), "original\n").unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&root)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.org",
                    "-c",
                    "commit.gpgsign=false",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        };
        git(&["init", "-q", "-b", "main"]);
        git(&["add", "."]);
        git(&["commit", "-qm", "fixture"]);
        let sha = git(&["rev-parse", "HEAD"]);

        let api_root = base.join("api");
        let archive = api_root.join(format!("repos/actions/checkout/tarball/{A}"));
        std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
        std::fs::write(archive, actions::fixture_archive()).unwrap();
        let api = actions::FixtureServer::new(api_root);
        let runner_copy = base.join(format!("work/_actions/actions/checkout/{A}"));
        std::fs::create_dir_all(&runner_copy).unwrap();
        std::fs::write(
            runner_copy.join("action.yml"),
            "runs:\n  using: node20\n  main: index.js\n",
        )
        .unwrap();
        std::fs::write(runner_copy.join("index.js"), "fixture\n").unwrap();
        for (name, value) in [
            ("GITHUB_ACTIONS", "true".to_owned()),
            ("GITHUB_REPOSITORY", "owner/repo".to_owned()),
            (
                "GITHUB_WORKFLOW_REF",
                format!("owner/repo/{workflow_path}@refs/heads/main"),
            ),
            ("GITHUB_WORKFLOW", "fixture".to_owned()),
            ("GITHUB_JOB", "test".to_owned()),
            ("GITHUB_SHA", sha.clone()),
            ("GITHUB_RUN_ID", "123".to_owned()),
            ("GITHUB_RUN_ATTEMPT", "1".to_owned()),
            ("GITHUB_API_URL", api.url.clone()),
            ("GITHUB_SERVER_URL", api.url.clone()),
            ("RUNNER_WORKSPACE", root.display().to_string()),
        ] {
            std::env::set_var(name, value);
        }
        let capture = |temp: &Path| {
            std::fs::create_dir_all(temp).unwrap();
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::env::set_var("RUNNER_TEMP", temp);
            let mut journal = Journal::open(&root, None, true).unwrap().unwrap();
            let key = journal.expected.first().unwrap().clone();
            journal.before(&key).unwrap();
            let saved: Journal =
                serde_json::from_slice(&std::fs::read(temp.join("stoop/journal.json")).unwrap())
                    .unwrap();
            saved.record
        };
        let matched = capture(&base.join("first"));
        let witness: serde_json::Value =
            serde_json::from_str(&matched.actions[actions::WITNESS_KEY]).unwrap();
        assert_eq!(witness["items"]["./.github/actions/local"]["sha"], sha);

        std::fs::write(action.join("index.js"), "tampered\n").unwrap();
        let changed = capture(&base.join("second"));
        assert!(
            changed.actions.is_empty(),
            "a changed local action must not produce a witness"
        );
        let workflow = workflow::parse(workflow_path, &text).unwrap();
        let spec = workflow::job_spec(&workflow, &GhCtx::from_env().unwrap(), "test", None);
        let resolver = resolve::Git::from_env(&root).with_revision(sha);
        let check = resolve::ActionCheck::new(&resolver);
        let (code, _) = crate::plan::spec::RecordCheck::check(&check, &spec, &changed).unwrap_err();
        assert_eq!(code, crate::plan::spec::Code::ActionUnverifiable);
        drop(api);
        std::fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(test)]
mod helper_scope_tests {
    use super::{configure_locked_helper, HelperScope};
    use std::ffi::OsStr;
    use std::process::Command;

    fn off(command: &Command) -> Option<&OsStr> {
        command
            .get_envs()
            .find(|(name, _)| *name == "STOOP_OFF")
            .and_then(|(_, value)| value)
    }

    #[test]
    fn locked_helpers_get_off_without_changing_other_commands() {
        let mut outside = Command::new("git");
        configure_locked_helper(&mut outside);
        assert_eq!(off(&outside), None);
        {
            let _scope = HelperScope::enter();
            let mut inside = Command::new("git");
            configure_locked_helper(&mut inside);
            assert_eq!(off(&inside), Some(OsStr::new("1")));
            {
                let _nested = HelperScope::enter();
                let mut nested = Command::new("curl");
                configure_locked_helper(&mut nested);
                assert_eq!(off(&nested), Some(OsStr::new("1")));
            }
            let mut still_inside = Command::new("git");
            configure_locked_helper(&mut still_inside);
            assert_eq!(off(&still_inside), Some(OsStr::new("1")));
        }
        let mut after = Command::new("git");
        configure_locked_helper(&mut after);
        assert_eq!(off(&after), None);
    }
}

#[cfg(all(test, unix))]
mod strict_tests {
    use super::strict_actions;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn a_non_utf8_strict_actions_value_is_on() {
        const NAME: &str = "STOOP_STRICT_ACTIONS";
        std::env::set_var(NAME, OsString::from_vec(b"\xff".to_vec()));
        assert!(strict_actions());
        std::env::remove_var(NAME);
        assert!(!strict_actions());
    }
}

#[cfg(all(test, unix))]
mod security_tests {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        temp: PathBuf,
        state: Arc<JobState>,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = std::env::temp_dir().join(format!(
                "stoop-journal-security-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&temp).unwrap();
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o700)).unwrap();
            let state = JobState::open_at(temp.clone()).unwrap();
            Self { temp, state }
        }

        fn dir(&self) -> PathBuf {
            self.temp.join("stoop")
        }

        fn journal(&self) -> Journal {
            Journal {
                path: self.state.path.clone(),
                key: "job-key".into(),
                expected: vec!["step-key".into()],
                record: serde_json::from_value(serde_json::json!({
                    "created": 0,
                    "status": "running",
                    "steps": []
                }))
                .unwrap(),
                blocked: false,
                claim: None,
                state: Some(Arc::clone(&self.state)),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.temp);
        }
    }

    fn fifo(path: &Path) {
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: path is NUL-terminated and points inside the test directory.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    /// Temporary instrumentation for #185. Writes straight to fd 2 so the line reaches the log
    /// even when libtest captures output.
    fn raw_log(line: &str) {
        let bytes = line.as_bytes();
        // SAFETY: bytes is readable for its full length.
        unsafe { libc::write(2, bytes.as_ptr().cast(), bytes.len()) };
    }

    /// Monotonic nanoseconds: the clock the fork child handler reads too.
    fn mono_ns() -> u128 {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: time is writable for the call.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
        time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128
    }

    fn log_event(event: &str) {
        let thread = std::thread::current();
        raw_log(&format!(
            "LOCKT {event} t={} thread={}\n",
            mono_ns(),
            thread.name().unwrap_or("?")
        ));
    }

    extern "C" {
        fn proc_listchildpids(pid: i32, buffer: *mut std::ffi::c_void, buffersize: i32) -> i32;
        fn proc_pidpath(pid: i32, buffer: *mut std::ffi::c_void, buffersize: u32) -> i32;
    }

    /// Executable path of a process, or None once it has exited.
    fn pid_image(pid: i32) -> Option<String> {
        let mut buffer = [0u8; 4096];
        // SAFETY: buffer is writable for the length passed.
        let length = unsafe { proc_pidpath(pid, buffer.as_mut_ptr().cast(), buffer.len() as u32) };
        (length > 0).then(|| String::from_utf8_lossy(&buffer[..length as usize]).into_owned())
    }

    fn children_of(pid: i32) -> Vec<i32> {
        let mut buffer = [0i32; 1024];
        // SAFETY: buffer is writable for the length passed.
        unsafe { proc_listchildpids(pid, buffer.as_mut_ptr().cast(), (buffer.len() * 4) as i32) };
        buffer.into_iter().filter(|pid| *pid > 0).collect()
    }

    thread_local! {
        static FORK_THREAD: std::cell::Cell<[u8; 96]> = const { std::cell::Cell::new([0; 96]) };
    }

    fn push_bytes(line: &mut [u8], used: &mut usize, bytes: &[u8]) {
        for byte in bytes {
            if *used < line.len() {
                line[*used] = *byte;
                *used += 1;
            }
        }
    }

    fn push_number(line: &mut [u8], used: &mut usize, value: u128) {
        let mut digits = [0u8; 40];
        let mut count = 0;
        let mut rest = value;
        loop {
            digits[count] = b'0' + (rest % 10) as u8;
            count += 1;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        while count > 0 {
            count -= 1;
            push_bytes(line, used, &digits[count..count + 1]);
        }
    }

    /// Runs in the forking thread before fork, in normal context: records that thread's name.
    extern "C" fn atfork_prepare() {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("?").as_bytes();
        let mut buffer = [0u8; 96];
        let length = name.len().min(buffer.len());
        buffer[..length].copy_from_slice(&name[..length]);
        FORK_THREAD.with(|cell| cell.set(buffer));
    }

    /// Runs in the child right after fork. No allocation, no locks: it formats into a stack buffer
    /// and writes once to fd 2.
    extern "C" fn atfork_child() {
        let name = FORK_THREAD.with(|cell| cell.get());
        let length = name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(name.len());
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: time is writable for the call.
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) };
        let nanos = time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128;
        // SAFETY: getpid and getppid take no arguments.
        let (pid, parent) = unsafe { (libc::getpid(), libc::getppid()) };
        let mut line = [0u8; 256];
        let mut used = 0;
        push_bytes(&mut line, &mut used, b"FORK child=");
        push_number(&mut line, &mut used, pid as u128);
        push_bytes(&mut line, &mut used, b" parent=");
        push_number(&mut line, &mut used, parent as u128);
        push_bytes(&mut line, &mut used, b" t=");
        push_number(&mut line, &mut used, nanos);
        push_bytes(&mut line, &mut used, b" thread=");
        push_bytes(&mut line, &mut used, &name[..length]);
        push_bytes(&mut line, &mut used, b"\n");
        // SAFETY: line holds `used` initialized bytes.
        unsafe { libc::write(2, line.as_ptr().cast(), used) };
    }

    fn register_atfork() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: the handlers are plain functions that live for the whole process.
            unsafe { libc::pthread_atfork(Some(atfork_prepare), None, Some(atfork_child)) };
        });
    }

    /// Logs each child of this process when it appears, when its image changes (exec), and when
    /// it goes away (exit or reap), with monotonic timestamps, until told to stop.
    fn watch_children(stop: &std::sync::atomic::AtomicBool) {
        use std::sync::atomic::Ordering;
        let me = std::process::id() as i32;
        // pid -> (last image, already logged as gone)
        let mut seen: std::collections::HashMap<i32, (Option<String>, bool)> = Default::default();
        while !stop.load(Ordering::SeqCst) {
            let now = mono_ns();
            let listed = children_of(me);
            for pid in &listed {
                let image = pid_image(*pid);
                match seen.get_mut(pid) {
                    None => {
                        raw_log(&format!(
                            "MON born child={pid} t={now} image={}\n",
                            image.as_deref().unwrap_or("-")
                        ));
                        let gone = image.is_none();
                        if gone {
                            raw_log(&format!(
                                "MON gone child={pid} t={now} reason=exited-before-first-look\n"
                            ));
                        }
                        seen.insert(*pid, (image, gone));
                    }
                    Some((last, gone)) => {
                        if *gone {
                            continue;
                        }
                        match &image {
                            None => {
                                raw_log(&format!("MON gone child={pid} t={now}\n"));
                                *gone = true;
                            }
                            Some(path) if last.as_deref() != Some(path.as_str()) => {
                                raw_log(&format!("MON exec child={pid} t={now} image={path}\n"));
                                *last = image.clone();
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
            for (pid, (_, gone)) in seen.iter_mut() {
                if !*gone && !listed.contains(pid) {
                    raw_log(&format!("MON reaped child={pid} t={now}\n"));
                    *gone = true;
                }
            }
            std::thread::sleep(Duration::from_micros(100));
        }
    }

    /// Runs `watch_children` for the lifetime of the guard.
    struct ChildMonitor {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl ChildMonitor {
        fn start() -> Self {
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = std::sync::Arc::clone(&stop);
            let handle = std::thread::spawn(move || watch_children(&flag));
            Self {
                stop,
                handle: Some(handle),
            }
        }
    }

    impl Drop for ChildMonitor {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    /// Temporary instrumentation for #185: lists the children at the failure, then waits until the
    /// lock is free and reports when that happened. It freezes and lsof-s nothing.
    fn lock_holder_diagnostic(state: &JobState, error: &str) {
        let me = std::process::id() as i32;
        let failed_at = mono_ns();
        let mut candidates = Vec::new();
        for child in children_of(me) {
            candidates.push((child, me));
            for grandchild in children_of(child) {
                candidates.push((grandchild, child));
            }
        }
        raw_log(&format!(
            "LOCKT failure t={failed_at} error={error} self={me} candidates={}\n",
            candidates.len()
        ));
        for (pid, parent) in &candidates {
            raw_log(&format!(
                "LOCKT candidate child={pid} parent={parent} image={}\n",
                pid_image(*pid).as_deref().unwrap_or("-")
            ));
        }
        let started = std::time::Instant::now();
        let mut freed = None;
        while freed.is_none() && started.elapsed() < Duration::from_secs(10) {
            match state.try_lock() {
                Ok(guard) => {
                    drop(guard);
                    freed = Some(mono_ns());
                }
                Err(_) => std::thread::sleep(Duration::from_micros(100)),
            }
        }
        raw_log(&format!(
            "LOCKT lock-free t={freed:?} waited_ms={}\n",
            started.elapsed().as_millis()
        ));
    }

    #[test]
    fn open_regular_rejects_symlink_swapped_after_stat() {
        let fixture = Fixture::new();
        let path = fixture.dir().join("candidate");
        let victim = fixture.temp.join("victim");
        fs::write(&path, b"regular").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&victim, b"unchanged").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        let swapped_path = path.clone();
        let swapped_victim = victim.clone();
        OPEN_REGULAR_AFTER_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::remove_file(&swapped_path).unwrap();
                symlink(&swapped_victim, &swapped_path).unwrap();
            }));
        });
        assert!(fixture
            .state
            .open_regular(b"candidate\0", libc::O_RDWR | libc::O_TRUNC)
            .is_err());
        assert_eq!(fs::read(victim).unwrap(), b"unchanged");
    }

    #[test]
    fn open_regular_rejects_fifo_swapped_after_stat_without_blocking() {
        const CHILD: &str = "STOOP_TEST_FIFO_SWAP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "journal::security_tests::open_regular_rejects_fifo_swapped_after_stat_without_blocking",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    let output = child.wait_with_output().unwrap();
                    panic!(
                        "opening a swapped FIFO blocked: {}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let fixture = Fixture::new();
        let path = fixture.dir().join("candidate");
        fs::write(&path, b"regular").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        OPEN_REGULAR_AFTER_STAT.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::remove_file(&path).unwrap();
                fifo(&path);
            }));
        });
        assert!(fixture
            .state
            .open_regular(b"candidate\0", libc::O_RDONLY)
            .is_err());
    }

    #[test]
    fn try_lock_and_try_block_return_promptly_when_held() {
        let fixture = Fixture::new();
        let guard = fixture.state.lock().unwrap();
        let state = Arc::clone(&fixture.state);
        let (tx, rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let lock_failed = state.try_lock().is_err();
            let block_failed = state.try_block(b"panic").is_err();
            tx.send((lock_failed, block_failed)).unwrap();
        });
        let received_before_release = rx.recv_timeout(Duration::from_secs(2));
        drop(guard);
        waiter.join().unwrap();
        assert!(
            matches!(received_before_release, Ok((true, true))),
            "try_lock or try_block did not fail promptly while the lock was held"
        );
        assert!(!fixture.state.blocked().unwrap());
    }

    #[test]
    fn regular_entry_rejects_special_inode_types() {
        let fixture = Fixture::new();
        let path = fixture.dir().join("candidate");
        let victim = fixture.temp.join("victim");
        fs::write(&victim, b"safe").unwrap();
        symlink(&victim, &path).unwrap();
        let entry = fixture.state.entry(b"candidate\0").unwrap().unwrap();
        assert!(regular_entry(&entry).is_err(), "symlink was accepted");
        fs::remove_file(&path).unwrap();

        fifo(&path);
        let entry = fixture.state.entry(b"candidate\0").unwrap().unwrap();
        assert!(regular_entry(&entry).is_err(), "FIFO was accepted");
        fs::remove_file(&path).unwrap();

        fs::create_dir(&path).unwrap();
        let entry = fixture.state.entry(b"candidate\0").unwrap().unwrap();
        assert!(regular_entry(&entry).is_err(), "directory was accepted");
    }

    #[test]
    fn regular_entry_rejects_wrong_owner() {
        let fixture = Fixture::new();
        fs::write(fixture.dir().join("candidate"), b"safe").unwrap();
        let mut entry = fixture.state.entry(b"candidate\0").unwrap().unwrap();
        assert!(regular_entry(&entry).is_ok());
        entry.st_uid ^= 1;
        assert!(regular_entry(&entry).is_err());
    }

    #[test]
    fn regular_entry_rejects_multiple_links() {
        let fixture = Fixture::new();
        let path = fixture.dir().join("candidate");
        fs::write(&path, b"safe").unwrap();
        fs::hard_link(&path, fixture.dir().join("other-link")).unwrap();
        let entry = fixture.state.entry(b"candidate\0").unwrap().unwrap();
        assert!(entry.st_nlink > 1);
        assert!(regular_entry(&entry).is_err());
    }

    #[test]
    fn private_mode_rejects_multiple_links() {
        let fixture = Fixture::new();
        let path = fixture.temp.join("candidate");
        let file = fs::File::create(&path).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        fs::hard_link(&path, fixture.temp.join("other-link")).unwrap();
        assert!(private_mode(&file, false, true).is_err());
    }

    #[test]
    fn private_mode_rejects_foreign_owner_without_changing_permissions() {
        use std::os::unix::io::AsRawFd;

        let fixture = Fixture::new();
        let path = fixture.temp.join("foreign-owned");
        let file = fs::File::create(&path).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o644))
            .unwrap();
        // SAFETY: geteuid has no preconditions.
        let foreign_uid = unsafe { libc::geteuid() } ^ 1;
        // SAFETY: file owns the descriptor, and the gid sentinel leaves its group unchanged.
        if unsafe { libc::fchown(file.as_raw_fd(), foreign_uid, libc::gid_t::MAX) } != 0 {
            eprintln!(
                "skipping foreign-owner private_mode check: fchown unavailable: {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        let metadata = file.metadata().unwrap();
        assert_eq!(metadata.uid(), foreign_uid);
        let mode = metadata.mode() & 0o7777;
        assert!(private_mode(&file, false, true).is_err());
        assert_eq!(file.metadata().unwrap().mode() & 0o7777, mode);
    }

    #[test]
    fn replaced_open_file_is_rejected() {
        let fixture = Fixture::new();
        let path = fixture.dir().join("candidate");
        let original = fs::File::create(&path).unwrap();
        original
            .set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        assert!(fixture
            .state
            .ensure_entry_matches(b"candidate\0", &original)
            .is_ok());
        fs::rename(&path, fixture.dir().join("original")).unwrap();
        let replacement = fs::File::create(&path).unwrap();
        replacement
            .set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        assert!(fixture
            .state
            .ensure_entry_matches(b"candidate\0", &original)
            .is_err());
    }

    #[test]
    fn marker_file_sync_failure_is_reported() {
        let fixture = Fixture::new();
        MARKER_SYNC_FAILURE.with(|failure| failure.set(Some("cannot sync journal marker")));
        let result = fixture.state.block(b"reason");
        MARKER_SYNC_FAILURE.with(|failure| failure.set(None));
        assert_eq!(result.unwrap_err(), "cannot sync journal marker");
        assert!(fixture.state.blocked().unwrap());
    }

    #[test]
    fn marker_directory_sync_failure_is_reported() {
        let fixture = Fixture::new();
        MARKER_SYNC_FAILURE.with(|failure| failure.set(Some("cannot sync job state directory")));
        let result = fixture.state.block(b"reason");
        MARKER_SYNC_FAILURE.with(|failure| failure.set(None));
        assert_eq!(result.unwrap_err(), "cannot sync job state directory");
        assert!(fixture.state.blocked().unwrap());
    }

    #[test]
    fn exclusive_temp_creation_preserves_existing_regular_file() {
        const CHILD: &str = "STOOP_TEST_EXCLUSIVE_TEMP_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "journal::security_tests::exclusive_temp_creation_preserves_existing_regular_file",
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

        let fixture = Fixture::new();
        let next = NEXT_JOURNAL_TEMP.load(Ordering::Relaxed);
        let decoy = fixture
            .dir()
            .join(format!("journal.{}.{}.tmp", std::process::id(), next));
        fs::write(&decoy, b"existing temporary file").unwrap();
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o600)).unwrap();
        let _guard = fixture.state.lock().unwrap();
        fixture.journal().before("step-key").unwrap();
        assert!(
            decoy.is_file(),
            "exclusive save replaced an existing temporary file"
        );
        assert_eq!(fs::read(&decoy).unwrap(), b"existing temporary file");
        assert!(Journal::reload_in(&fixture.state).unwrap().is_some());
    }

    #[test]
    fn runner_permissions_stay_unchanged_and_writable_roots_are_refused() {
        let fixture = Fixture::new();
        fs::set_permissions(&fixture.temp, fs::Permissions::from_mode(0o755)).unwrap();
        let state = JobState::open_at(fixture.temp.clone()).unwrap();
        assert!(!state.blocked().unwrap());
        assert_eq!(fs::metadata(&fixture.temp).unwrap().mode() & 0o7777, 0o755);
        assert_eq!(fs::metadata(fixture.dir()).unwrap().mode() & 0o7777, 0o700);

        for mode in [0o775, 0o757] {
            fs::set_permissions(&fixture.temp, fs::Permissions::from_mode(mode)).unwrap();
            assert!(JobState::open_at(fixture.temp.clone()).is_err());
            assert!(state.blocked().is_err());
            assert_eq!(fs::metadata(&fixture.temp).unwrap().mode() & 0o7777, mode);
        }
    }

    #[test]
    fn lock_excludes_other_admissions_and_panic_block_is_nonblocking() {
        register_atfork();
        let _monitor = ChildMonitor::start();
        let fixture = Fixture::new();
        let guard = fixture.state.lock().unwrap();
        log_event("main-acquired");
        assert!(fixture.state.try_lock().is_err());
        assert!(fixture.state.try_block(b"panic").is_err());
        assert!(!fixture.state.blocked().unwrap());

        let state = Arc::clone(&fixture.state);
        let (tx, rx) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            log_event("waiter-waiting");
            let _guard = state.lock().unwrap();
            log_event("waiter-acquired");
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(100)).is_err());
        log_event("main-releasing");
        drop(guard);
        let received = rx.recv_timeout(Duration::from_secs(3));
        if received.is_err() {
            log_event("main-timeout");
            lock_holder_diagnostic(&fixture.state, "waiter timed out");
        }
        received.unwrap();
        waiter.join().unwrap();
        log_event("main-joined");
        let result = fixture.state.try_lock();
        if let Err(error) = &result {
            log_event("main-try-lock-failed");
            lock_holder_diagnostic(&fixture.state, error);
        }
        assert!(result.is_ok());
    }

    #[test]
    fn blocker_is_private_regular_durable_and_idempotent() {
        let fixture = Fixture::new();
        assert!(!fixture.state.blocked().unwrap());
        fixture.state.block(b"first reason").unwrap();
        fixture.state.block(b"second reason").unwrap();
        assert!(fixture.state.blocked().unwrap());
        let marker = fixture.dir().join("journal.blocked");
        let meta = fs::symlink_metadata(&marker).unwrap();
        assert!(meta.is_file());
        assert_eq!(meta.mode() & 0o7777, 0o600);
        // SAFETY: geteuid has no preconditions.
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(meta.nlink(), 1);
        assert_eq!(fs::read(marker).unwrap(), b"first reason");
        let reopened = JobState::open_at(fixture.temp.clone()).unwrap();
        assert!(reopened.blocked().unwrap());
    }

    #[test]
    fn symlink_and_fifo_markers_block_without_being_followed() {
        let fixture = Fixture::new();
        let marker = fixture.dir().join("journal.blocked");
        let victim = fixture.temp.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        symlink(&victim, &marker).unwrap();
        assert!(fixture.state.blocked().unwrap());
        assert!(fixture.state.block(b"no").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        fs::remove_file(&marker).unwrap();
        fifo(&marker);
        assert!(fixture.state.blocked().unwrap());
        assert!(fixture.state.block(b"no").is_err());
        fs::remove_file(&marker).unwrap();
        symlink(fixture.temp.join("missing-target"), &marker).unwrap();
        assert!(fixture.state.blocked().unwrap());
        assert!(fixture.state.block(b"no").is_err());
    }

    #[test]
    fn symlink_fifo_and_hard_link_state_files_are_rejected() {
        let fixture = Fixture::new();
        let victim = fixture.temp.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        for name in ["journal.lock", "journal.json"] {
            let path = fixture.dir().join(name);
            symlink(&victim, &path).unwrap();
            if name == "journal.lock" {
                assert!(fixture.state.try_lock().is_err());
            } else {
                assert!(Journal::reload_in(&fixture.state).is_err());
            }
            fs::remove_file(&path).unwrap();
            fifo(&path);
            if name == "journal.lock" {
                assert!(fixture.state.try_lock().is_err());
            } else {
                assert!(Journal::reload_in(&fixture.state).is_err());
            }
            fs::remove_file(&path).unwrap();
            fs::hard_link(&victim, &path).unwrap();
            if name == "journal.lock" {
                assert!(fixture.state.try_lock().is_err());
            } else {
                assert!(Journal::reload_in(&fixture.state).is_err());
            }
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }

    #[test]
    fn journal_saves_refuse_symlink_and_fifo_destinations() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        let victim = fixture.temp.join("victim");
        fs::write(&victim, b"untouched").unwrap();
        let path = fixture.dir().join("journal.json");
        let mut journal = fixture.journal();
        journal.set_claim(Some("claim".into()));
        symlink(&victim, &path).unwrap();
        assert!(journal.before("step-key").is_err());
        assert!(fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink());
        fs::remove_file(&path).unwrap();
        fifo(&path);
        assert!(journal.before("step-key").is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }

    #[test]
    fn reload_refuses_insecure_journal_without_changing_its_permissions() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        let mut journal = fixture.journal();
        journal.before("step-key").unwrap();
        let path = fixture.dir().join("journal.json");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Journal::reload_in(&fixture.state).is_err());
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o7777, 0o644);
    }

    #[test]
    fn reload_preserves_claim_then_after_clears_it_and_completes() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        assert!(Journal::reload_in(&fixture.state).unwrap().is_none());
        assert!(!fixture.dir().join("journal.json").exists());
        let mut journal = fixture.journal();
        journal.set_claim(Some("claim-1".into()));
        journal.before("step-key").unwrap();
        let mut reloaded = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert_eq!(reloaded.claim(), Some("claim-1"));
        let disk: serde_json::Value =
            serde_json::from_slice(&fs::read(fixture.dir().join("journal.json")).unwrap()).unwrap();
        assert_eq!(disk["claim"], "claim-1");
        assert!(disk.get("state").is_none());
        let outcome = Outcome {
            status: 0,
            key: "step-key".into(),
            measure: Default::default(),
            report: Default::default(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
        };
        reloaded
            .after(
                &outcome,
                &JobStore::new(fixture.temp.join("jobs")),
                &Store::new(fixture.temp.join("proofs")),
                None,
            )
            .unwrap();
        let final_journal = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert_eq!(final_journal.claim(), None);
        assert_eq!(final_journal.record.status, Some(RecordStatus::Passed));
    }

    #[test]
    fn older_journals_default_claim_and_unsafe_outcomes_cannot_pass() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        let mut older = serde_json::to_value(fixture.journal()).unwrap();
        older.as_object_mut().unwrap().remove("claim");
        fixture
            .state
            .write_journal(&serde_json::to_vec(&older).unwrap())
            .unwrap();
        let mut journal = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert_eq!(journal.claim(), None);
        journal.set_claim(Some("claim-2".into()));
        journal.before("step-key").unwrap();
        let outcome = Outcome {
            status: 7,
            key: "step-key".into(),
            measure: Default::default(),
            report: Default::default(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
        };
        journal
            .after(
                &outcome,
                &JobStore::new(fixture.temp.join("jobs")),
                &Store::new(fixture.temp.join("proofs")),
                None,
            )
            .unwrap();
        let reloaded = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert!(!reloaded.eligible());
        assert_ne!(reloaded.record.status, Some(RecordStatus::Passed));
    }

    #[test]
    fn a_failed_step_cannot_be_replaced_by_a_later_success() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        let mut journal = fixture.journal();
        journal.set_claim(Some("first".into()));
        journal.before("step-key").unwrap();
        let jobs = JobStore::new(fixture.temp.join("jobs"));
        let proofs = Store::new(fixture.temp.join("proofs"));
        let failure = Outcome {
            status: 17,
            key: "step-key".into(),
            measure: Default::default(),
            report: Default::default(),
            how: How::Failed,
        };
        journal.after(&failure, &jobs, &proofs, None).unwrap();
        let mut later = Journal::reload_in(&fixture.state).unwrap().unwrap();
        later.set_claim(Some("second".into()));
        later.before("step-key").unwrap();
        assert!(!later.eligible());
        let success = Outcome {
            status: 0,
            key: "step-key".into(),
            measure: Default::default(),
            report: Default::default(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
        };
        later.after(&success, &jobs, &proofs, None).unwrap();
        let saved = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert_eq!(saved.record.status, Some(RecordStatus::Failed));
    }

    #[test]
    fn scoped_outcome_key_remains_eligible() {
        let fixture = Fixture::new();
        let _guard = fixture.state.lock().unwrap();
        let mut journal = fixture.journal();
        journal.set_claim(Some("claim".into()));
        journal.before("step-key").unwrap();
        let outcome = Outcome {
            status: 0,
            key: crate::stepkey::scoped("step-key", Some("shared-store")),
            measure: Default::default(),
            report: Default::default(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
        };
        journal
            .after(
                &outcome,
                &JobStore::new(fixture.temp.join("jobs")),
                &Store::new(fixture.temp.join("proofs")),
                None,
            )
            .unwrap();
        let reloaded = Journal::reload_in(&fixture.state).unwrap().unwrap();
        assert!(reloaded.eligible());
        assert_eq!(reloaded.record.status, Some(RecordStatus::Passed));
        assert_eq!(
            reloaded.record.steps[0].key,
            crate::stepkey::scoped("step-key", Some("shared-store"))
        );
    }

    #[test]
    fn unique_temporary_saves_do_not_follow_existing_names() {
        let fixture = Fixture::new();
        let victim = fixture.temp.join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        symlink(&victim, fixture.dir().join("journal.tmp")).unwrap();
        let start = NEXT_JOURNAL_TEMP.load(Ordering::Relaxed);
        let mut decoys = Vec::new();
        for n in start..start + 16 {
            let path = fixture
                .dir()
                .join(format!("journal.{}.{}.tmp", std::process::id(), n));
            symlink(&victim, &path).unwrap();
            decoys.push(path);
        }
        let _guard = fixture.state.lock().unwrap();
        let mut journal = fixture.journal();
        journal.set_claim(Some("one".into()));
        journal.before("step-key").unwrap();
        let mut reloaded = Journal::reload_in(&fixture.state).unwrap().unwrap();
        reloaded.set_claim(Some("two".into()));
        reloaded.before("step-key").unwrap();
        assert_eq!(
            Journal::reload_in(&fixture.state).unwrap().unwrap().claim(),
            Some("two")
        );
        assert_eq!(fs::read(victim).unwrap(), b"unchanged");
        assert!(decoys
            .iter()
            .all(|path| fs::symlink_metadata(path).unwrap().file_type().is_symlink()));
    }

    #[test]
    fn renamed_or_replaced_state_directory_fails_closed() {
        let fixture = Fixture::new();
        let original = fixture.temp.join("original");
        fs::rename(fixture.dir(), &original).unwrap();
        fs::create_dir(fixture.dir()).unwrap();
        fs::set_permissions(fixture.dir(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(fixture.state.blocked().is_err());
        assert!(fixture.state.try_lock().is_err());
        assert!(fixture.state.block(b"blocked").is_err());
        assert!(!fixture.dir().join("journal.blocked").exists());
        assert!(!original.join("journal.blocked").exists());
    }

    #[test]
    fn runner_and_child_directory_symlinks_are_refused() {
        let fixture = Fixture::new();
        let alias = fixture.temp.with_extension("alias");
        symlink(&fixture.temp, &alias).unwrap();
        for suffix in ["", "/", "/.", "/././"] {
            let mut candidate = alias.as_os_str().to_os_string();
            candidate.push(suffix);
            assert!(
                JobState::open_at(PathBuf::from(candidate)).is_err(),
                "{suffix:?}"
            );
        }
        fs::remove_file(alias).unwrap();

        for suffix in ["/", "/.", "/././"] {
            let mut candidate = fixture.temp.as_os_str().to_os_string();
            candidate.push(suffix);
            assert!(
                JobState::open_at(PathBuf::from(candidate)).is_ok(),
                "{suffix:?}"
            );
        }

        let existing = fixture.temp.join("old-stoop");
        fs::rename(fixture.dir(), &existing).unwrap();
        symlink(&existing, fixture.dir()).unwrap();
        assert!(JobState::open_at(fixture.temp.clone()).is_err());
    }
}

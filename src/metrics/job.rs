use super::measure::Counters;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const DATA: &[u8] = b"metrics-job-v1.json\0";
const TIMING: &[u8] = b"metrics-job-v1-timing.json\0";
pub(crate) const MAX_BASELINE_MS: u64 = 1_209_600_000;
const LOCK: &[u8] = b"metrics-job-v1.lock\0";
const SEND_LOCK: &[u8] = b"metrics-job-v1-send.lock\0";
const OFF: &[u8] = b"metrics-job-v1.off\0";
const LOCK_TIMEOUT: Duration = Duration::from_millis(100);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

type Result<T, E = &'static str> = std::result::Result<T, E>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    v: u8,
    pub report: String,
    pub project: String,
    pub seq: u64,
    pub acked: u64,
    pub off: bool,
    pub attempts: u64,
    pub failures: u64,
    pub last_attempt: u64,
    pub counters: Counters,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Timing {
    v: u8,
    report: String,
    checks: u64,
    baseline_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    work_ms: Option<u64>,
}

impl State {
    pub fn new(project: Option<String>) -> Result<Self> {
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| "random identifier unavailable")?;
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut report = String::with_capacity(32);
        for byte in random {
            report.push(HEX[(byte >> 4) as usize] as char);
            report.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Ok(Self {
            v: 1,
            report,
            project: project.unwrap_or_default(),
            seq: 0,
            acked: 0,
            off: false,
            attempts: 0,
            failures: 0,
            last_attempt: 0,
            counters: Counters::default(),
        })
    }

    fn valid(&self) -> bool {
        fn hex(value: &str, len: usize) -> bool {
            value.len() == len
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        self.v == 1
            && hex(&self.report, 32)
            && (self.project.is_empty() || hex(&self.project, 64))
            && self.acked <= self.seq
    }

    pub fn body(&self, baseline_ms: Option<u64>, work_ms: Option<u64>) -> Option<String> {
        let c = &self.counters;
        if self.project.len() != 64
            || self.seq == 0
            || self.seq > 1_000_000
            || c.checks == 0
            || c.checks > 1_000_000
            || c.skipped > c.checks
            || c.skipped_unknown > c.skipped
            || c.saved_ms > 604_800_000
            || c.overhead_ms > 604_800_000
            || c.largest_saved_ms > 432_000_000
            || c.largest_saved_ms > c.saved_ms
            || c.longest_unchanged_s > 31_536_000
            || c.inputs_checked > 10_000_000_000
            || (c.saved_ms > 0 && c.skipped <= c.skipped_unknown)
        {
            return None;
        }
        #[derive(Serialize)]
        struct Body<'a> {
            v: u8,
            source: &'static str,
            report: &'a str,
            seq: u64,
            project: &'a str,
            #[serde(flatten)]
            counters: &'a Counters,
            #[serde(skip_serializing_if = "Option::is_none")]
            baseline_ms: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            work_ms: Option<u64>,
        }
        let baseline_ms = baseline_ms.filter(|&baseline| {
            c.skipped_unknown == 0 && c.saved_ms <= baseline && baseline <= MAX_BASELINE_MS
        });
        let work_ms = baseline_ms.zip(work_ms).and_then(|(baseline, work)| {
            (work <= baseline
                && baseline - work >= c.saved_ms
                && (c.skipped != 0 || work == baseline))
                .then_some(work)
        });
        let body = serde_json::to_string(&Body {
            v: 1,
            source: "github-actions",
            report: &self.report,
            seq: self.seq,
            project: &self.project,
            counters: c,
            baseline_ms,
            work_ms,
        })
        .ok()?;
        (body.len() <= 1024).then_some(body)
    }
}

pub(crate) struct Directory {
    runner_path: PathBuf,
    runner: File,
    directory: File,
}

fn private_file(file: &File, directory: bool) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| "cannot inspect metrics state")?;
    // SAFETY: geteuid has no preconditions.
    if metadata.uid() != unsafe { libc::geteuid() }
        || if directory {
            !metadata.is_dir() || metadata.mode() & 0o7777 != 0o700
        } else {
            !metadata.is_file() || metadata.nlink() != 1 || metadata.mode() & 0o077 != 0
        }
    {
        return Err("unsafe metrics state");
    }
    Ok(())
}

fn same_inode(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.dev() == right.dev() && left.ino() == right.ino()
}

impl Directory {
    pub fn open(create: bool) -> Result<Option<Self>> {
        let temp = std::env::var_os("RUNNER_TEMP").ok_or("missing runner directory")?;
        let mut bytes = temp.as_os_str().as_bytes().to_vec();
        while bytes.len() > 1 && bytes.last() == Some(&b'/') {
            bytes.pop();
        }
        if bytes.ends_with(b"/.") {
            return Err("invalid runner directory");
        }
        let runner_path = PathBuf::from(std::ffi::OsString::from_vec(bytes.clone()));
        let name = CString::new(bytes).map_err(|_| "invalid runner directory")?;
        // SAFETY: name is NUL-terminated and open returns an owned descriptor.
        let fd = unsafe {
            libc::open(
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err("cannot open runner directory");
        }
        // SAFETY: fd is a newly opened descriptor.
        let runner = unsafe { File::from_raw_fd(fd) };
        let meta = runner
            .metadata()
            .map_err(|_| "cannot inspect runner directory")?;
        // SAFETY: geteuid has no preconditions.
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
            return Err("unsafe runner directory");
        }
        if create {
            // SAFETY: runner is an open directory and the name is constant.
            let status = unsafe { libc::mkdirat(runner.as_raw_fd(), c"stoop".as_ptr(), 0o700) };
            if status != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EEXIST) {
                return Err("cannot create metrics directory");
            }
            if status == 0 {
                runner
                    .sync_all()
                    .map_err(|_| "cannot sync runner directory")?;
            }
        }
        // SAFETY: runner is an open directory and the name is constant.
        let fd = unsafe {
            libc::openat(
                runner.as_raw_fd(),
                c"stoop".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            if !create && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err("cannot open metrics directory");
        }
        // SAFETY: fd is a newly opened descriptor.
        let directory = unsafe { File::from_raw_fd(fd) };
        private_file(&directory, true)?;
        let result = Self {
            runner_path,
            runner,
            directory,
        };
        result.ensure()?;
        Ok(Some(result))
    }

    #[allow(clippy::unnecessary_cast)] // Unix stat field widths differ across targets.
    fn ensure(&self) -> Result<()> {
        let runner = self
            .runner
            .metadata()
            .map_err(|_| "cannot inspect runner directory")?;
        let current =
            std::fs::symlink_metadata(&self.runner_path).map_err(|_| "runner directory changed")?;
        // SAFETY: geteuid has no preconditions.
        if !current.is_dir()
            || !same_inode(&runner, &current)
            || runner.uid() != unsafe { libc::geteuid() }
            || runner.mode() & 0o022 != 0
        {
            return Err("runner directory changed");
        }
        private_file(&self.directory, true)?;
        let mut entry = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the directory descriptor, name, and output pointer are valid.
        if unsafe {
            libc::fstatat(
                self.runner.as_raw_fd(),
                c"stoop".as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err("metrics directory changed");
        }
        // SAFETY: fstatat succeeded and initialized entry.
        let entry = unsafe { entry.assume_init() };
        let dir = self
            .directory
            .metadata()
            .map_err(|_| "cannot inspect metrics directory")?;
        if entry.st_mode & libc::S_IFMT != libc::S_IFDIR
            || entry.st_dev as u64 != dir.dev()
            || entry.st_ino as u64 != dir.ino()
        {
            return Err("metrics directory changed");
        }
        Ok(())
    }

    fn open_file(&self, name: &[u8], flags: i32) -> Result<Option<File>> {
        self.ensure()?;
        // SAFETY: all callers provide a NUL-terminated constant and directory is open.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr().cast(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT)
                && flags & libc::O_CREAT == 0
            {
                return Ok(None);
            }
            return Err("cannot open metrics file");
        }
        // SAFETY: fd is a newly opened descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        private_file(&file, false)?;
        self.matches(name, &file)?;
        Ok(Some(file))
    }

    #[allow(clippy::unnecessary_cast)] // Unix stat field widths differ across targets.
    fn matches(&self, name: &[u8], file: &File) -> Result<()> {
        self.ensure()?;
        let mut entry = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the directory descriptor, NUL-terminated name and output pointer are valid.
        if unsafe {
            libc::fstatat(
                self.directory.as_raw_fd(),
                name.as_ptr().cast(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err("metrics file changed");
        }
        // SAFETY: fstatat succeeded and initialized entry.
        let entry = unsafe { entry.assume_init() };
        let meta = file.metadata().map_err(|_| "cannot inspect metrics file")?;
        if entry.st_mode & libc::S_IFMT != libc::S_IFREG
            || entry.st_dev as u64 != meta.dev()
            || entry.st_ino as u64 != meta.ino()
        {
            return Err("metrics file changed");
        }
        Ok(())
    }

    fn lock_named(&self, name: &[u8]) -> Result<File> {
        let file = self
            .open_file(name, libc::O_RDWR | libc::O_CREAT)?
            .ok_or("missing metrics lock")?;
        let deadline = Instant::now() + LOCK_TIMEOUT;
        loop {
            match file.try_lock() {
                Ok(()) => {
                    self.matches(name, &file)?;
                    return Ok(file);
                }
                Err(error) => {
                    let error = std::io::Error::from(error);
                    if error.kind() != std::io::ErrorKind::WouldBlock || Instant::now() >= deadline
                    {
                        return Err("metrics lock unavailable");
                    }
                    std::thread::sleep(
                        Duration::from_millis(2)
                            .min(deadline.saturating_duration_since(Instant::now())),
                    );
                }
            }
        }
    }

    /// Contributions must wait for the current writer instead of disappearing on contention.
    pub fn update_lock(&self) -> Result<File> {
        let file = self
            .open_file(LOCK, libc::O_RDWR | libc::O_CREAT)?
            .ok_or("missing metrics lock")?;
        file.lock().map_err(|_| "metrics lock unavailable")?;
        self.matches(LOCK, &file)?;
        Ok(file)
    }

    pub fn lock(&self) -> Result<File> {
        self.lock_named(LOCK)
    }
    pub fn send_lock(&self) -> Result<File> {
        self.lock_named(SEND_LOCK)
    }

    pub fn is_off(&self) -> Result<bool> {
        Ok(self.open_file(OFF, libc::O_RDONLY)?.is_some())
    }

    pub fn mark_off(&self) -> Result<()> {
        let file = self
            .open_file(OFF, libc::O_RDWR | libc::O_CREAT)?
            .ok_or("cannot mark metrics off")?;
        file.sync_all().map_err(|_| "cannot sync opt-out")?;
        self.matches(OFF, &file)?;
        self.directory
            .sync_all()
            .map_err(|_| "cannot sync metrics directory")
    }

    pub fn read(&self) -> Result<Option<State>> {
        let Some(file) = self.open_file(DATA, libc::O_RDONLY)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        (&file)
            .take(65_537)
            .read_to_end(&mut bytes)
            .map_err(|_| "cannot read metrics state")?;
        if bytes.len() > 65_536 {
            return Err("metrics state too large");
        }
        self.matches(DATA, &file)?;
        let state: State = serde_json::from_slice(&bytes).map_err(|_| "invalid metrics state")?;
        if !state.valid() {
            return Err("invalid metrics state");
        }
        Ok(Some(state))
    }

    fn read_timing(&self, state: &State) -> Option<(u64, Option<u64>)> {
        let file = match self.open_file(TIMING, libc::O_RDONLY) {
            Ok(Some(file)) => file,
            Ok(None)
                if state.counters.checks == 0
                    && state.counters.skipped_unknown == 0
                    && state.counters.saved_ms == 0 =>
            {
                return Some((0, Some(0)))
            }
            _ => return None,
        };
        let mut bytes = Vec::new();
        (&file).take(65_537).read_to_end(&mut bytes).ok()?;
        if bytes.len() > 65_536 || self.matches(TIMING, &file).is_err() {
            return None;
        }
        let timing: Timing = serde_json::from_slice(&bytes).ok()?;
        if !matches!(timing.v, 1 | 2)
            || (timing.v == 1 && timing.work_ms.is_some())
            || timing.report != state.report
            || timing.checks != state.counters.checks
            || timing.baseline_ms > MAX_BASELINE_MS
            || state.counters.skipped_unknown != 0
            || state.counters.saved_ms > timing.baseline_ms
        {
            return None;
        }
        let work = timing.work_ms.filter(|&work| {
            work <= timing.baseline_ms
                && timing.baseline_ms - work >= state.counters.saved_ms
                && (state.counters.skipped != 0 || work == timing.baseline_ms)
        });
        Some((timing.baseline_ms, work))
    }

    pub fn timing(&self, state: &State) -> (Option<u64>, Option<u64>) {
        self.read_timing(state)
            .map_or((None, None), |(baseline, work)| (Some(baseline), work))
    }

    pub fn write_timing(
        &self,
        state: &State,
        baseline_ms: u64,
        work_ms: Option<u64>,
    ) -> Result<()> {
        let timing = Timing {
            v: 2,
            report: state.report.clone(),
            checks: state.counters.checks,
            baseline_ms,
            work_ms,
        };
        let bytes = serde_json::to_vec(&timing).map_err(|_| "cannot encode metrics timing")?;
        self.write_file(TIMING, &bytes)
    }

    pub fn write(&self, state: &State) -> Result<()> {
        let bytes = serde_json::to_vec(state).map_err(|_| "cannot encode metrics state")?;
        self.write_file(DATA, &bytes)
    }

    fn write_file(&self, name: &[u8], bytes: &[u8]) -> Result<()> {
        self.ensure()?;
        let temp = CString::new(format!(
            "metrics-job-{}-{}.tmp",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ))
        .map_err(|_| "invalid temporary name")?;
        // SAFETY: directory is open and temp is NUL-terminated; O_EXCL prevents replacement.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                temp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err("cannot create temporary metrics state");
        }
        // SAFETY: fd is a newly opened descriptor.
        let mut file = unsafe { File::from_raw_fd(fd) };
        let result = (|| {
            private_file(&file, false)?;
            file.write_all(bytes)
                .map_err(|_| "cannot write metrics state")?;
            file.sync_all().map_err(|_| "cannot sync metrics state")?;
            self.matches(temp.as_bytes_with_nul(), &file)?;
            if let Some(existing) = self.open_file(name, libc::O_RDONLY)? {
                self.matches(name, &existing)?;
            }
            // SAFETY: both names are NUL-terminated and relative to the pinned directory.
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    temp.as_ptr(),
                    self.directory.as_raw_fd(),
                    name.as_ptr().cast(),
                )
            } != 0
            {
                return Err("cannot replace metrics state");
            }
            self.directory
                .sync_all()
                .map_err(|_| "cannot sync metrics directory")?;
            Ok(())
        })();
        if result.is_err() {
            // SAFETY: temp is the name this call created in the pinned directory.
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), temp.as_ptr(), 0);
            }
        }
        result
    }
}

use std::os::unix::ffi::OsStringExt;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn update_waits_for_contended_job_state_lock() {
        const CHILD: &str = "STOOP_TEST_METRICS_LOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "metrics::job::tests::update_waits_for_contended_job_state_lock",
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
        let root = std::env::temp_dir().join(format!("stoop-job-lock-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        std::env::set_var("RUNNER_TEMP", &root);
        let directory = Directory::open(true).unwrap().unwrap();
        let held = directory.lock().unwrap();
        let (ready, entered) = mpsc::channel();
        let update = std::thread::spawn(move || {
            let directory = Directory::open(true).unwrap().unwrap();
            ready.send(()).unwrap();
            let _lock = directory.update_lock()?;
            let mut state = State::new(None)?;
            state.counters.checks = 1;
            state.seq = 1;
            directory.write(&state)
        });
        entered.recv().unwrap();
        // The old 100 ms limit discarded this update. Keep the lock longer than
        // that interval after the writer announces it is ready to acquire it.
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
        assert!(
            update.join().unwrap().is_ok(),
            "the contended update was lost"
        );
        let state = directory.read().unwrap().unwrap();
        assert_eq!(state.counters.checks, 1);
        assert_eq!(state.seq, 1);
        std::fs::remove_dir_all(root).unwrap();
    }
}

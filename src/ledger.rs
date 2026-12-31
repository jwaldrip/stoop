use crate::metrics::measure::Contribution;
use crate::run::Outcome;
#[cfg(unix)]
use crate::run::{self, Decision};
#[cfg(unix)]
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::Path;

#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
mod receipt;
#[cfg(unix)]
pub(crate) use receipt::{begin_command, capture_outcome, job_receipt};

#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Row {
    pub v: u8,
    pub decision: String,
    pub status: i32,
    pub key: String,
    pub record: bool,
    pub shadow: bool,
    pub full: bool,
    pub lookup_ms: u64,
    pub command_ms: u64,
    #[serde(default)]
    pub saved_ms: u64,
    // Earlier ledgers recorded only net savings, not the two command clocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub work_ms: Option<u64>,
    pub dropped: usize,
    pub reason: String,
    #[serde(default)]
    pub reason_code: String,
    #[serde(default)]
    pub origin: Option<crate::pass::Origin>,
    #[serde(default)]
    pub queued_instance: Option<String>,
    #[serde(default)]
    pub queue_failed: bool,
    #[serde(default)]
    pub contested: bool,
    #[serde(default)]
    pub would_exit_early: bool,
    pub dir: String,
    pub command: String,
}

#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct FlushRow {
    pub v: u8,
    pub kind: String,
    #[serde(flatten)]
    pub snapshot: crate::pass::FlushSnapshot,
}

/// Called by the relay control after each flush, including an incomplete one.
#[cfg(unix)]
#[allow(dead_code)]
pub(crate) fn append_relay_flush(snapshot: &crate::pass::FlushSnapshot) {
    let Some(dir) = directory() else { return };
    if !snapshot.valid() {
        eprintln!("stoop: ledger: invalid relay flush snapshot; continuing");
        return;
    }
    let row = FlushRow {
        v: 1,
        kind: "pass-flush".into(),
        snapshot: snapshot.clone(),
    };
    if let Err(error) = unix::append_flush(&dir, &row) {
        eprintln!(
            "stoop: ledger: {}; continuing",
            crate::safe_workflow(&error.to_string())
        );
    }
}

/// One command whose pass the path guard kept out of a relay, with counts only: see `guard_diag`.
#[cfg(unix)]
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct GuardRow {
    pub v: u8,
    pub kind: String,
    pub scope: String,
    /// `Counts::render` text. A reader takes it back with `Counts::parse`, which refuses any word
    /// that is not on the fixed lists.
    pub counts: String,
}

#[cfg(unix)]
pub(crate) const GUARD_ROW_KIND: &str = "guard-refusal";

/// Records that a command's pass was refused by the path guard, for the job summary.
#[cfg(unix)]
pub(crate) fn append_guard_refusal(counts: &crate::guard_diag::Counts) {
    let Some(dir) = directory() else { return };
    if counts.is_empty() {
        return;
    }
    let row = GuardRow {
        v: 1,
        kind: GUARD_ROW_KIND.into(),
        scope: crate::safe_workflow(&run::env_str("STOOP_SCOPE").unwrap_or_default()),
        counts: counts.render(),
    };
    if let Err(error) = unix::append_row(&dir, &row) {
        eprintln!(
            "stoop: ledger: {}; continuing",
            crate::safe_workflow(&error.to_string())
        );
    }
}

#[cfg(unix)]
pub(crate) fn directory() -> Option<PathBuf> {
    if !run::env_switch("GITHUB_ACTIONS", true)
        && crate::hosted::provider().is_none()
        && !run::env_switch("CI", false)
    {
        return None;
    }
    // A signed-in run's directory serves many runs, so it keeps no job ledger.
    crate::hosted::job_temp()
        .filter(|temp| Some(temp.as_path()) != crate::hosted::signed_in())
        .map(|temp| temp.join("stoop"))
}

#[cfg(unix)]
pub(crate) fn reason_code(code: &str) -> &'static str {
    match code {
        "no-proof" => "no-proof",
        "input" => "input",
        "environment" => "environment",
        "expired" => "expired",
        "output" => "output",
        "probe" => "probe",
        "options" => "options",
        "forced" => "forced",
        "restore" => "restore",
        "pass-contested" => "pass-contested",
        "peer" => "peer",
        "pass-store-unavailable" => "pass-store-unavailable",
        "other" => "other",
        _ => "unknown",
    }
}

#[cfg(unix)]
fn decision_text(decision: Decision) -> &'static str {
    match decision {
        Decision::Skipped => "skipped",
        Decision::WouldSkip => "would-skip",
        Decision::WouldSkipFailed => "would-skip-failed",
        Decision::Ran => "ran",
        Decision::Recorded => "recorded",
        Decision::Unrecorded => "unrecorded",
        Decision::Failed => "failed",
        Decision::Untraced => "untraced",
        Decision::Plain => "plain",
        Decision::ExitedEarly => "exited-early",
        Decision::Off => "off",
    }
}

#[cfg(unix)]
pub(crate) fn append(
    outcome: &Outcome,
    argv: &[OsString],
    root: &Path,
    cwd: &Path,
    started: std::time::Instant,
    contribution: Option<&Contribution>,
) {
    capture_outcome(outcome);
    let Some(dir) = directory() else {
        return;
    };
    let Some(row) = row_for(outcome, argv, root, cwd, started, contribution) else {
        return;
    };
    if let Err(error) = unix::append_row(&dir, &row) {
        eprintln!(
            "stoop: ledger: {}; continuing",
            crate::safe_workflow(&error.to_string())
        );
    }
}

#[cfg(windows)]
pub(crate) fn append(
    _outcome: &Outcome,
    _argv: &[OsString],
    _root: &Path,
    _cwd: &Path,
    _started: std::time::Instant,
    _contribution: Option<&Contribution>,
) {
}

#[cfg(unix)]
pub(crate) fn with_reader<T>(read: impl FnOnce(std::fs::File) -> T) -> std::io::Result<Option<T>> {
    let Some(dir) = directory() else {
        return Ok(None);
    };
    unix::with_reader(&dir, read)
}

#[cfg(unix)]
pub(crate) fn open_summary_file(path: &Path) -> std::io::Result<std::fs::File> {
    unix::open_summary_file(path)
}

#[cfg(unix)]
fn row_for(
    outcome: &Outcome,
    argv: &[OsString],
    root: &Path,
    cwd: &Path,
    started: std::time::Instant,
    contribution: Option<&Contribution>,
) -> Option<Row> {
    let decision = outcome.report.decision?;
    let relative = crate::pathutil::cwd_key(root, cwd);
    Some(Row {
        v: 1,
        decision: decision_text(decision).to_owned(),
        status: outcome.status,
        key: outcome.key.clone(),
        record: outcome.report.record,
        shadow: outcome.report.shadow,
        full: outcome.report.full,
        lookup_ms: outcome.report.lookup_ms,
        command_ms: outcome.report.command_ms,
        saved_ms: contribution.map_or(0, |c| c.counters.saved_ms),
        started_at: std::time::SystemTime::now()
            .checked_sub(started.elapsed())
            .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs()),
        full_ms: contribution.and_then(|c| c.baseline_ms),
        work_ms: contribution.and_then(|c| c.work_ms),
        dropped: outcome.report.dropped,
        reason: outcome.report.reason.chars().take(200).collect(),
        reason_code: reason_code(outcome.report.reason_code).to_owned(),
        origin: outcome.report.origin.clone(),
        queued_instance: outcome.report.queued_instance.clone(),
        queue_failed: outcome.report.queue_failed,
        contested: outcome.report.contested,
        would_exit_early: false,
        dir: if relative.is_empty() {
            ".".into()
        } else {
            relative
        },
        command: argv
            .iter()
            .map(|word| word.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(200)
            .collect(),
    })
}

#[cfg(unix)]
mod unix {
    use serde::Serialize;
    use std::ffi::{CStr, CString};
    use std::fs::{File, OpenOptions, Permissions};
    use std::io::{self, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    const LOCK: &CStr = c"ledger-v1.lock";
    const LEDGER: &CStr = c"ledger-v1.jsonl";
    const STOOP: &CStr = c"stoop";

    #[cfg(test)]
    type BeforeOpenHook = Box<dyn FnOnce()>;

    #[cfg(test)]
    thread_local! {
        static BEFORE_OPEN: std::cell::RefCell<Option<BeforeOpenHook>> =
            const { std::cell::RefCell::new(None) };
    }

    fn refused() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe ledger file or directory",
        )
    }

    fn open_directory(path: &Path) -> io::Result<File> {
        // Strip syntactic trailing separators and dot components before O_NOFOLLOW.
        let path: PathBuf = path.components().collect();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
    }

    fn open_at(parent: &File, name: &CStr, flags: i32) -> io::Result<File> {
        // SAFETY: parent is open, name is NUL-terminated, and openat returns a new descriptor.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the successful openat returned a newly owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn stat_at(parent: &File, name: &CStr) -> io::Result<libc::stat> {
        // SAFETY: stat is initialized before use, and both arguments remain valid for fstatat.
        let mut stat = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                &mut stat,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(stat)
    }

    fn validate_entry(stat: &libc::stat) -> io::Result<()> {
        // A hard link could otherwise redirect an append outside this directory.
        if stat.st_mode & libc::S_IFMT != libc::S_IFREG
            || stat.st_uid != unsafe { libc::geteuid() }
            || stat.st_nlink != 1
        {
            return Err(refused());
        }
        Ok(())
    }

    // dev_t and ino_t have different widths on Linux and macOS.
    #[allow(clippy::unnecessary_cast)]
    fn same_identity(metadata: &std::fs::Metadata, stat: &libc::stat) -> bool {
        metadata.dev() == stat.st_dev as u64 && metadata.ino() == stat.st_ino as u64
    }

    fn ensure_link(parent: &File, name: &CStr, file: &File) -> io::Result<()> {
        let stat = stat_at(parent, name)?;
        validate_entry(&stat)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
            || !same_identity(&metadata, &stat)
        {
            return Err(refused());
        }
        Ok(())
    }

    fn private_file(parent: &File, name: &CStr, flags: i32, create: bool) -> io::Result<File> {
        // O_EXCL separates creation from opening an existing object. A competing creator may win.
        for _ in 0..4 {
            let before = match stat_at(parent, name) {
                Ok(stat) => {
                    validate_entry(&stat)?;
                    Some(stat)
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound && create => None,
                Err(error) => return Err(error),
            };
            let create_flags = if before.is_none() {
                libc::O_CREAT | libc::O_EXCL
            } else {
                0
            };
            #[cfg(test)]
            BEFORE_OPEN.with(|hook| {
                let hook = hook.borrow_mut().take();
                if let Some(hook) = hook {
                    hook();
                }
            });
            let file = match open_at(parent, name, flags | create_flags) {
                Ok(file) => file,
                Err(error) if before.is_none() && error.kind() == io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.nlink() != 1
            {
                return Err(refused());
            }
            if before
                .as_ref()
                .is_some_and(|before| !same_identity(&metadata, before))
            {
                return Err(refused());
            }
            ensure_link(parent, name, &file)?;
            if metadata.mode() & 0o7777 != 0o600 {
                file.set_permissions(Permissions::from_mode(0o600))?;
            }
            return Ok(file);
        }
        Err(io::Error::other("ledger file changed while opening"))
    }

    fn private_directory(dir: &Path, create: bool) -> io::Result<File> {
        let parent = dir.parent().ok_or_else(refused)?;
        let temp = open_directory(parent)?;
        // SAFETY: temp is an open directory and STOOP is NUL-terminated.
        if create && unsafe { libc::mkdirat(temp.as_raw_fd(), STOOP.as_ptr(), 0o700) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::AlreadyExists {
                return Err(error);
            }
        }
        let directory = open_at(&temp, STOOP, libc::O_RDONLY | libc::O_DIRECTORY)?;
        let metadata = directory.metadata()?;
        if !metadata.is_dir() || metadata.uid() != unsafe { libc::geteuid() } {
            return Err(refused());
        }
        if metadata.mode() & 0o7777 != 0o700 {
            directory.set_permissions(Permissions::from_mode(0o700))?;
        }
        Ok(directory)
    }

    fn locked(dir: &Path, create_dir: bool) -> io::Result<(File, File)> {
        let directory = private_directory(dir, create_dir)?;
        let lock = private_file(&directory, LOCK, libc::O_RDWR, true)?;
        lock.lock()?;
        // A replaced lock inode is not the shared lock, even if it was safe when opened.
        ensure_link(&directory, LOCK, &lock)?;
        Ok((directory, lock))
    }

    fn try_locked(dir: &Path, create_dir: bool) -> io::Result<(File, File)> {
        let directory = private_directory(dir, create_dir)?;
        let lock = private_file(&directory, LOCK, libc::O_RDWR, true)?;
        lock.try_lock().map_err(io::Error::from)?;
        ensure_link(&directory, LOCK, &lock)?;
        Ok((directory, lock))
    }

    pub(super) fn append_row<T: Serialize>(dir: &Path, row: &T) -> io::Result<()> {
        append_locked(locked(dir, true)?, LEDGER, row)
    }

    // A busy advisory ledger must not consume the post step's remaining deadline.
    pub(super) fn append_flush<T: Serialize>(dir: &Path, row: &T) -> io::Result<()> {
        append_locked(try_locked(dir, true)?, LEDGER, row)
    }

    pub(super) fn append_receipt<T: Serialize>(dir: &Path, name: &CStr, row: &T) -> io::Result<()> {
        append_locked(locked(dir, true)?, name, row)
    }

    fn append_locked<T: Serialize>(
        (directory, lock): (File, File),
        name: &CStr,
        row: &T,
    ) -> io::Result<()> {
        let mut file = private_file(&directory, name, libc::O_WRONLY | libc::O_APPEND, true)?;
        ensure_link(&directory, LOCK, &lock)?;
        let mut line = serde_json::to_vec(row).map_err(io::Error::other)?;
        line.push(b'\n');
        file.write_all(&line)
    }

    pub(super) fn read_receipts<T>(
        dir: &Path,
        name: &CStr,
        read: impl FnOnce(File) -> T,
    ) -> io::Result<Option<T>> {
        let (directory, lock) = match try_locked(dir, false) {
            Ok(pair) => pair,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let file = match private_file(&directory, name, libc::O_RDONLY, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        ensure_link(&directory, LOCK, &lock)?;
        let result = read(file);
        ensure_link(&directory, LOCK, &lock)?;
        Ok(Some(result))
    }

    pub(super) fn with_reader<T>(
        dir: &Path,
        read: impl FnOnce(File) -> T,
    ) -> io::Result<Option<T>> {
        let (directory, lock) = match locked(dir, false) {
            Ok(pair) => pair,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let file = match private_file(&directory, LEDGER, libc::O_RDONLY, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        ensure_link(&directory, LOCK, &lock)?;
        // Rows are advisory and only as trusted as the other processes in this same job.
        let result = read(file);
        ensure_link(&directory, LOCK, &lock)?;
        Ok(Some(result))
    }

    pub(super) fn open_summary_file(path: &Path) -> io::Result<File> {
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path.file_name().ok_or_else(refused)?;
        let name = CString::new(name.as_bytes()).map_err(|_| refused())?;
        let directory = open_directory(parent)?;
        private_file(&directory, &name, libc::O_WRONLY | libc::O_APPEND, true)
    }

    #[cfg(test)]
    mod tests {
        use super::{
            ensure_link, open_at, open_directory, private_file, stat_at, BEFORE_OPEN, LEDGER, LOCK,
        };
        use std::ffi::CString;
        use std::fs;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{symlink, FileTypeExt, MetadataExt, PermissionsExt};
        use std::path::{Path, PathBuf};
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::{Duration, Instant};

        static NEXT: AtomicU64 = AtomicU64::new(0);

        struct Fixture(PathBuf);

        impl Fixture {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "stoop-ledger-unix-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir(&path).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                Self(path)
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        #[test]
        fn receipt_read_does_not_wait_for_ledger_lock() {
            let fixture = Fixture::new();
            let dir = fixture.0.join("stoop");
            let (_directory, _lock) = super::locked(&dir, true).unwrap();
            assert!(super::append_flush(&dir, &1).is_err());
            assert!(super::read_receipts(&dir, c"receipt-test", |_| ()).is_err());
        }

        #[test]
        fn open_at_fifo_is_nonblocking() {
            const CHILD: &str = "STOOP_LEDGER_FIFO_TEST_CHILD";
            if let Some(path) = std::env::var_os(CHILD) {
                let directory = open_directory(Path::new(&path)).unwrap();
                let file = open_at(&directory, c"pipe", libc::O_RDONLY).unwrap();
                assert!(file.metadata().unwrap().file_type().is_fifo());
                return;
            }
            let fixture = Fixture::new();
            let path = CString::new(fixture.0.join("pipe").as_os_str().as_bytes()).unwrap();
            // SAFETY: path is NUL-terminated and names a new FIFO in the fixture.
            assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ledger::unix::tests::open_at_fifo_is_nonblocking",
                    "--nocapture",
                ])
                .env(CHILD, &fixture.0)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if child.try_wait().unwrap().is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("open_at blocked on a FIFO without a writer");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        }

        #[test]
        fn stat_at_observes_the_symlink_not_its_target() {
            let fixture = Fixture::new();
            fs::write(fixture.0.join("target"), b"target").unwrap();
            symlink("target", fixture.0.join("link")).unwrap();
            let directory = open_directory(&fixture.0).unwrap();
            let stat = stat_at(&directory, c"link").unwrap();
            assert_eq!(stat.st_mode & libc::S_IFMT, libc::S_IFLNK);
        }

        #[test]
        fn ensure_link_rejects_a_replaced_lock_inode() {
            let fixture = Fixture::new();
            let directory = open_directory(&fixture.0).unwrap();
            let old = private_file(&directory, LOCK, libc::O_RDWR, true).unwrap();
            fs::rename(fixture.0.join("ledger-v1.lock"), fixture.0.join("old-lock")).unwrap();
            fs::write(fixture.0.join("ledger-v1.lock"), b"replacement").unwrap();
            let replacement = fs::metadata(fixture.0.join("ledger-v1.lock")).unwrap();
            assert_ne!(old.metadata().unwrap().ino(), replacement.ino());
            assert_eq!(
                ensure_link(&directory, LOCK, &old).unwrap_err().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }

        #[test]
        fn private_file_rejects_replacement_between_stat_and_open() {
            let fixture = Fixture::new();
            let directory = open_directory(&fixture.0).unwrap();
            let ledger = fixture.0.join("ledger-v1.jsonl");
            let old = fixture.0.join("old-ledger");
            fs::write(&ledger, b"original").unwrap();
            let replacement_path = ledger.clone();
            let old_path = old.clone();
            BEFORE_OPEN.with(|hook| {
                *hook.borrow_mut() = Some(Box::new(move || {
                    fs::rename(&replacement_path, &old_path).unwrap();
                    fs::write(&replacement_path, b"replacement").unwrap();
                }));
            });
            assert_eq!(
                private_file(&directory, LEDGER, libc::O_RDONLY, false)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::PermissionDenied
            );
            assert_eq!(fs::read_to_string(&old).unwrap(), "original");
            assert_eq!(fs::read_to_string(&ledger).unwrap(), "replacement");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::run::{How, Report};

    #[test]
    fn forced_and_restore_reason_codes_are_preserved() {
        assert_eq!(reason_code("forced"), "forced");
        assert_eq!(reason_code("restore"), "restore");
        assert_eq!(reason_code("not-a-known-reason"), "unknown");
    }

    #[test]
    fn every_outcome_decision_becomes_one_bounded_row() {
        let variants = [
            (Decision::Skipped, "skipped"),
            (Decision::WouldSkip, "would-skip"),
            (Decision::WouldSkipFailed, "would-skip-failed"),
            (Decision::Ran, "ran"),
            (Decision::Recorded, "recorded"),
            (Decision::Unrecorded, "unrecorded"),
            (Decision::Failed, "failed"),
            (Decision::Untraced, "untraced"),
            (Decision::Plain, "plain"),
            (Decision::ExitedEarly, "exited-early"),
            (Decision::Off, "off"),
        ];
        for (decision, expected) in variants {
            let outcome = Outcome {
                status: 7,
                key: "key".into(),
                how: How::Untraced,
                measure: Default::default(),
                report: Report {
                    decision: Some(decision),
                    record: true,
                    shadow: true,
                    full: false,
                    lookup_ms: 41,
                    command_ms: 5230,
                    dropped: 2,
                    reason: "x".repeat(201),
                    reason_code: "input",
                    ..Report::default()
                },
            };
            let argv = vec![OsString::from(format!("hello\n{}", "á".repeat(201)))];
            let row = row_for(
                &outcome,
                &argv,
                Path::new("/work"),
                Path::new("/work/sub"),
                std::time::Instant::now(),
                None,
            )
            .unwrap();
            assert_eq!(row.decision, expected);
            assert_eq!(row.command.chars().count(), 200);
            assert_eq!(row.reason.chars().count(), 200);
            assert_eq!(row.dir, "sub");
            assert!(!serde_json::to_string(&row).unwrap().contains('\n'));
        }
        let outcome = Outcome {
            status: 2,
            key: String::new(),
            how: How::Untraced,
            measure: Default::default(),
            report: Report::default(),
        };
        let dir = Path::new(".");
        assert!(row_for(&outcome, &[], dir, dir, std::time::Instant::now(), None).is_none());
    }

    #[test]
    fn skipped_rows_use_net_saved_time_and_unknown_durations_are_zero() {
        use crate::metrics::measure::Measure;

        let mut outcome = Outcome {
            status: 0,
            key: "key".into(),
            how: How::Skipped {
                proof: "proof".into(),
                restored: None,
            },
            measure: Measure::Skip {
                duration_ms: Some(60_000),
                age_s: 0,
                inputs: 0,
            },
            report: Report {
                decision: Some(Decision::Skipped),
                ..Report::default()
            },
        };
        let dir = Path::new(".");
        let started = std::time::Instant::now();
        let timing = outcome.measure.timed_contribution(200);
        let row = row_for(&outcome, &[], dir, dir, started, timing.as_ref()).unwrap();
        assert_eq!(row.saved_ms, 59_800);
        assert_eq!((row.full_ms, row.work_ms), (Some(60_000), Some(0)));
        outcome.measure = Measure::Skip {
            duration_ms: None,
            age_s: 0,
            inputs: 0,
        };
        let timing = outcome.measure.timed_contribution(200);
        let row = row_for(&outcome, &[], dir, dir, started, timing.as_ref()).unwrap();
        assert_eq!(row.saved_ms, 0);
        assert_eq!((row.full_ms, row.work_ms), (None, None));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::append;
    use crate::run::{Decision, How, Outcome, Report};
    use std::ffi::OsString;
    use std::path::Path;

    #[test]
    fn append_is_silent_noop() {
        const CHILD: &str = "STOOP_LEDGER_NOOP_TEST_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let outcome = Outcome {
                status: 0,
                key: "key".into(),
                how: How::Untraced,
                measure: Default::default(),
                report: Report {
                    decision: Some(Decision::Ran),
                    ..Report::default()
                },
            };
            append(
                &outcome,
                &[OsString::from("command")],
                Path::new("."),
                Path::new("."),
                std::time::Instant::now(),
                None,
            );
            let temp = std::env::var_os("RUNNER_TEMP").unwrap();
            assert!(!Path::new(&temp).join("stoop").exists());
            return;
        }
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp =
            std::env::temp_dir().join(format!("stoop-ledger-noop-{}-{unique}", std::process::id()));
        std::fs::create_dir(&temp).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ledger::windows_tests::append_is_silent_noop",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("GITHUB_ACTIONS", "true")
            .env("RUNNER_TEMP", &temp)
            .output()
            .unwrap();
        let created = temp.join("stoop").exists();
        std::fs::remove_dir_all(&temp).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("running 1 test"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("stoop: ledger:"));
        assert!(!created);
    }
}

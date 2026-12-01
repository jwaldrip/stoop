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
    pub dropped: usize,
    pub reason: String,
    #[serde(default)]
    pub reason_code: String,
    pub dir: String,
    pub command: String,
}

#[cfg(unix)]
pub(crate) fn directory() -> Option<PathBuf> {
    if !run::env_switch("GITHUB_ACTIONS", true) {
        return None;
    }
    std::env::var_os("RUNNER_TEMP")
        .filter(|value| !value.is_empty())
        .map(|temp| PathBuf::from(temp).join("stoop"))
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
        Decision::Off => "off",
    }
}

#[cfg(unix)]
pub(crate) fn append(outcome: &Outcome, argv: &[OsString], root: &Path, cwd: &Path) {
    let Some(dir) = directory() else {
        return;
    };
    let Some(row) = row_for(outcome, argv, root, cwd) else {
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
pub(crate) fn append(_outcome: &Outcome, _argv: &[OsString], _root: &Path, _cwd: &Path) {}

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
fn row_for(outcome: &Outcome, argv: &[OsString], root: &Path, cwd: &Path) -> Option<Row> {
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
        dropped: outcome.report.dropped,
        reason: outcome.report.reason.chars().take(200).collect(),
        reason_code: reason_code(outcome.report.reason_code).to_owned(),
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
    use super::Row;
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

    pub(super) fn append_row(dir: &Path, row: &Row) -> io::Result<()> {
        let (directory, lock) = locked(dir, true)?;
        let mut file = private_file(&directory, LEDGER, libc::O_WRONLY | libc::O_APPEND, true)?;
        ensure_link(&directory, LOCK, &lock)?;
        let mut line = serde_json::to_vec(row).map_err(io::Error::other)?;
        line.push(b'\n');
        file.write_all(&line)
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
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::run::{How, Report};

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
            (Decision::Off, "off"),
        ];
        for (decision, expected) in variants {
            let outcome = Outcome {
                status: 7,
                key: "key".into(),
                how: How::Untraced,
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
                },
            };
            let argv = vec![OsString::from(format!("hello\n{}", "á".repeat(201)))];
            let row = row_for(&outcome, &argv, Path::new("/work"), Path::new("/work/sub")).unwrap();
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
            report: Report::default(),
        };
        assert!(row_for(&outcome, &[], Path::new("."), Path::new(".")).is_none());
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

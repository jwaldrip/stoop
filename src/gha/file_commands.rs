use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub(crate) const FILE_COMMANDS: [&str; 5] = [
    "GITHUB_OUTPUT",
    "GITHUB_ENV",
    "GITHUB_PATH",
    "GITHUB_STATE",
    "GITHUB_STEP_SUMMARY",
];

/// A newly available channel can turn a no-op into a runner side effect. Separate those
/// capabilities without treating the per-step destination paths as command inputs.
pub(crate) fn channels() -> u8 {
    FILE_COMMANDS.iter().enumerate().fold(0, |bits, (i, name)| {
        if std::env::var_os(name).is_some_and(|v| !v.is_empty()) {
            bits | (1 << i)
        } else {
            bits
        }
    })
}

const MAX_FILE_SIZE: u64 = 16 * 1024 * 1024;
const WROTE: &str = "it wrote a GitHub Actions file command";

#[derive(PartialEq, Eq)]
struct FileContents {
    len: u64,
    hash: blake3::Hash,
}

struct Entry {
    name: &'static str,
    path: PathBuf,
    before: Result<Option<FileContents>, String>,
}

pub struct Snapshot {
    entries: Vec<Entry>,
}

impl Snapshot {
    pub fn capture() -> Self {
        Self::from_paths(
            FILE_COMMANDS
                .into_iter()
                .map(|name| (name, std::env::var_os(name).map(PathBuf::from))),
        )
    }

    fn from_paths(paths: impl IntoIterator<Item = (&'static str, Option<PathBuf>)>) -> Self {
        let entries = paths
            .into_iter()
            .filter_map(|(name, path)| {
                let path = path?;
                let before = file_contents(&path);
                Some(Entry { name, path, before })
            })
            .collect();
        Self { entries }
    }

    pub fn changed(&self) -> Vec<String> {
        #[cfg(feature = "fault-injection")]
        if std::env::var_os("STOOP_TEST_NO_FILE_COMMAND_CHECK").is_some() {
            return Vec::new();
        }
        let mut findings = Vec::new();
        let mut wrote = false;
        for entry in &self.entries {
            let before = match &entry.before {
                Ok(before) => before,
                Err(why) => {
                    findings.push(format!(
                        "cannot verify GitHub Actions file command {}: {why}",
                        entry.name
                    ));
                    continue;
                }
            };
            match file_contents(&entry.path) {
                Ok(after) => wrote |= *before != after,
                Err(why) => findings.push(format!(
                    "cannot verify GitHub Actions file command {}: {why}",
                    entry.name
                )),
            }
        }
        if wrote {
            findings.push(WROTE.to_owned());
        }
        findings
    }
}

fn file_contents(path: &Path) -> Result<Option<FileContents>, String> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    if !metadata.is_file() {
        return Err("not a regular file".into());
    }
    if metadata.len() > MAX_FILE_SIZE {
        return Err("file exceeds 16 MiB".into());
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("not a regular file".into());
    }
    if metadata.len() > MAX_FILE_SIZE {
        return Err("file exceeds 16 MiB".into());
    }

    let mut file = file.take(MAX_FILE_SIZE + 1);
    let mut hasher = blake3::Hasher::new();
    let mut len = 0;
    let mut buffer = [0; 8192];
    loop {
        let count = file.read(&mut buffer).map_err(|error| error.to_string())?;
        if count == 0 {
            break;
        }
        len += count as u64;
        if len > MAX_FILE_SIZE {
            return Err("file exceeds 16 MiB".into());
        }
        hasher.update(&buffer[..count]);
    }
    Ok(Some(FileContents {
        len,
        hash: hasher.finalize(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-file-commands-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn file(&self) -> PathBuf {
            self.0.join("command")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn snapshot(path: PathBuf) -> Snapshot {
        Snapshot::from_paths([("GITHUB_OUTPUT", Some(path))])
    }

    #[test]
    fn unchanged_file_has_no_finding() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"key=value\n").unwrap();
        let snapshot = snapshot(path);
        assert!(snapshot.changed().is_empty());
    }

    #[test]
    fn appended_byte_is_a_write() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"key=value\n").unwrap();
        let snapshot = snapshot(path.clone());
        File::options()
            .append(true)
            .open(path)
            .unwrap()
            .write_all(b"x")
            .unwrap();
        assert_eq!(snapshot.changed(), [WROTE]);
    }

    #[test]
    fn absent_then_created_is_a_write() {
        let dir = TempDir::new();
        let path = dir.file();
        let snapshot = snapshot(path.clone());
        fs::write(path, b"").unwrap();
        assert_eq!(snapshot.changed(), [WROTE]);
    }

    #[test]
    fn present_then_deleted_is_a_write() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"").unwrap();
        let snapshot = snapshot(path.clone());
        fs::remove_file(path).unwrap();
        assert_eq!(snapshot.changed(), [WROTE]);
    }

    #[test]
    fn oversized_file_is_unverifiable() {
        let dir = TempDir::new();
        let path = dir.file();
        File::create(&path)
            .unwrap()
            .set_len(MAX_FILE_SIZE + 1)
            .unwrap();
        let snapshot = Snapshot::from_paths([("GITHUB_ENV", Some(path))]);
        assert_eq!(
            snapshot.changed(),
            ["cannot verify GitHub Actions file command GITHUB_ENV: file exceeds 16 MiB"]
        );
    }

    #[test]
    fn unset_variable_is_ignored() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"before").unwrap();
        let snapshot = Snapshot::from_paths([("GITHUB_OUTPUT", None)]);
        fs::write(path, b"after").unwrap();
        assert!(snapshot.changed().is_empty());
    }

    #[test]
    fn aliases_produce_one_write_finding() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"before").unwrap();
        let snapshot = Snapshot::from_paths([
            ("GITHUB_OUTPUT", Some(path.clone())),
            ("GITHUB_ENV", Some(path.clone())),
        ]);
        fs::write(path, b"after").unwrap();
        assert_eq!(snapshot.changed(), [WROTE]);
    }

    #[test]
    fn same_length_changed_contents_are_a_write() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"before").unwrap();
        let snapshot = snapshot(path.clone());
        fs::write(path, b"after!").unwrap();
        assert_eq!(snapshot.changed(), [WROTE]);
    }

    #[test]
    fn file_growing_past_limit_is_unverifiable() {
        let dir = TempDir::new();
        let path = dir.file();
        fs::write(&path, b"before").unwrap();
        let snapshot = snapshot(path.clone());
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(MAX_FILE_SIZE + 1)
            .unwrap();
        assert_eq!(
            snapshot.changed(),
            ["cannot verify GitHub Actions file command GITHUB_OUTPUT: file exceeds 16 MiB"]
        );
    }

    #[test]
    fn non_file_is_unverifiable_before_capture() {
        let dir = TempDir::new();
        let snapshot = snapshot(dir.0.clone());
        assert_eq!(
            snapshot.changed(),
            ["cannot verify GitHub Actions file command GITHUB_OUTPUT: not a regular file"]
        );
    }

    #[test]
    fn non_file_is_unverifiable_after_capture() {
        let dir = TempDir::new();
        let path = dir.file();
        let snapshot = snapshot(path.clone());
        fs::create_dir(path).unwrap();
        assert_eq!(
            snapshot.changed(),
            ["cannot verify GitHub Actions file command GITHUB_OUTPUT: not a regular file"]
        );
    }

    #[test]
    fn exact_limit_is_verifiable() {
        let dir = TempDir::new();
        let path = dir.file();
        File::create(&path).unwrap().set_len(MAX_FILE_SIZE).unwrap();
        let snapshot = snapshot(path);
        assert!(snapshot.changed().is_empty());
    }

    #[test]
    fn file_command_fault_switch_is_feature_gated() {
        const CHILD: &str = "STOOP_FILE_COMMAND_FAULT_TEST_CHILD";
        const FAULT: &str = "STOOP_TEST_NO_FILE_COMMAND_CHECK";
        if std::env::var_os(CHILD).is_some() {
            let dir = TempDir::new();
            let path = dir.file();
            fs::write(&path, b"before").unwrap();
            let snapshot = snapshot(path.clone());
            fs::write(path, b"after").unwrap();
            let findings = snapshot.changed();
            if cfg!(feature = "fault-injection") && std::env::var_os(FAULT).is_some() {
                assert!(findings.is_empty(), "{findings:?}");
            } else {
                assert_eq!(findings, [WROTE]);
            }
            return;
        }

        for enabled in [false, true] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "gha::file_commands::tests::file_command_fault_switch_is_feature_gated",
                    "--nocapture",
                ])
                .env(CHILD, "1");
            if enabled {
                command.env(FAULT, "1");
            } else {
                command.env_remove(FAULT);
            }
            let output = command.output().unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "fault={enabled}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}

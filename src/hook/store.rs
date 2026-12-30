//! Durable templates identify shell-erased hooks; they never confer a proof hit.

use crate::sys::{create_store_dir_all, Private};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_RECORDS: usize = 128;
const MAX_RECORD_BYTES: usize = 8192;
const MAX_FILE_BYTES: u64 = 1024 * 1024;
static NEXT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Record {
    pub key: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub scope: Option<String>,
    pub label: Option<String>,
    pub created: u64,
}

#[derive(Default, Deserialize, Serialize)]
struct Catalog {
    version: u8,
    records: Vec<Record>,
}

fn path(store: &Path) -> PathBuf {
    store.join("hooks-v1.json")
}

/// What a damaged catalog means for this run.
pub(crate) enum Damage {
    /// Missing, corrupt or oversized: safe to replace with a fresh catalog.
    Replace(String),
    /// A catalog written by another stoop version, or one we cannot read: never overwritten.
    Keep(String),
}

fn read_catalog(store: &Path) -> Result<Catalog, Damage> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path(store)) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Catalog {
                version: 1,
                records: Vec::new(),
            });
        }
        Err(error) => return Err(Damage::Keep(format!("cannot read it ({error})"))),
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(Damage::Keep("it is not a regular file".into()));
    }
    let mut bytes = Vec::new();
    if let Err(error) = file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes) {
        return Err(Damage::Keep(format!("cannot read it ({error})")));
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(Damage::Replace("it is larger than the size limit".into()));
    }
    let catalog: Catalog = match serde_json::from_slice(&bytes) {
        Ok(catalog) => catalog,
        Err(error) => return Err(Damage::Replace(format!("it is not valid ({error})"))),
    };
    if catalog.version != 1 {
        return Err(Damage::Keep(format!(
            "it was written by another stoop version (catalog version {})",
            catalog.version
        )));
    }
    if catalog.records.len() > MAX_RECORDS {
        return Err(Damage::Replace(
            "it holds more records than the limit".into(),
        ));
    }
    Ok(catalog)
}

fn lock(store: &Path) -> io::Result<File> {
    create_store_dir_all(store, store)?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .private()
        .open(store.join(".gitignore"))
    {
        Ok(mut file) => file.write_all(b"*\n")?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .private()
        .open(store.join("hooks-v1.lock"))?;
    file.lock()?;
    Ok(file)
}

fn write_catalog(store: &Path, catalog: &Catalog) -> io::Result<()> {
    let bytes = serde_json::to_vec(catalog).map_err(io::Error::other)?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "hook records exceed size limit",
        ));
    }
    write_bytes(store, &bytes)
}

fn write_bytes(store: &Path, bytes: &[u8]) -> io::Result<()> {
    let temp = store.join(format!(
        ".hooks-{}-{}.tmp",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .private()
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path(store))
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn current(record: &Record, now: u64, max_age: u64) -> bool {
    max_age == 0 || now.saturating_sub(record.created) <= max_age
}

/// Read the records that can be used. Damage yields no records plus one warning, so a
/// broken catalog costs at most the hook recognition it would have provided.
pub(crate) fn records(store: &Path, now: u64, max_age: u64) -> Result<Vec<Record>, String> {
    match read_catalog(store) {
        Ok(catalog) => Ok(catalog
            .records
            .into_iter()
            .filter(|record| current(record, now, max_age))
            .collect()),
        Err(Damage::Replace(why) | Damage::Keep(why)) => Err(format!(
            "stoop: hook records are unavailable ({}); running the command as typed",
            super::safe(&why)
        )),
    }
}

/// Save one template before the command runs, whatever its outcome. A new template supersedes
/// older records for the same original argv, cwd, scope and label. Other templates expire by
/// their own age on read. Any failure warns and runs the full form without recording it.
pub(crate) fn record(store: &Path, record: Record) -> Result<(), String> {
    if record.argv.len() > 128
        || serde_json::to_vec(&record)
            .map(|bytes| bytes.len() > MAX_RECORD_BYTES)
            .unwrap_or(true)
    {
        return Err(
            "stoop: hook template is too large to record; running the full command without recording it"
                .into(),
        );
    }
    let _lock = lock(store).map_err(|error| {
        format!(
            "stoop: cannot lock hook records ({error}); running the full command without recording it"
        )
    })?;
    let mut repaired = None;
    let mut catalog = match read_catalog(store) {
        Ok(catalog) => catalog,
        Err(Damage::Replace(replaced)) => {
            repaired = Some(format!(
                "stoop: hook records were replaced because {}; running the full command",
                super::safe(&replaced)
            ));
            Catalog {
                version: 1,
                records: Vec::new(),
            }
        }
        Err(Damage::Keep(kept)) => {
            return Err(format!(
                "stoop: hook records are kept as they are ({}); running the full command without recording it",
                super::safe(&kept)
            ));
        }
    };
    catalog.records.retain(|old| {
        old.key != record.key
            && (old.argv != record.argv
                || old.cwd != record.cwd
                || old.scope != record.scope
                || old.label != record.label)
    });
    catalog.records.push(record);
    while catalog.records.len() > MAX_RECORDS {
        catalog.records.remove(0);
    }
    loop {
        let bytes = serde_json::to_vec(&catalog).map_err(|error| {
            format!(
                "stoop: cannot save hook records ({error}); running the full command without recording it"
            )
        })?;
        if bytes.len() as u64 <= MAX_FILE_BYTES {
            write_bytes(store, &bytes).map_err(|error| {
                format!(
                    "stoop: cannot save hook records ({error}); running the full command without recording it"
                )
            })?;
            return match repaired {
                Some(note) => Err(note),
                None => Ok(()),
            };
        }
        if catalog.records.len() <= 1 {
            return Err(
                "stoop: hook templates exceed the catalog limit; running the full command without recording it"
                    .into(),
            );
        }
        catalog.records.remove(0);
    }
}

/// Remove every template stored under `key`. Returns whether one was removed.
pub(crate) fn forget(store: &Path, key: &str) -> Result<bool, String> {
    if !path(store).exists() {
        return Ok(false);
    }
    let _lock =
        lock(store).map_err(|error| format!("stoop: cannot lock hook records ({error})"))?;
    let mut catalog = match read_catalog(store) {
        Ok(catalog) => catalog,
        Err(Damage::Replace(reason) | Damage::Keep(reason)) => {
            return Err(format!(
                "stoop: hook records are unavailable ({})",
                super::safe(&reason)
            ));
        }
    };
    let before = catalog.records.len();
    catalog.records.retain(|record| record.key != key);
    if before == catalog.records.len() {
        return Ok(false);
    }
    write_catalog(store, &catalog)
        .map_err(|error| format!("stoop: cannot save hook records ({error})"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    fn store(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("stoop-store-unit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn template(key: &str, created: u64) -> Record {
        Record {
            key: key.into(),
            argv: vec!["./t".into(), "{changed}".into()],
            cwd: String::new(),
            scope: None,
            label: None,
            created,
        }
    }

    #[cfg(unix)]
    #[test]
    fn catalog_refuses_fifos_and_symlinks_without_blocking() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;
        use std::sync::mpsc;
        use std::time::Duration;

        let root = store("unsafe-catalog");
        let catalog = root.join("hooks-v1.json");
        let fifo = CString::new(catalog.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (send, receive) = mpsc::sync_channel(1);
        let child_root = root.clone();
        std::thread::spawn(move || {
            let _ = send.send(matches!(read_catalog(&child_root), Err(Damage::Keep(_))));
        });
        assert_eq!(
            receive.recv_timeout(Duration::from_secs(1)),
            Ok(true),
            "FIFO catalog blocked or was accepted"
        );

        fs::remove_file(&catalog).unwrap();
        fs::write(root.join("valid.json"), r#"{"version":1,"records":[]}"#).unwrap();
        symlink(root.join("valid.json"), &catalog).unwrap();
        assert!(
            matches!(read_catalog(&root), Err(Damage::Keep(_))),
            "symlink catalog was accepted"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refreshed_template_replaces_only_its_exact_context() {
        let path = store("refresh-context");
        let original = template("old", 0);
        record(&path, original.clone()).unwrap();

        let mut different_argv = template("argv", 0);
        different_argv.argv.push("different".into());
        record(&path, different_argv).unwrap();
        let mut different_cwd = template("cwd", 0);
        different_cwd.cwd = "elsewhere".into();
        record(&path, different_cwd).unwrap();
        let mut different_scope = template("scope", 0);
        different_scope.scope = Some("other-scope".into());
        record(&path, different_scope).unwrap();
        let mut different_label = template("label", 0);
        different_label.label = Some("other-label".into());
        record(&path, different_label).unwrap();

        let mut refreshed = original;
        refreshed.key = "new".into();
        record(&path, refreshed).unwrap();
        let keys: Vec<String> = records(&path, 0, 0)
            .unwrap()
            .into_iter()
            .map(|r| r.key)
            .collect();
        assert_eq!(keys, ["argv", "cwd", "scope", "label", "new"]);
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_store_warns_that_the_full_command_runs() {
        let path = store("read-only");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        let warning = record(&path, template("k", 0)).unwrap_err();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(warning.contains("running the full command"), "{warning}");
        assert!(!warning.contains("as typed"), "{warning}");
    }

    #[test]
    fn the_catalog_keeps_at_most_128_records() {
        let path = store("cap");
        for i in 0..130 {
            let mut entry = template(&format!("k{i}"), 0);
            entry.argv.push(i.to_string());
            record(&path, entry).unwrap();
        }
        let keys: Vec<String> = read_catalog(&path)
            .ok()
            .unwrap()
            .records
            .into_iter()
            .map(|record| record.key)
            .collect();
        assert_eq!(keys.len(), MAX_RECORDS);
        assert!(!keys.contains(&"k0".to_string()));
        assert!(keys.contains(&"k129".to_string()));
    }

    #[test]
    fn expired_templates_are_not_read() {
        let path = store("expiry");
        record(&path, template("old", 0)).unwrap();
        assert!(records(&path, 1_000, 60).unwrap().is_empty());
    }

    #[test]
    fn a_damaged_catalog_warning_cannot_carry_text_from_the_file() {
        let path = store("poisoned-version");
        fs::write(
            path.join("hooks-v1.json"),
            "{\"version\":\"##[error]poisoned\"}",
        )
        .unwrap();
        let warning = records(&path, 0, 0).err().unwrap();
        assert!(!warning.contains("##["), "{warning}");
        assert!(warning.contains("#%23[error]poisoned"), "{warning}");
    }

    #[test]
    fn an_argv_in_a_damaged_catalog_is_escaped_in_the_warning() {
        let path = store("poisoned-argv");
        fs::write(
            path.join("hooks-v1.json"),
            "{\"version\":1,\"records\":[{\"key\":\"k\",\"argv\":\"##[add-mask]x\",\"cwd\":\"\",\"scope\":null,\"label\":null,\"created\":0}]}",
        )
        .unwrap();
        let warning = records(&path, 0, 0).err().unwrap();
        assert!(!warning.contains("##[add-mask]"), "{warning}");
        assert!(warning.contains("#%23[add-mask]x"), "{warning}");
    }

    #[test]
    fn a_replaced_catalog_note_from_record_is_escaped() {
        let path = store("poisoned-record");
        fs::write(
            path.join("hooks-v1.json"),
            "{\"version\":\"##[error]poisoned\"}",
        )
        .unwrap();
        let note = record(&path, template("k", 0)).unwrap_err();
        assert!(!note.contains("##["), "{note}");
        assert!(note.contains("#%23[error]poisoned"), "{note}");
    }

    #[test]
    fn a_forget_warning_is_escaped() {
        let path = store("poisoned-forget");
        fs::write(
            path.join("hooks-v1.json"),
            "{\"version\":\"##[error]poisoned\"}",
        )
        .unwrap();
        let warning = forget(&path, "k").unwrap_err();
        assert!(!warning.contains("##["), "{warning}");
        assert!(warning.contains("#%23[error]poisoned"), "{warning}");
    }
}

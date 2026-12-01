use crate::proof::{self, Store};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const DEFAULT_MAX_SIZE: u64 = 256 * 1024 * 1024;

pub(crate) fn parse_size(value: &str) -> Result<u64, String> {
    let text = value.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let number = text[..split]
        .parse::<u64>()
        .map_err(|_| format!("cannot read {text:?} as a size"))?;
    let factor = match text[split..].to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(format!("cannot read {text:?} as a size")),
    };
    number
        .checked_mul(factor)
        .ok_or_else(|| format!("size {text:?} is too large"))
}

fn bytes(path: &Path) -> io::Result<u64> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() {
        return Ok(metadata.len());
    }
    let mut total = 0u64;
    for entry in fs::read_dir(path)? {
        total = total.saturating_add(bytes(&entry?.path())?);
    }
    Ok(total)
}

fn proof_files(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir.join("proofs")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file() && entry.path().extension().is_some_and(|ext| ext == "json")
        {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

fn decoded(path: &Path) -> io::Result<(String, Value)> {
    let body = fs::read(path)?;
    let value: Value = serde_json::from_slice(&body).map_err(io::Error::other)?;
    let key = value
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "proof has no key"))?
        .to_owned();
    let expected = format!("{}.json", proof::sanitize(&key));
    if path.file_name().and_then(|name| name.to_str()) != Some(expected.as_str())
        || !value.get("proofs").is_some_and(Value::is_array)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid proof file",
        ));
    }
    Ok((key, value))
}

fn replace(path: &Path, value: &Value) -> io::Result<()> {
    let tmp = path.with_extension(format!("gc-{}-tmp", std::process::id()));
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        serde_json::to_writer(&mut file, value).map_err(io::Error::other)?;
        file.flush()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn update(store: &Store, path: &Path, age: Option<u64>, remove_all: bool) -> io::Result<usize> {
    let (key, _) = decoded(path)?;
    let _lock = store.lock_key(&key)?;
    let (current_key, mut file) = decoded(path)?;
    if current_key != key {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proof key changed",
        ));
    }
    let proofs = file["proofs"]
        .as_array_mut()
        .expect("validated proof array");
    let before = proofs.len();
    let now = proof::now();
    if remove_all {
        proofs.clear();
    } else if let Some(age) = age.filter(|age| *age > 0) {
        proofs.retain(|proof| {
            proof
                .get("created")
                .and_then(Value::as_u64)
                .is_some_and(|created| now.saturating_sub(created) <= age)
        });
    }
    let removed = before - proofs.len();
    if proofs.is_empty() {
        remove_if_present(path)?;
        remove_if_present(
            &store
                .path()
                .join("stats")
                .join(format!("{}.json", proof::sanitize(&key))),
        )?;
    } else if removed > 0 {
        replace(path, &file)?;
    }
    Ok(removed)
}

fn warn(error: impl std::fmt::Display) {
    eprintln!(
        "stoop: prune: {}; continuing",
        crate::safe_workflow(&error.to_string())
    );
}

fn clear_store(dir: &Path) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        // Lock files must remain in place: other processes may still hold them.
        if entry.file_name() == "locks" {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

pub(crate) fn prune(store: &Store, max_age: Option<u64>, max_size: Option<u64>, root: &Path) {
    let dir = store.path();
    let age = max_age.unwrap_or(crate::run::DEFAULT_MAX_AGE);
    let limit = max_size.unwrap_or(DEFAULT_MAX_SIZE);
    let root = match fs::canonicalize(root) {
        Ok(root) => root,
        Err(error) => {
            warn(error);
            return;
        }
    };
    if root.starts_with(dir) {
        warn("store is the repository root or an ancestor");
        return;
    }
    let before = match bytes(dir) {
        Ok(size) => size,
        Err(error) => {
            warn(error);
            return;
        }
    };
    let mut removed = 0usize;
    let paths = match proof_files(dir) {
        Ok(paths) => paths,
        Err(error) => {
            warn(error);
            Vec::new()
        }
    };
    for path in paths {
        match update(store, &path, Some(age), false) {
            Ok(count) => removed = removed.saturating_add(count),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => warn(error),
        }
    }
    let mut candidates = Vec::new();
    match proof_files(dir) {
        Ok(paths) => {
            for path in paths {
                match decoded(&path) {
                    Ok((_, value)) => {
                        let newest = value["proofs"]
                            .as_array()
                            .and_then(|proofs| {
                                proofs
                                    .iter()
                                    .filter_map(|proof| {
                                        proof.get("created").and_then(Value::as_u64)
                                    })
                                    .max()
                            })
                            .unwrap_or(0);
                        candidates.push((newest, path));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => warn(error),
                }
            }
        }
        Err(error) => warn(error),
    }
    candidates.sort();
    for (_, path) in candidates {
        match bytes(dir) {
            Ok(size) if size <= limit => break,
            Ok(_) => {}
            Err(error) => {
                warn(error);
                return;
            }
        }
        match update(store, &path, None, true) {
            Ok(count) => removed = removed.saturating_add(count),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => warn(error),
        }
    }
    let mut after = bytes(dir).unwrap_or_else(|error| {
        warn(error);
        0
    });
    if after > limit {
        if let Err(error) = clear_store(dir) {
            warn(error);
        }
        after = bytes(dir).unwrap_or_else(|error| {
            warn(error);
            0
        });
    }
    eprintln!(
        "stoop: pruned {removed} proofs from {} ({} KiB, now {} KiB)",
        crate::safe_workflow(&dir.display().to_string()),
        before / 1024,
        after / 1024
    );
}

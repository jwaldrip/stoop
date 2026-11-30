//! Capture declared outputs without changing the skip decision.

use crate::pathutil::{absolutize, to_key};
use crate::proof::Proof;
use crate::trace::Trace;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Restore {
    pub v: u32,
    pub roots: Vec<String>,
    pub manifest: String,
    pub entries: u64,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

#[cfg(unix)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
struct Entry {
    path: String,
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
}

#[cfg(unix)]
#[derive(Serialize)]
struct Root {
    root: String,
    ancestors: Vec<String>,
    entries: Vec<Entry>,
}

#[cfg(unix)]
#[derive(Serialize)]
struct Manifest<'a> {
    format: &'static str,
    key: &'a str,
    core: String,
    roots: Vec<Root>,
}

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug)]
pub struct Prepared {
    root: String,
    first_missing_ancestor: Option<usize>,
}

pub struct Captured {
    pub restore: Restore,
    // Held until the proof has been saved, so pruning cannot remove its objects.
    #[cfg(unix)]
    _lock: std::fs::File,
}

#[cfg_attr(not(unix), allow(dead_code))]
pub struct Capture<'a> {
    pub root: &'a Path,
    pub proof_store: &'a Path,
    pub outputs: &'a Path,
    pub explicit: bool,
    pub implicit_proof: bool,
    pub key: &'a str,
    pub proof: &'a Proof,
    pub prepared: &'a [Prepared],
    pub trace: &'a Trace,
}

/// Resolve existing symlinks, preserving an absent suffix without creating it.
pub(crate) fn resolve_route(path: &Path) -> std::io::Result<PathBuf> {
    let mut resolved = PathBuf::new();
    let mut missing = false;
    for component in path.components() {
        resolved.push(component.as_os_str());
        if missing || !matches!(component, Component::Normal(_)) {
            continue;
        }
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                resolved = std::fs::canonicalize(&resolved)?;
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                missing = true
            }
            Err(error) => return Err(error),
        }
    }
    Ok(resolved)
}

/// Resolve declarations lexically. No files are opened or created here.
pub fn declarations(
    flags: &[String],
    environment: Option<&OsStr>,
    cwd: &Path,
    root: &Path,
    stores: &[&Path],
) -> Result<Vec<String>, String> {
    let mut values: Vec<&str> = flags.iter().map(String::as_str).collect();
    if let Some(raw) = environment {
        let text = raw
            .to_str()
            .ok_or_else(|| "STOOP_RESTORE is not valid UTF-8".to_owned())?;
        values.extend(text.split('\n').filter(|line| !line.is_empty()));
    }
    let mut roots = Vec::new();
    for value in values {
        let error = |reason: &str| format!("--restore {value}: {reason}");
        if value.len() > 4_096 {
            return Err(error("exceeds 4096 UTF-8 bytes"));
        }
        let path = absolutize(cwd, Path::new(value));
        let rel = path
            .strip_prefix(root)
            .map_err(|_| error("is outside the repository"))?;
        if rel.as_os_str().is_empty() {
            return Err(error("is the repository root"));
        }
        if rel.as_os_str().as_encoded_bytes().len() > 4_096 {
            return Err(error("exceeds 4096 UTF-8 bytes"));
        }
        if rel.components().count() > 255 {
            return Err(error("exceeds 255 path components"));
        }
        if rel
            .components()
            .any(|c| matches!(c, Component::Normal(n) if n.eq_ignore_ascii_case(".git")))
        {
            return Err(error("is inside .git"));
        }
        if stores.iter().any(|store| path.starts_with(store))
            || rel
                .components()
                .any(|c| matches!(c, Component::Normal(n) if n.eq_ignore_ascii_case(".stoop")))
        {
            return Err(error("is inside the stoop store"));
        }
        if stores.iter().any(|store| store.starts_with(&path)) {
            return Err(error("contains the stoop store"));
        }
        if rel == Path::new(".stoopignore") || rel == Path::new(".stoop.toml") {
            return Err(error("is .stoopignore or .stoop.toml"));
        }
        if rel.to_str().is_none() {
            return Err(error("is not valid UTF-8"));
        }
        roots.push(to_key(root, &path));
    }
    roots.sort();
    roots.dedup();
    for name in &roots {
        let mut ancestor = Path::new(name).parent();
        while let Some(path) = ancestor.filter(|path| !path.as_os_str().is_empty()) {
            let other = path.to_str().expect("validated UTF-8 root");
            if roots
                .binary_search_by(|root| root.as_str().cmp(other))
                .is_ok()
            {
                return Err(format!("--restore {name}: overlaps {other}"));
            }
            ancestor = path.parent();
        }
    }
    Ok(roots)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PrepareError {
    Usage(String),
    Refusal(String),
}

/// Record absence before launch without following any component of a declared root.
#[cfg(unix)]
pub fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
    unix::prepare(root, roots)
}

#[cfg(not(unix))]
pub fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
    let mut prepared = Vec::with_capacity(roots.len());
    for name in roots {
        let mut path = PathBuf::new();
        let mut first_missing_ancestor = None;
        let mut parts = Path::new(name).components().enumerate().peekable();
        while let Some((index, part)) = parts.next() {
            path.push(part.as_os_str());
            let last = parts.peek().is_none();
            match std::fs::symlink_metadata(root.join(&path)) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(PrepareError::Usage(format!(
                        "--restore {name}: {} is a link",
                        path.display()
                    )));
                }
                Ok(_) if last => {
                    return Err(PrepareError::Refusal(format!(
                        "{name} existed before the run"
                    )))
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    first_missing_ancestor = (!last).then_some(index);
                    break;
                }
                Err(error) => {
                    return Err(PrepareError::Refusal(format!(
                        "{} could not be read: {error}",
                        path.display()
                    )))
                }
            }
        }
        prepared.push(Prepared {
            root: name.clone(),
            first_missing_ancestor,
        });
    }
    Ok(prepared)
}

#[cfg(not(unix))]
pub fn capture(_spec: Capture<'_>) -> Result<Captured, String> {
    Err("could not write the outputs store: capture is unavailable on this platform".into())
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::{CStr, CString, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    const MAX_ENTRIES: u64 = 262_144;
    const MAX_BYTES: u64 = 4_294_967_296;
    const MAX_MANIFEST: usize = 67_108_864;
    const MAX_LINK: usize = 4096;
    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct WalkBudget {
        used: usize,
        limit: usize,
        second: bool,
        first_names: usize,
        second_names: usize,
    }

    impl WalkBudget {
        fn new(limit: usize) -> Self {
            Self {
                used: 0,
                limit,
                second: false,
                first_names: 0,
                second_names: 0,
            }
        }

        fn charge(&mut self, amount: usize, root: &str) -> Result<(), String> {
            self.used = self.used.saturating_add(amount);
            if self.used > self.limit {
                return Err(format!("{root}'s manifest exceeds 67108864 bytes"));
            }
            Ok(())
        }

        fn entry(&mut self, path: &str, id: &str, root: &str) -> Result<(), String> {
            if !self.second {
                // Reserve the first snapshot, its map key, and the second walk's matching entry.
                let cost = path
                    .len()
                    .saturating_mul(5)
                    .saturating_add(id.len().saturating_mul(2))
                    .saturating_add(std::mem::size_of::<Entry>() * 2 + 128);
                self.charge(cost, root)?;
            }
            Ok(())
        }

        fn queued_name(&mut self, size: usize) -> io::Result<()> {
            let cost = size.saturating_add(std::mem::size_of::<OsString>() * 2);
            let extra = if self.second {
                let old = self.second_names.saturating_sub(self.first_names);
                self.second_names = self.second_names.saturating_add(cost);
                self.second_names
                    .saturating_sub(self.first_names)
                    .saturating_sub(old)
            } else {
                self.first_names = self.first_names.saturating_add(cost);
                cost.saturating_mul(2)
            };
            self.used = self.used.saturating_add(extra);
            if self.used > self.limit {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    "output metadata limit exceeded",
                ));
            }
            Ok(())
        }
    }

    fn store_error(error: impl std::fmt::Display) -> String {
        format!("could not write the outputs store: {error}")
    }

    fn c_name(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "name contains NUL"))
    }

    fn open_at(parent: &File, name: &OsStr, flags: i32, mode: libc::c_uint) -> io::Result<File> {
        let name = c_name(name)?;
        // SAFETY: parent is an open descriptor and name is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: openat returned a new owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn mkdir_at(parent: &File, name: &OsStr) -> io::Result<bool> {
        let name = c_name(name)?;
        // SAFETY: parent is an open descriptor and name is NUL-terminated.
        if unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), 0o700) } == 0 {
            parent.sync_all()?;
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::AlreadyExists {
            Ok(false)
        } else {
            Err(error)
        }
    }

    fn dir_at(
        parent: &File,
        name: &OsStr,
        create: bool,
        nofollow: bool,
        display: std::fmt::Arguments<'_>,
    ) -> io::Result<File> {
        let flags =
            libc::O_RDONLY | libc::O_DIRECTORY | if nofollow { libc::O_NOFOLLOW } else { 0 };
        let umask_error = || {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "umask removed owner permissions; an empty directory was left at {}",
                    display
                ),
            )
        };
        match open_at(parent, name, flags, 0) {
            Ok(file) => Ok(file),
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                let made = mkdir_at(parent, name)?;
                let file = match open_at(
                    parent,
                    name,
                    if made {
                        flags | libc::O_NOFOLLOW
                    } else {
                        flags
                    },
                    0,
                ) {
                    Ok(file) => file,
                    Err(error) if made && error.kind() == io::ErrorKind::PermissionDenied => {
                        return Err(umask_error());
                    }
                    Err(error) => return Err(error),
                };
                if made {
                    let metadata = file.metadata()?;
                    // SAFETY: geteuid reads the effective user of this process.
                    let owner = unsafe { libc::geteuid() };
                    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o077 != 0
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "new outputs store directory is not private and owned by the effective user",
                        ));
                    }
                    if metadata.mode() & 0o700 != 0o700 {
                        return Err(umask_error());
                    }
                    file.sync_all()?;
                }
                Ok(file)
            }
            Err(error) => Err(error),
        }
    }

    fn store_owner_mode_safe(uid: u32, mode: u32, expected_uid: u32) -> bool {
        uid == expected_uid && mode & 0o022 == 0
    }

    fn store_metadata_safe(metadata: &fs::Metadata) -> bool {
        // SAFETY: geteuid reads the effective user of this process.
        store_owner_mode_safe(metadata.uid(), metadata.mode(), unsafe { libc::geteuid() })
    }

    fn private_dir(
        parent: &File,
        name: &str,
        display: std::fmt::Arguments<'_>,
    ) -> Result<File, String> {
        let dir = dir_at(parent, OsStr::new(name), true, true, display).map_err(store_error)?;
        let metadata = dir.metadata().map_err(store_error)?;
        if !store_metadata_safe(&metadata) {
            if metadata.mode() & 0o022 != 0 {
                return Err("writable".into());
            }
            return Err(store_error(
                "outputs store directory is not owned by the effective user",
            ));
        }
        Ok(dir)
    }

    fn lock(file: &File, exclusive: bool) -> io::Result<()> {
        // SAFETY: flock only changes the lock on this open file description.
        if unsafe {
            libc::flock(
                file.as_raw_fd(),
                if exclusive {
                    libc::LOCK_EX
                } else {
                    libc::LOCK_SH
                },
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn private_file(parent: &File, name: &OsStr, flags: i32) -> io::Result<File> {
        let f = open_at(
            parent,
            name,
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            0o600,
        )?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a regular file",
            ));
        }
        Ok(f)
    }

    fn store_file(parent: &File, name: &OsStr, flags: i32) -> io::Result<File> {
        let file = private_file(parent, name, flags)?;
        if !store_metadata_safe(&file.metadata()?) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "outputs store file is not owned by the effective user or is writable by other users",
            ));
        }
        Ok(file)
    }

    fn new_file(parent: &File, name: &OsStr) -> io::Result<File> {
        let f = private_file(parent, name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL)?;
        // SAFETY: f is the newly created regular file.
        if unsafe { libc::fchmod(f.as_raw_fd(), 0o600) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(f)
    }

    fn remove_at(parent: &File, name: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        // SAFETY: parent and name are valid for this call.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn rename_at(from: &File, name: &OsStr, to: &File, dest: &OsStr) -> io::Result<()> {
        let name = c_name(name)?;
        let dest = c_name(dest)?;
        // SAFETY: both descriptors and NUL-terminated names are valid.
        if unsafe {
            libc::renameat(
                from.as_raw_fd(),
                name.as_ptr(),
                to.as_raw_fd(),
                dest.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    struct Temp<'a> {
        dir: &'a File,
        name: OsString,
        file: File,
        installed: bool,
    }
    impl Drop for Temp<'_> {
        fn drop(&mut self) {
            if !self.installed {
                let _ = remove_at(self.dir, &self.name);
            }
        }
    }
    fn temp(dir: &File) -> io::Result<Temp<'_>> {
        loop {
            let n = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let name = OsString::from(format!("{}-{n}", std::process::id()));
            match new_file(dir, &name) {
                Ok(file) => {
                    return Ok(Temp {
                        dir,
                        name,
                        file,
                        installed: false,
                    })
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
    }

    struct Store {
        objects: File,
        manifests: File,
        tmp: File,
        lock: File,
        path: PathBuf,
    }
    impl Store {
        fn open(
            root: &Path,
            proof_store: &Path,
            outputs: &Path,
            explicit: bool,
        ) -> Result<Self, String> {
            let mut dir = File::open("/").map_err(store_error)?;
            let mut current = PathBuf::from("/");
            for component in outputs.components() {
                let Component::Normal(name) = component else {
                    continue;
                };
                current.push(name);
                dir = match dir_at(
                    &dir,
                    name,
                    true,
                    true,
                    format_args!("{}", current.display()),
                ) {
                    Ok(next) => next,
                    Err(_error)
                        if !explicit
                            && current.starts_with(root)
                            && current != root
                            && fs::symlink_metadata(&current)
                                .is_ok_and(|m| m.file_type().is_symlink()) =>
                    {
                        return Err(format!(
                            "the outputs store {} is reached through a link inside the repository",
                            outputs.display()
                        ));
                    }
                    Err(error) => return Err(store_error(error)),
                };
            }
            let writable = || {
                format!(
                    "the outputs store {} is writable by other users",
                    outputs.display()
                )
            };
            let metadata = dir.metadata().map_err(store_error)?;
            if metadata.mode() & 0o022 != 0 {
                return Err(writable());
            }
            if !store_metadata_safe(&metadata) {
                return Err(store_error(
                    "the outputs store is not owned by the effective user",
                ));
            }
            let sub = |parent: &File, name: &str, display: std::fmt::Arguments<'_>| {
                private_dir(parent, name, display).map_err(|error| {
                    if error == "writable" {
                        writable()
                    } else {
                        error
                    }
                })
            };
            let v1 = sub(&dir, "v1", format_args!("{}/v1", outputs.display()))?;
            let objects = sub(
                &v1,
                "objects",
                format_args!("{}/v1/objects", outputs.display()),
            )?;
            let manifests = sub(
                &v1,
                "manifests",
                format_args!("{}/v1/manifests", outputs.display()),
            )?;
            let tmp = sub(&v1, "tmp", format_args!("{}/v1/tmp", outputs.display()))?;
            let lock_file = match new_file(&v1, OsStr::new("lock")) {
                Ok(f) => f,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    store_file(&v1, OsStr::new("lock"), libc::O_RDWR).map_err(store_error)?
                }
                Err(error) => return Err(store_error(error)),
            };
            if lock_file.metadata().map_err(store_error)?.mode() & 0o022 != 0 {
                return Err(writable());
            }
            lock(&lock_file, true).map_err(store_error)?;
            let owner = proof_store;
            match new_file(&v1, OsStr::new("owner")) {
                Ok(mut file) => {
                    file.write_all(owner.as_os_str().as_bytes())
                        .map_err(store_error)?;
                    file.sync_all().map_err(store_error)?;
                    v1.sync_all().map_err(store_error)?;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let mut file = store_file(&v1, OsStr::new("owner"), libc::O_RDONLY)
                        .map_err(store_error)?;
                    if file.metadata().map_err(store_error)?.mode() & 0o022 != 0 {
                        return Err(writable());
                    }
                    let mut bytes = Vec::new();
                    Read::by_ref(&mut file)
                        .take(1_048_577)
                        .read_to_end(&mut bytes)
                        .map_err(store_error)?;
                    if bytes != owner.as_os_str().as_bytes() {
                        return Err("the outputs store belongs to another proof store".into());
                    }
                }
                Err(error) => return Err(store_error(error)),
            }
            lock(&lock_file, false).map_err(store_error)?;
            Ok(Self {
                objects,
                manifests,
                tmp,
                lock: lock_file,
                path: outputs.to_path_buf(),
            })
        }

        fn install(&self, mut temp: Temp<'_>, hash: &str, manifest: bool) -> Result<(), String> {
            temp.file.sync_all().map_err(store_error)?;
            let parent = if manifest {
                &self.manifests
            } else {
                &self.objects
            };
            let kind = if manifest { "manifests" } else { "objects" };
            let shard = private_dir(
                parent,
                &hash[..2],
                format_args!("{}/v1/{kind}/{}", self.path.display(), &hash[..2]),
            )
            .map_err(|error| {
                if error == "writable" {
                    format!(
                        "the outputs store {} is writable by other users",
                        self.path.display()
                    )
                } else {
                    error
                }
            })?;
            let name = if manifest {
                format!("{}.json", &hash[2..])
            } else {
                hash[2..].to_owned()
            };
            match store_file(&shard, OsStr::new(&name), libc::O_RDONLY) {
                Ok(mut existing) => {
                    let mut hasher = blake3::Hasher::new();
                    hasher.update_reader(&mut existing).map_err(store_error)?;
                    if hasher.finalize().to_hex().as_str() != hash {
                        return Err(store_error("existing object does not match its hash"));
                    }
                    // SAFETY: existing is the open regular file whose timestamps are updated.
                    if unsafe { libc::futimens(existing.as_raw_fd(), std::ptr::null()) } != 0 {
                        return Err(store_error(io::Error::last_os_error()));
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    rename_at(&self.tmp, &temp.name, &shard, OsStr::new(&name))
                        .map_err(store_error)?;
                    temp.installed = true;
                    shard.sync_all().map_err(store_error)?;
                }
                Err(error) => return Err(store_error(error)),
            }
            Ok(())
        }
    }

    fn names(dir: &File, remaining: usize, budget: &mut WalkBudget) -> io::Result<Vec<OsString>> {
        // SAFETY: dup returns an independent descriptor owned by fdopendir.
        let duplicate = unsafe { libc::dup(dir.as_raw_fd()) };
        if duplicate < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: duplicate is a valid directory descriptor.
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            // SAFETY: fdopendir failed, so duplicate is still owned here.
            unsafe {
                libc::close(duplicate);
            }
            return Err(io::Error::last_os_error());
        }
        let mut result = Vec::new();
        loop {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let errno = unsafe { libc::__errno_location() };
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let errno = unsafe { libc::__error() };
            // SAFETY: errno is the current thread's errno and stream is an open directory stream.
            let entry = unsafe {
                *errno = 0;
                libc::readdir(stream)
            };
            if entry.is_null() {
                // SAFETY: errno is valid on this thread.
                let error = unsafe { *errno };
                // SAFETY: stream is open and owned here.
                unsafe {
                    libc::closedir(stream);
                }
                if error != 0 {
                    return Err(io::Error::from_raw_os_error(error));
                }
                break;
            }
            // SAFETY: d_name is NUL-terminated by readdir and remains valid until the next call.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes != b"." && bytes != b".." {
                if result.len() == remaining {
                    // SAFETY: stream is open and owned here.
                    unsafe {
                        libc::closedir(stream);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::FileTooLarge,
                        "too many entries",
                    ));
                }
                if let Err(error) = budget.queued_name(bytes.len()) {
                    // SAFETY: stream is open and owned here.
                    unsafe {
                        libc::closedir(stream);
                    }
                    return Err(error);
                }
                result.push(OsString::from_vec(bytes.to_vec()));
            }
        }
        result.sort();
        Ok(result)
    }

    fn stat_at(parent: &File, name: &OsStr) -> io::Result<libc::stat> {
        let name = c_name(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: pointers are valid and fstatat initializes stat on success.
        if unsafe {
            libc::fstatat(
                parent.as_raw_fd(),
                name.as_ptr(),
                stat.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fstatat succeeded.
        Ok(unsafe { stat.assume_init() })
    }

    pub(super) fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, PrepareError> {
        let root_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(|error| {
                PrepareError::Refusal(format!("{} could not be read: {error}", root.display()))
            })?;
        let mut prepared = Vec::with_capacity(roots.len());
        let mut first_refusal = None;
        for name in roots {
            let mut parent = root_fd
                .try_clone()
                .map_err(|error| PrepareError::Refusal(error.to_string()))?;
            let mut parts = Path::new(name).components().enumerate().peekable();
            let mut prefix = PathBuf::new();
            let mut first_missing_ancestor = None;
            let mut refusal = None;
            while let Some((index, part)) = parts.next() {
                prefix.push(part.as_os_str());
                let last = parts.peek().is_none();
                match stat_at(&parent, part.as_os_str()) {
                    Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFLNK => {
                        return Err(PrepareError::Usage(format!(
                            "--restore {name}: {} is a link",
                            prefix.display()
                        )));
                    }
                    Ok(_) if last => {
                        refusal = Some(format!("{name} existed before the run"));
                        break;
                    }
                    Ok(stat) if stat.st_mode & libc::S_IFMT == libc::S_IFDIR => {
                        match dir_at(
                            &parent,
                            part.as_os_str(),
                            false,
                            true,
                            format_args!("{}", prefix.display()),
                        ) {
                            Ok(next) => parent = next,
                            Err(error) => {
                                if stat_at(&parent, part.as_os_str())
                                    .is_ok_and(|now| now.st_mode & libc::S_IFMT == libc::S_IFLNK)
                                {
                                    return Err(PrepareError::Usage(format!(
                                        "--restore {name}: {} is a link",
                                        prefix.display()
                                    )));
                                }
                                refusal = Some(format!(
                                    "{} could not be read: {error}",
                                    prefix.display()
                                ));
                                break;
                            }
                        }
                    }
                    Ok(_) => {
                        refusal = Some(format!("the run did not create {name}"));
                        break;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        first_missing_ancestor = (!last).then_some(index);
                        break;
                    }
                    Err(error) => {
                        refusal = Some(format!("{} could not be read: {error}", prefix.display()));
                        break;
                    }
                }
            }
            if first_refusal.is_none() {
                first_refusal = refusal;
            }
            prepared.push(Prepared {
                root: name.clone(),
                first_missing_ancestor,
            });
        }
        match first_refusal {
            Some(reason) => Err(PrepareError::Refusal(reason)),
            None => Ok(prepared),
        }
    }

    fn read_link(parent: &File, name: &OsStr) -> io::Result<Vec<u8>> {
        let name = c_name(name)?;
        let mut bytes = vec![0; MAX_LINK + 1];
        // SAFETY: the output buffer and NUL-terminated name are valid.
        let n = unsafe {
            libc::readlinkat(
                parent.as_raw_fd(),
                name.as_ptr(),
                bytes.as_mut_ptr().cast(),
                bytes.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        bytes.truncate(n as usize);
        Ok(bytes)
    }

    fn output_error(path: &str, error: io::Error) -> String {
        if matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidData
        ) || error.raw_os_error() == Some(libc::ELOOP)
        {
            format!("{path} changed while stoop stored it")
        } else {
            format!("{path} could not be read: {error}")
        }
    }

    fn link_id(parent: &File, name: &OsStr, path: &str, root: &str) -> Result<String, String> {
        let target = read_link(parent, name).map_err(|error| output_error(path, error))?;
        let invalid = || format!("{path} is a link that leaves {root}");
        if target.len() > MAX_LINK {
            return Err(invalid());
        }
        let target = std::str::from_utf8(&target).map_err(|_| invalid())?;
        let base = Path::new("/").join(Path::new(path).parent().unwrap_or(Path::new("")));
        let resolved = absolutize(&base, Path::new(target));
        if Path::new(target).is_absolute() || !resolved.starts_with(Path::new("/").join(root)) {
            return Err(invalid());
        }
        Ok(format!("l:{target}"))
    }

    struct Walk<'a> {
        root: &'a str,
        root_made_dir: bool,
        root_written: bool,
        expected: Option<&'a BTreeMap<String, Entry>>,
        store: Option<&'a Store>,
        entries: Vec<Entry>,
        count: &'a mut u64,
        bytes: &'a mut u64,
        budget: &'a mut WalkBudget,
    }
    impl Walk<'_> {
        fn visit(&mut self, parent: &File, name: &OsStr, path: String) -> Result<(), String> {
            if name.to_str().is_none() {
                return Err(format!("{} is not valid UTF-8", path));
            }
            if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case(".stoop") {
                return Err(format!("{path} is a reserved name"));
            }
            *self.count += 1;
            if *self.count > MAX_ENTRIES {
                return Err(format!("{} holds more than 262144 entries", self.root));
            }
            let changed = || format!("{path} changed while stoop stored it");
            let stat = stat_at(parent, name).map_err(|error| {
                if path == self.root
                    && matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    )
                {
                    format!("the run did not create {}", self.root)
                } else {
                    output_error(&path, error)
                }
            })?;
            let kind = stat.st_mode & libc::S_IFMT;
            if path == self.root {
                if kind == libc::S_IFLNK {
                    return Err(format!("{} is a symbolic link", self.root));
                }
                if if kind == libc::S_IFDIR {
                    !self.root_made_dir
                } else {
                    !self.root_written
                } {
                    return Err(format!("the run did not create {}", self.root));
                }
            }
            let entry = if kind == libc::S_IFDIR {
                Entry {
                    path: path.clone(),
                    id: "d".into(),
                    size: None,
                }
            } else if kind == libc::S_IFLNK {
                Entry {
                    path: path.clone(),
                    id: link_id(parent, name, &path, self.root)?,
                    size: None,
                }
            } else if kind == libc::S_IFREG {
                let file = private_file(parent, name, libc::O_RDONLY)
                    .map_err(|error| output_error(&path, error))?;
                let meta = file
                    .metadata()
                    .map_err(|error| output_error(&path, error))?;
                if meta.dev() as u128 != stat.st_dev as u128
                    || meta.ino() as u128 != stat.st_ino as u128
                {
                    return Err(changed());
                }
                let size = meta.len();
                *self.bytes = self
                    .bytes
                    .checked_add(size)
                    .ok_or("outputs exceed 4294967296 bytes")?;
                if *self.bytes > MAX_BYTES {
                    return Err("outputs exceed 4294967296 bytes".into());
                }
                let mut source = file;
                let mut hasher = blake3::Hasher::new();
                let mut temp = self
                    .store
                    .map(|s| temp(&s.tmp))
                    .transpose()
                    .map_err(store_error)?;
                let mut buffer = [0u8; 64 * 1024];
                let mut read = 0u64;
                loop {
                    let n = source
                        .read(&mut buffer)
                        .map_err(|error| output_error(&path, error))?;
                    if n == 0 {
                        break;
                    }
                    read += n as u64;
                    if read > size {
                        return Err(changed());
                    }
                    hasher.update(&buffer[..n]);
                    if let Some(temp) = &mut temp {
                        temp.file.write_all(&buffer[..n]).map_err(store_error)?;
                    }
                }
                if read != size {
                    return Err(changed());
                }
                let hash = hasher.finalize().to_hex().to_string();
                let id = crate::input::file_id(meta.mode() & 0o111 != 0, &hash);
                let entry = Entry {
                    path: path.clone(),
                    id,
                    size: Some(size),
                };
                if self
                    .expected
                    .is_some_and(|map| map.get(&path) != Some(&entry))
                {
                    return Err(changed());
                }
                if let (Some(store), Some(temp)) = (self.store, temp) {
                    store.install(temp, &hash, false)?;
                }
                entry
            } else {
                return Err(format!("{path} is a special file"));
            };
            if self
                .expected
                .is_some_and(|map| map.get(&path) != Some(&entry))
            {
                return Err(changed());
            }
            self.budget.entry(&entry.path, &entry.id, self.root)?;
            self.entries.push(entry);
            if kind == libc::S_IFDIR {
                let dir = dir_at(parent, name, false, true, format_args!("{path}"))
                    .map_err(|error| output_error(&path, error))?;
                let meta = dir.metadata().map_err(|error| output_error(&path, error))?;
                if meta.dev() as u128 != stat.st_dev as u128
                    || meta.ino() as u128 != stat.st_ino as u128
                {
                    return Err(changed());
                }
                let children = names(&dir, (MAX_ENTRIES - *self.count) as usize, self.budget)
                    .map_err(|error| {
                        if error.kind() == io::ErrorKind::FileTooLarge {
                            format!("{} holds more than 262144 entries", self.root)
                        } else if error.kind() == io::ErrorKind::OutOfMemory {
                            format!("{}'s manifest exceeds 67108864 bytes", self.root)
                        } else {
                            output_error(&path, error)
                        }
                    })?;
                for child in children {
                    let child_path = format!("{path}/{}", child.to_string_lossy());
                    self.visit(&dir, &child, child_path)?;
                }
            }
            Ok(())
        }
    }

    fn walk_budget(
        root: &Path,
        prepared: &[Prepared],
        trace: &Trace,
        expected: Option<&BTreeMap<String, Entry>>,
        store: Option<&Store>,
        budget: &mut WalkBudget,
    ) -> Result<Vec<Root>, String> {
        let root_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(store_error)?;
        let mut count = 0;
        let mut bytes = 0;
        if !budget.second {
            let root = prepared.first().map_or("", |item| item.root.as_str());
            budget.charge(
                prepared
                    .len()
                    .saturating_mul(std::mem::size_of::<Root>() * 2),
                root,
            )?;
        }
        let mut result = Vec::with_capacity(prepared.len());
        for item in prepared {
            if !budget.second {
                budget.charge(item.root.len().saturating_mul(2), &item.root)?;
            }
            let physical = root.join(&item.root);
            let mut ancestors = Vec::new();
            if let Some(first_missing) = item.first_missing_ancestor {
                let mut prefix = PathBuf::new();
                let mut physical_prefix = root.to_path_buf();
                for (index, component) in Path::new(&item.root)
                    .parent()
                    .into_iter()
                    .flat_map(Path::components)
                    .enumerate()
                {
                    prefix.push(component.as_os_str());
                    physical_prefix.push(component.as_os_str());
                    if index >= first_missing && trace.created_dirs.contains(&physical_prefix) {
                        let name = prefix.to_str().expect("validated root is UTF-8");
                        if !budget.second {
                            budget.charge(
                                name.len()
                                    .saturating_mul(2)
                                    .saturating_add(std::mem::size_of::<String>() * 2),
                                &item.root,
                            )?;
                        }
                        ancestors.push(name.to_owned());
                    }
                }
            }
            let made_dir = trace
                .created_dirs
                .iter()
                .any(|dir| physical.starts_with(dir));
            let written = trace.keys.values().any(|key| key == &item.root)
                || trace.written.contains(&physical);
            if !made_dir && !written {
                return Err(format!("the run did not create {}", item.root));
            }
            let mut parent = root_fd.try_clone().map_err(store_error)?;
            let path = Path::new(&item.root);
            if let Some(ancestors) = path.parent() {
                let mut prefix = PathBuf::new();
                for part in ancestors.components() {
                    prefix.push(part.as_os_str());
                    parent = match dir_at(
                        &parent,
                        part.as_os_str(),
                        false,
                        true,
                        format_args!("{}", prefix.display()),
                    ) {
                        Ok(dir) => dir,
                        Err(error) => {
                            if fs::symlink_metadata(root.join(&prefix))
                                .is_ok_and(|m| m.file_type().is_symlink())
                            {
                                return Err(format!("{} is a link", prefix.display()));
                            }
                            if error.kind() != io::ErrorKind::NotFound
                                && error.kind() != io::ErrorKind::NotADirectory
                            {
                                return Err(output_error(&prefix.to_string_lossy(), error));
                            }
                            return Err(format!("the run did not create {}", item.root));
                        }
                    };
                }
            }
            let name = path.file_name().expect("validated root has a name");
            let mut walker = Walk {
                root: &item.root,
                root_made_dir: made_dir,
                root_written: written,
                expected,
                store,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget,
            };
            walker.visit(&parent, name, item.root.clone())?;
            walker.entries.sort_by(|a, b| a.path.cmp(&b.path));
            // The first walk charged each retained ancestor before allocating it.
            result.push(Root {
                root: item.root.clone(),
                ancestors,
                entries: walker.entries,
            });
        }
        if let Some(expected) = expected {
            let actual: BTreeSet<&str> = result
                .iter()
                .flat_map(|r| r.entries.iter().map(|e| e.path.as_str()))
                .collect();
            if let Some(path) = expected.keys().find(|path| !actual.contains(path.as_str())) {
                return Err(format!("{path} changed while stoop stored it"));
            }
        }
        Ok(result)
    }

    #[cfg(test)]
    fn walk(
        root: &Path,
        prepared: &[Prepared],
        trace: &Trace,
        expected: Option<&BTreeMap<String, Entry>>,
        store: Option<&Store>,
    ) -> Result<Vec<Root>, String> {
        walk_budget(
            root,
            prepared,
            trace,
            expected,
            store,
            &mut WalkBudget::new(MAX_MANIFEST),
        )
    }

    struct ManifestWriter<W> {
        output: W,
        hash: blake3::Hasher,
        written: usize,
        limit: usize,
    }
    impl<W: Write> Write for ManifestWriter<W> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit.saturating_sub(self.written) {
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "manifest too large",
                ));
            }
            self.output.write_all(bytes)?;
            self.hash.update(bytes);
            self.written += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            self.output.flush()
        }
    }

    fn write_manifest<W: Write>(
        output: W,
        manifest: &Manifest<'_>,
        root: &str,
        limit: usize,
    ) -> Result<String, String> {
        let mut writer = ManifestWriter {
            output,
            hash: blake3::Hasher::new(),
            written: 0,
            limit,
        };
        serde_json::to_writer(&mut writer, manifest).map_err(|error| {
            if error.io_error_kind() == Some(io::ErrorKind::FileTooLarge) {
                format!("{root}'s manifest exceeds 67108864 bytes")
            } else {
                store_error(error)
            }
        })?;
        Ok(writer.hash.finalize().to_hex().to_string())
    }

    fn capture_routes(
        root: &Path,
        proof_store: &Path,
        outputs: &Path,
        explicit: bool,
        implicit_proof: bool,
        prepared: &[Prepared],
    ) -> Result<PathBuf, String> {
        let proof_now = resolve_route(proof_store).map_err(store_error)?;
        if proof_now != proof_store {
            return Err(store_error("the proof store route changed during the run"));
        }
        let output_now = if !explicit && outputs.starts_with(root) {
            outputs.to_path_buf()
        } else {
            resolve_route(outputs).map_err(store_error)?
        };
        for item in prepared {
            let declared = root.join(&item.root);
            for store in [&proof_now, &output_now] {
                if declared.starts_with(store) {
                    return Err(format!("{} is inside the stoop store", item.root));
                }
                if store.starts_with(&declared) {
                    return Err(format!("{} contains the stoop store", item.root));
                }
            }
        }
        if implicit_proof {
            let repository = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(root)
                .map_err(store_error)?;
            if proof_store != root.join(".stoop") {
                if !explicit
                    && outputs.starts_with(root)
                    && stat_at(&repository, OsStr::new(".stoop"))
                        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFLNK)
                {
                    return Err(format!(
                        "the outputs store {} is reached through a link inside the repository",
                        outputs.display()
                    ));
                }
                return Err(store_error(
                    "the implicit proof store route is not a directory inside the repository",
                ));
            }
            let proof_dir = dir_at(
                &repository,
                OsStr::new(".stoop"),
                true,
                true,
                format_args!("{}", proof_store.display()),
            )
            .map_err(store_error)?;
            if !store_metadata_safe(&proof_dir.metadata().map_err(store_error)?) {
                return Err(store_error(
                    "the implicit proof store is not owned by the effective user or is writable by other users",
                ));
            }
        }
        Ok(output_now)
    }

    pub(super) fn capture_impl(spec: Capture<'_>) -> Result<Captured, String> {
        capture_with_limit(spec, MAX_MANIFEST)
    }

    fn capture_with_limit(spec: Capture<'_>, limit: usize) -> Result<Captured, String> {
        let Capture {
            root,
            proof_store,
            outputs,
            explicit,
            implicit_proof,
            key,
            proof,
            prepared,
            trace,
        } = spec;
        let resolved_outputs = capture_routes(
            root,
            proof_store,
            outputs,
            explicit,
            implicit_proof,
            prepared,
        )?;
        // Snapshot every declared entry, including ignored ones. The latter are not proof outputs.
        let mut budget = WalkBudget::new(limit);
        let snapshot = walk_budget(root, prepared, trace, None, None, &mut budget)?;
        let expected: BTreeMap<String, Entry> = snapshot
            .into_iter()
            .flat_map(|r| r.entries)
            .map(|entry| (entry.path.clone(), entry))
            .collect();
        for output in &proof.outputs {
            if prepared
                .iter()
                .any(|r| Path::new(&output.path).starts_with(&r.root))
                && expected
                    .get(&output.path)
                    .is_none_or(|entry| entry.id != output.id)
            {
                return Err(format!("{} changed while stoop stored it", output.path));
            }
        }
        let store = Store::open(root, proof_store, &resolved_outputs, explicit)?;
        budget.second = true;
        let roots = walk_budget(
            root,
            prepared,
            trace,
            Some(&expected),
            Some(&store),
            &mut budget,
        )?;
        let entries = roots.iter().map(|r| r.entries.len() as u64).sum();
        let bytes = roots
            .iter()
            .flat_map(|r| &r.entries)
            .filter_map(|e| e.size)
            .sum();
        let mut file = temp(&store.tmp).map_err(store_error)?;
        let manifest = Manifest {
            format: "stoop.outputs/1",
            key,
            core: proof.core(),
            roots,
        };
        let hash = write_manifest(
            &mut file.file,
            &manifest,
            &prepared.last().expect("roots exist").root,
            MAX_MANIFEST,
        )?;
        store.install(file, &hash, true)?;
        Ok(Captured {
            restore: Restore {
                v: 1,
                roots: prepared.iter().map(|r| r.root.clone()).collect(),
                manifest: format!("m-{hash}"),
                entries,
                bytes,
                mac: None,
            },
            _lock: store.lock,
        })
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        struct Fixture(PathBuf);
        impl Fixture {
            fn new() -> Self {
                let path = std::env::temp_dir().join(format!(
                    "stoop-capture-unit-{}-{}",
                    std::process::id(),
                    NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
                ));
                fs::create_dir_all(&path).unwrap();
                Self(fs::canonicalize(path).unwrap())
            }
            fn prepared(&self) -> Vec<Prepared> {
                prepare(&self.0, &["out".into()]).unwrap()
            }
            fn trace(&self) -> Trace {
                let mut trace = Trace::default();
                trace.created_dirs.push(self.0.join("out"));
                trace
            }
            fn proof() -> Proof {
                serde_json::from_str(r#"{"created":1,"argv":[],"env":{},"inputs":[]}"#).unwrap()
            }
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        #[test]
        fn mutant_accepting_overlong_or_overdeep_declarations_is_refused() {
            let fixture = Fixture::new();
            let long = "x".repeat(4097);
            let error = declarations(&[long], None, &fixture.0, &fixture.0, &[]).unwrap_err();
            assert!(error.ends_with("exceeds 4096 UTF-8 bytes"), "{error}");
            let deep = vec!["x"; 256].join("/");
            let error = declarations(&[deep], None, &fixture.0, &fixture.0, &[]).unwrap_err();
            assert!(error.ends_with("exceeds 255 path components"), "{error}");
            let at_length = "x".repeat(4096);
            assert_eq!(
                declarations(
                    std::slice::from_ref(&at_length),
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[]
                )
                .unwrap(),
                vec![at_length]
            );
            let at_depth = vec!["x"; 255].join("/");
            assert_eq!(
                declarations(
                    std::slice::from_ref(&at_depth),
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[]
                )
                .unwrap(),
                vec![at_depth]
            );
        }

        #[test]
        fn mutant_materializing_missing_prefixes_before_budget_loses_bound() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("existing")).unwrap();
            let name = "existing/a/b/out";
            let prepared = prepare(&fixture.0, &[name.into()]).unwrap();
            assert_eq!(prepared[0].first_missing_ancestor, Some(1));
            fs::create_dir_all(fixture.0.join(name)).unwrap();
            let mut trace = Trace::default();
            for dir in ["existing/a", "existing/a/b", name] {
                trace.created_dirs.push(fixture.0.join(dir));
            }
            let roots = walk(&fixture.0, &prepared, &trace, None, None).unwrap();
            assert_eq!(roots[0].ancestors, ["existing/a", "existing/a/b"]);
            let base = std::mem::size_of::<Root>() * 2
                + name.len() * 2
                + name.len() * 5
                + 2
                + std::mem::size_of::<Entry>() * 2
                + 128;
            let ancestor_cost: usize = ["existing/a", "existing/a/b"]
                .iter()
                .map(|path| path.len() * 2 + std::mem::size_of::<String>() * 2)
                .sum();
            let mut budget = WalkBudget::new(base + ancestor_cost - 1);
            match walk_budget(&fixture.0, &prepared, &trace, None, None, &mut budget) {
                Err(error) => {
                    assert_eq!(error, format!("{name}'s manifest exceeds 67108864 bytes"))
                }
                Ok(_) => panic!("ancestor prefixes exceeded the budget"),
            }
        }

        #[test]
        fn mutant_resolving_implicit_store_components_follows_a_link() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let prepared = fixture.prepared();
            let proof_store = fixture.0.join("proofs");
            let alias = fixture.0.join("alias");
            std::os::unix::fs::symlink(&outside.0, &alias).unwrap();
            let outputs = alias.join("outputs");
            let route = capture_routes(&fixture.0, &proof_store, &outputs, false, false, &prepared)
                .unwrap();
            assert_eq!(route, outputs);
            match Store::open(&fixture.0, &proof_store, &route, false) {
                Err(error) => assert!(error.contains("link"), "{error}"),
                Ok(_) => panic!("implicit output store followed a link"),
            }
            assert!(!outside.0.join("outputs").exists());
        }

        #[test]
        fn linked_default_proof_store_reports_link_and_stores_no_outputs() {
            let fixture = Fixture::new();
            let outside = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let link = fixture.0.join(".stoop");
            std::os::unix::fs::symlink(&outside.0, &link).unwrap();
            let outputs = link.join("outputs");
            let result = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &outside.0,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &Fixture::proof(),
                prepared: &prepared,
                trace: &fixture.trace(),
            });
            match result {
                Err(error) => assert_eq!(
                    error,
                    format!(
                        "the outputs store {} is reached through a link inside the repository",
                        outputs.display()
                    )
                ),
                Ok(_) => panic!("a linked default proof store was accepted"),
            }
            assert!(!outside.0.join("outputs").exists());
        }

        #[test]
        fn mutant_checking_root_type_only_before_walker_accepts_wrong_type() {
            let fixture = Fixture::new();
            let path = fixture.0.join("out");
            std::os::unix::fs::symlink("out", &path).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            let mut count = 0;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: false,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
            };
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("out is a symbolic link".into())
            );
            fs::remove_file(&path).unwrap();
            fs::write(&path, b"not a created directory").unwrap();
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("the run did not create out".into())
            );
        }

        #[test]
        fn mutant_echoing_malformed_restore_environment_leaks_value() {
            let fixture = Fixture::new();
            let raw = OsString::from_vec(b"private-value-\xff".to_vec());
            let error = declarations(&[], Some(&raw), &fixture.0, &fixture.0, &[]).unwrap_err();
            assert_eq!(error, "STOOP_RESTORE is not valid UTF-8");
            assert!(!error.contains("private-value"));
        }

        #[test]
        fn mutant_accepting_writable_implicit_proof_store_is_refused() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let proof_store = fixture.0.join(".stoop");
            fs::create_dir(&proof_store).unwrap();
            fs::set_permissions(&proof_store, fs::Permissions::from_mode(0o770)).unwrap();
            let outputs = fixture.0.join("outputs");
            let result = capture_routes(&fixture.0, &proof_store, &outputs, true, true, &prepared);
            match result {
                Err(error) => assert!(error.contains("implicit proof store"), "{error}"),
                Ok(_) => panic!("a group-writable implicit proof store was accepted"),
            }
            assert!(!outputs.exists());
        }

        #[test]
        fn mutant_following_absence_ancestor_link_is_a_usage_error() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("existing")).unwrap();
            fs::write(fixture.0.join("existing/out"), "old").unwrap();
            std::os::unix::fs::symlink("existing", fixture.0.join("alias")).unwrap();
            let error = prepare(&fixture.0, &["alias/out".into()]).unwrap_err();
            assert_eq!(
                error,
                PrepareError::Usage("--restore alias/out: alias is a link".into())
            );
            std::os::unix::fs::symlink("existing", fixture.0.join("out")).unwrap();
            assert_eq!(
                prepare(&fixture.0, &["out".into()]).unwrap_err(),
                PrepareError::Usage("--restore out: out is a link".into())
            );
        }

        #[test]
        fn mutant_accepting_symlink_as_declared_root_is_refused() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            let path = fixture.0.join("out");
            std::os::unix::fs::symlink("out", &path).unwrap();
            let mut trace = Trace::default();
            trace.written.insert(path);
            match walk(&fixture.0, &prepared, &trace, None, None) {
                Err(error) => assert_eq!(error, "out is a symbolic link"),
                Ok(_) => panic!("a symbolic-link root was captured"),
            }
        }

        #[test]
        fn non_directory_store_route_is_left_for_capture_refusal() {
            let fixture = Fixture::new();
            let file = fixture.0.join("file");
            fs::write(&file, "x").unwrap();
            let path = file.join("store");
            assert_eq!(resolve_route(&path).unwrap(), path);
        }

        #[test]
        fn mutant_skipping_store_route_recheck_writes_inside_output() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("safe")).unwrap();
            std::os::unix::fs::symlink("safe", fixture.0.join("alias")).unwrap();
            let output_store = fixture.0.join("alias/cache");
            assert_eq!(
                resolve_route(&output_store).unwrap(),
                fixture.0.join("safe/cache")
            );
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::remove_file(fixture.0.join("alias")).unwrap();
            std::os::unix::fs::symlink("out", fixture.0.join("alias")).unwrap();
            let proof = Fixture::proof();
            let result = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &fixture.0.join(".stoop"),
                outputs: &output_store,
                explicit: true,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            });
            match result {
                Err(error) => assert_eq!(error, "out contains the stoop store"),
                Ok(_) => panic!("overlapping output store was accepted"),
            }
            assert!(!fixture.0.join("out/cache").exists());
        }

        #[test]
        fn mutant_reusing_group_writable_store_object_is_refused() {
            let fixture = Fixture::new();
            let store_path = fixture.0.join("outputs");
            let store =
                Store::open(&fixture.0, &fixture.0.join("proofs"), &store_path, true).unwrap();
            let hash = blake3::hash(b"bytes").to_hex().to_string();
            let mut first = temp(&store.tmp).unwrap();
            first.file.write_all(b"bytes").unwrap();
            store.install(first, &hash, false).unwrap();
            let object = store_path
                .join("v1/objects")
                .join(&hash[..2])
                .join(&hash[2..]);
            fs::set_permissions(&object, fs::Permissions::from_mode(0o666)).unwrap();
            let mut next = temp(&store.tmp).unwrap();
            next.file.write_all(b"bytes").unwrap();
            let error = store.install(next, &hash, false).unwrap_err();
            assert!(error.contains("writable by other users"), "{error}");
        }

        #[test]
        fn mutant_dropping_store_owner_check_accepts_foreign_owner() {
            assert!(store_owner_mode_safe(100, 0o700, 100));
            assert!(!store_owner_mode_safe(101, 0o700, 100));
            assert!(!store_owner_mode_safe(100, 0o720, 100));
            assert!(!store_owner_mode_safe(100, 0o702, 100));
        }

        #[test]
        fn mutant_accepting_group_writable_store_directory_is_refused() {
            let fixture = Fixture::new();
            let path = fixture.0.join("unsafe");
            fs::create_dir(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o770)).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            match private_dir(&parent, "unsafe", format_args!("{}", path.display())) {
                Err(error) => assert_eq!(error, "writable"),
                Ok(_) => panic!("writable store directory was accepted"),
            }
        }

        #[test]
        fn overlapping_roots_are_detected_even_with_an_intervening_name() {
            let fixture = Fixture::new();
            let store = fixture.0.join(".stoop");
            let error = declarations(
                &["a".into(), "a-foo".into(), "a/b".into()],
                None,
                &fixture.0,
                &fixture.0,
                &[store.as_path()],
            )
            .unwrap_err();
            assert_eq!(error, "--restore a/b: overlaps a");
        }

        #[test]
        fn mutant_dropping_reverse_store_check_accepts_a_containing_root() {
            let fixture = Fixture::new();
            let default_store = fixture.0.join("store");
            let nested_store = fixture.0.join("out/cache");
            for (store, outputs) in [
                (&nested_store, &default_store),
                (&default_store, &nested_store),
            ] {
                let error = declarations(
                    &["out".into()],
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[store.as_path(), outputs.as_path()],
                )
                .unwrap_err();
                assert_eq!(error, "--restore out: contains the stoop store");
                let error = declarations(
                    &["out/cache/item".into()],
                    None,
                    &fixture.0,
                    &fixture.0,
                    &[store.as_path(), outputs.as_path()],
                )
                .unwrap_err();
                assert_eq!(error, "--restore out/cache/item: is inside the stoop store");
            }
        }

        #[test]
        fn mutant_dropping_absence_check_accepts_an_existing_root() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("out")).unwrap();
            match prepare(&fixture.0, &["out".into()]) {
                Err(error) => assert_eq!(
                    error,
                    PrepareError::Refusal("out existed before the run".into())
                ),
                Ok(_) => panic!("the existing root was accepted"),
            }
        }

        #[test]
        fn mutant_unreadable_outputs_reported_as_changed() {
            for directory in [false, true] {
                let fixture = Fixture::new();
                let prepared = fixture.prepared();
                fs::create_dir(fixture.0.join("out")).unwrap();
                let path = fixture.0.join("out/a");
                if directory {
                    fs::create_dir(&path).unwrap();
                } else {
                    fs::write(&path, "x").unwrap();
                }
                fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
                let result = walk(&fixture.0, &prepared, &fixture.trace(), None, None);
                fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                match result {
                    Err(error) => {
                        assert!(error.starts_with("out/a could not be read: "), "{error}")
                    }
                    Ok(_) => panic!("the unreadable output was accepted"),
                }
            }
        }

        #[test]
        fn mutant_following_links_accepts_an_external_target() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            std::os::unix::fs::symlink("/etc", fixture.0.join("out/link")).unwrap();
            match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                Err(error) => assert_eq!(error, "out/link is a link that leaves out"),
                Ok(_) => panic!("the external link was accepted"),
            }
        }

        #[test]
        fn mutant_dropping_reserved_name_check_accepts_nested_git() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir_all(fixture.0.join("out/vendor/.git")).unwrap();
            match walk(&fixture.0, &prepared, &fixture.trace(), None, None) {
                Err(error) => assert_eq!(error, "out/vendor/.git is a reserved name"),
                Ok(_) => panic!("the reserved name was accepted"),
            }
        }

        #[test]
        fn invalid_utf8_capture_guard_is_after_the_recorders_stronger_refusal() {
            let fixture = Fixture::new();
            let parent = File::open(&fixture.0).unwrap();
            let invalid = OsString::from_vec(vec![b'n', 0xff]);
            let mut count = 0;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: true,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
            };
            let error = walker
                .visit(&parent, &invalid, "out/n�".into())
                .unwrap_err();
            assert!(error.ends_with("is not valid UTF-8"), "{error}");
        }

        #[test]
        fn mutant_skipping_recorded_id_comparison_refuses_changed_file() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), "new").unwrap();
            let mut proof = Fixture::proof();
            proof.outputs.push(crate::input::Input {
                path: "out/a".into(),
                id: format!("f:{}", blake3::hash(b"old").to_hex()),
                oid: None,
                oid_basis: None,
            });
            let error = match capture_impl(Capture {
                root: &fixture.0,
                proof_store: &fixture.0.join(".stoop"),
                outputs: &fixture.0.join(".stoop/outputs"),
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            }) {
                Err(error) => error,
                Ok(_) => panic!("changed file was captured"),
            };
            assert_eq!(error, "out/a changed while stoop stored it");
        }

        #[test]
        fn mutant_skipping_ignored_snapshot_comparison_refuses_changed_file() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), "old").unwrap();
            let trace = fixture.trace();
            let first = walk(&fixture.0, &prepared, &trace, None, None).unwrap();
            let expected = first
                .iter()
                .flat_map(|root| &root.entries)
                .map(|entry| (entry.path.clone(), entry.clone()))
                .collect();
            fs::write(fixture.0.join("out/a"), "new").unwrap();
            let error = match walk(&fixture.0, &prepared, &trace, Some(&expected), None) {
                Err(error) => error,
                Ok(_) => panic!("changed ignored file was captured"),
            };
            assert_eq!(error, "out/a changed while stoop stored it");
        }

        #[test]
        fn entry_and_manifest_limits_fail_at_the_boundaries() {
            let fixture = Fixture::new();
            fs::create_dir(fixture.0.join("out")).unwrap();
            let parent = File::open(&fixture.0).unwrap();
            let mut count = MAX_ENTRIES;
            let mut bytes = 0;
            let mut budget = WalkBudget::new(MAX_MANIFEST);
            let mut walker = Walk {
                root: "out",
                root_made_dir: true,
                root_written: true,
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
                budget: &mut budget,
            };
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("out holds more than 262144 entries".into())
            );
            fs::write(fixture.0.join("out/a"), "").unwrap();
            fs::write(fixture.0.join("out/b"), "").unwrap();
            let directory = File::open(fixture.0.join("out")).unwrap();
            assert_eq!(
                names(&directory, 1, &mut budget).unwrap_err().kind(),
                io::ErrorKind::FileTooLarge
            );
            let manifest = Manifest {
                format: "stoop.outputs/1",
                key: "k",
                core: "p-test".into(),
                roots: vec![Root {
                    root: "out".into(),
                    ancestors: vec![],
                    entries: vec![],
                }],
            };
            assert_eq!(
                write_manifest(Vec::new(), &manifest, "out", 8),
                Err("out's manifest exceeds 67108864 bytes".into())
            );
        }

        #[test]
        fn mutant_unbounded_walk_retains_many_long_names_before_manifest_limit() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            let root = fixture.0.join("out");
            fs::create_dir(&root).unwrap();
            for index in 0..80 {
                fs::write(root.join(format!("{index:03}{}", "x".repeat(180))), "").unwrap();
            }
            let proof = Fixture::proof();
            let outputs = fixture.0.join(".stoop/outputs");
            let result = capture_with_limit(
                Capture {
                    root: &fixture.0,
                    proof_store: &fixture.0.join(".stoop"),
                    outputs: &outputs,
                    explicit: false,
                    implicit_proof: true,
                    key: "k",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                },
                8192,
            );
            match result {
                Err(error) => assert_eq!(error, "out's manifest exceeds 67108864 bytes"),
                Ok(_) => panic!("an over-budget walk was captured"),
            }
            assert!(
                !outputs.exists(),
                "capture must refuse before opening the store"
            );
        }

        #[test]
        fn mutant_removing_or_changing_new_directory_after_hostile_umask() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "outputs::unix::tests::strict_umask_helper",
                    "--ignored",
                ])
                .env("STOOP_TEST_STRICT_UMASK_CHILD", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        #[test]
        #[ignore = "run in an isolated child process"]
        fn strict_umask_helper() {
            assert_eq!(
                std::env::var("STOOP_TEST_STRICT_UMASK_CHILD").as_deref(),
                Ok("1")
            );
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), b"hi").unwrap();
            let proof = Fixture::proof();
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let sentinel = fixture.0.join("sentinel");
            fs::write(&sentinel, "untouched").unwrap();
            fs::set_permissions(&sentinel, fs::Permissions::from_mode(0o640)).unwrap();
            for mask in [0o777, 0o100] {
                // SAFETY: this runs in a separate test process with no other test threads.
                let old = unsafe { libc::umask(mask) };
                let result = capture_impl(Capture {
                    root: &fixture.0,
                    proof_store: &store,
                    outputs: &outputs,
                    explicit: false,
                    implicit_proof: true,
                    key: "k",
                    proof: &proof,
                    prepared: &prepared,
                    trace: &fixture.trace(),
                });
                // SAFETY: restore this process's own umask after capture.
                unsafe {
                    libc::umask(old);
                }
                match result {
                    Err(error) => {
                        assert!(error.contains("umask removed owner permissions"), "{error}");
                        assert!(
                            error.contains(&format!(
                                "an empty directory was left at {}",
                                store.display()
                            )),
                            "{error}"
                        );
                    }
                    Ok(_) => panic!("hostile umask unexpectedly allowed capture"),
                }
                assert_eq!(
                    u64::from(fs::metadata(&store).unwrap().mode() & 0o777),
                    0o700u64 & !u64::from(mask)
                );
                fs::set_permissions(&store, fs::Permissions::from_mode(0o700)).unwrap();
                fs::remove_dir(&store).unwrap();
            }
            assert_eq!(fs::metadata(&sentinel).unwrap().mode() & 0o777, 0o640);
        }

        #[test]
        fn manifest_is_bound_to_the_proof_and_the_store_is_private() {
            let fixture = Fixture::new();
            let prepared = fixture.prepared();
            fs::create_dir(fixture.0.join("out")).unwrap();
            fs::write(fixture.0.join("out/a"), b"hi").unwrap();
            let mut proof = Fixture::proof();
            proof.outputs.push(crate::input::Input {
                path: "out/a".into(),
                id: format!("f:{}", blake3::hash(b"hi").to_hex()),
                oid: None,
                oid_basis: None,
            });
            let store = fixture.0.join(".stoop");
            let outputs = store.join("outputs");
            let captured = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                implicit_proof: true,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            })
            .unwrap();
            assert_eq!((captured.restore.entries, captured.restore.bytes), (2, 2));
            let manifest_hash = captured.restore.manifest.strip_prefix("m-").unwrap();
            let manifest = outputs
                .join("v1/manifests")
                .join(&manifest_hash[..2])
                .join(format!("{}.json", &manifest_hash[2..]));
            let raw = fs::read(&manifest).unwrap();
            assert_eq!(blake3::hash(&raw).to_hex().as_str(), manifest_hash);
            let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            assert_eq!(value["core"], proof.core());
            let object_hash = blake3::hash(b"hi").to_hex().to_string();
            let object = outputs
                .join("v1/objects")
                .join(&object_hash[..2])
                .join(&object_hash[2..]);
            assert_eq!(fs::read(&object).unwrap(), b"hi");
            for path in [&outputs, &outputs.join("v1"), &manifest, &object] {
                assert_eq!(
                    fs::metadata(path).unwrap().mode() & 0o077,
                    0,
                    "{}",
                    path.display()
                );
            }
        }

        #[test]
        fn output_store_owner_and_unwritable_path_refuse_capture() {
            let fixture = Fixture::new();
            let first = fixture.0.join("first");
            let second = fixture.0.join("second");
            let outputs = fixture.0.join("shared");
            let store = Store::open(&fixture.0, &first, &outputs, true).unwrap();
            drop(store);
            match Store::open(&fixture.0, &second, &outputs, true) {
                Err(error) => assert_eq!(error, "the outputs store belongs to another proof store"),
                Ok(_) => panic!("the other store was accepted"),
            }
            let blocked = fixture.0.join("file");
            fs::write(&blocked, "file").unwrap();
            match Store::open(&fixture.0, &first, &blocked.join("nested"), true) {
                Err(error) => assert!(error.starts_with("could not write the outputs store:")),
                Ok(_) => panic!("the file was accepted as a directory"),
            }
        }
    }
}

#[cfg(unix)]
pub fn capture(spec: Capture<'_>) -> Result<Captured, String> {
    unix::capture_impl(spec)
}

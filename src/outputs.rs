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
pub struct Prepared {
    root: String,
    absent_ancestors: Vec<String>,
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
    pub key: &'a str,
    pub proof: &'a Proof,
    pub prepared: &'a [Prepared],
    pub trace: &'a Trace,
}

/// Resolve declarations lexically. No files are opened or created here.
pub fn declarations(
    flags: &[String],
    environment: Option<&OsStr>,
    cwd: &Path,
    root: &Path,
    stores: &[&Path],
) -> Result<Vec<String>, String> {
    let mut values = flags.to_vec();
    if let Some(raw) = environment {
        let text = raw
            .to_str()
            .ok_or_else(|| format!("--restore {}: is not valid UTF-8", raw.to_string_lossy()))?;
        values.extend(
            text.split('\n')
                .filter(|line| !line.is_empty())
                .map(str::to_owned),
        );
    }
    let mut roots = Vec::new();
    for value in values {
        let path = absolutize(cwd, Path::new(&value));
        let error = |reason: &str| format!("--restore {}: {reason}", crate::run::safe(&value));
        let rel = path
            .strip_prefix(root)
            .map_err(|_| error("is outside the repository"))?;
        if rel.as_os_str().is_empty() {
            return Err(error("is the repository root"));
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

/// Record absence before the command is launched. A pre-existing root is never captured.
pub fn prepare(root: &Path, roots: &[String]) -> Result<Vec<Prepared>, String> {
    let mut prepared = Vec::with_capacity(roots.len());
    for name in roots {
        let mut path = PathBuf::new();
        let mut absent_ancestors = Vec::new();
        let parts: Vec<_> = Path::new(name).components().collect();
        for part in &parts[..parts.len() - 1] {
            path.push(part.as_os_str());
            match std::fs::symlink_metadata(root.join(&path)) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("{} is a link", path.display()));
                }
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    absent_ancestors.push(path.to_string_lossy().into_owned());
                }
                Err(error) => return Err(format!("{} could not be read: {error}", path.display())),
            }
        }
        match std::fs::symlink_metadata(root.join(name)) {
            Ok(_) => return Err(format!("{name} existed before the run")),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(format!("{name} could not be read: {error}")),
        }
        prepared.push(Prepared {
            root: name.clone(),
            absent_ancestors,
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
            // SAFETY: the newly created name is resolved relative to the open parent and
            // no symbolic link is followed, even if another process replaces the name.
            if unsafe {
                libc::fchmodat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    0o700,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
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

    fn dir_at(parent: &File, name: &OsStr, create: bool, nofollow: bool) -> io::Result<File> {
        let flags =
            libc::O_RDONLY | libc::O_DIRECTORY | if nofollow { libc::O_NOFOLLOW } else { 0 };
        match open_at(parent, name, flags, 0) {
            Ok(file) => Ok(file),
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                let made = mkdir_at(parent, name)?;
                let file = open_at(parent, name, flags, 0)?;
                if made {
                    let metadata = file.metadata()?;
                    // SAFETY: geteuid reads the effective user of this process.
                    let owner = unsafe { libc::geteuid() };
                    if !metadata.is_dir() || metadata.uid() != owner {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "new outputs store directory is not owned by the effective user",
                        ));
                    }
                    // SAFETY: file is the directory just opened.
                    if unsafe { libc::fchmod(file.as_raw_fd(), 0o700) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    file.sync_all()?;
                }
                Ok(file)
            }
            Err(error) => Err(error),
        }
    }

    fn private_dir(parent: &File, name: &str) -> Result<File, String> {
        let dir = dir_at(parent, OsStr::new(name), true, true).map_err(store_error)?;
        if dir.metadata().map_err(store_error)?.mode() & 0o022 != 0 {
            return Err("writable".into());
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
                let nofollow = !explicit && current.starts_with(root) && current != root;
                dir = match dir_at(&dir, name, true, nofollow) {
                    Ok(next) => next,
                    Err(_error)
                        if nofollow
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
            if dir.metadata().map_err(store_error)?.mode() & 0o022 != 0 {
                return Err(writable());
            }
            let sub = |parent: &File, name: &str| {
                private_dir(parent, name).map_err(|error| {
                    if error == "writable" {
                        writable()
                    } else {
                        error
                    }
                })
            };
            let v1 = sub(&dir, "v1")?;
            let objects = sub(&v1, "objects")?;
            let manifests = sub(&v1, "manifests")?;
            let tmp = sub(&v1, "tmp")?;
            let lock_file = match new_file(&v1, OsStr::new("lock")) {
                Ok(f) => f,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    private_file(&v1, OsStr::new("lock"), libc::O_RDWR).map_err(store_error)?
                }
                Err(error) => return Err(store_error(error)),
            };
            if lock_file.metadata().map_err(store_error)?.mode() & 0o022 != 0 {
                return Err(writable());
            }
            lock(&lock_file, true).map_err(store_error)?;
            fs::create_dir_all(proof_store).map_err(store_error)?;
            let owner = fs::canonicalize(proof_store).map_err(store_error)?;
            match new_file(&v1, OsStr::new("owner")) {
                Ok(mut file) => {
                    file.write_all(owner.as_os_str().as_bytes())
                        .map_err(store_error)?;
                    file.sync_all().map_err(store_error)?;
                    v1.sync_all().map_err(store_error)?;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let mut file = private_file(&v1, OsStr::new("owner"), libc::O_RDONLY)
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
            let shard = private_dir(parent, &hash[..2]).map_err(|error| {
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
            match private_file(&shard, OsStr::new(&name), libc::O_RDONLY) {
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

    fn names(dir: &File, remaining: usize) -> io::Result<Vec<OsString>> {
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
        expected: Option<&'a BTreeMap<String, Entry>>,
        store: Option<&'a Store>,
        entries: Vec<Entry>,
        count: &'a mut u64,
        bytes: &'a mut u64,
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
            let stat = stat_at(parent, name).map_err(|error| output_error(&path, error))?;
            let kind = stat.st_mode & libc::S_IFMT;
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
            self.entries.push(entry);
            if kind == libc::S_IFDIR {
                let dir = dir_at(parent, name, false, true)
                    .map_err(|error| output_error(&path, error))?;
                let meta = dir.metadata().map_err(|error| output_error(&path, error))?;
                if meta.dev() as u128 != stat.st_dev as u128
                    || meta.ino() as u128 != stat.st_ino as u128
                {
                    return Err(changed());
                }
                let children =
                    names(&dir, (MAX_ENTRIES - *self.count) as usize).map_err(|error| {
                        if error.kind() == io::ErrorKind::FileTooLarge {
                            format!("{} holds more than 262144 entries", self.root)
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

    fn walk(
        root: &Path,
        prepared: &[Prepared],
        trace: &Trace,
        expected: Option<&BTreeMap<String, Entry>>,
        store: Option<&Store>,
    ) -> Result<Vec<Root>, String> {
        let root_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(root)
            .map_err(store_error)?;
        let mut count = 0;
        let mut bytes = 0;
        let mut result = Vec::with_capacity(prepared.len());
        for item in prepared {
            let physical = root.join(&item.root);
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
                    parent = match dir_at(&parent, part.as_os_str(), false, true) {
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
            let stat = stat_at(&parent, name).map_err(|error| {
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) {
                    format!("the run did not create {}", item.root)
                } else {
                    output_error(&item.root, error)
                }
            })?;
            if if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                !made_dir
            } else {
                !written
            } {
                return Err(format!("the run did not create {}", item.root));
            }
            let mut walker = Walk {
                root: &item.root,
                expected,
                store,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
            };
            walker.visit(&parent, name, item.root.clone())?;
            walker.entries.sort_by(|a, b| a.path.cmp(&b.path));
            let ancestors = item
                .absent_ancestors
                .iter()
                .filter(|name| trace.created_dirs.contains(&root.join(name)))
                .cloned()
                .collect();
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

    pub(super) fn capture_impl(spec: Capture<'_>) -> Result<Captured, String> {
        let Capture {
            root,
            proof_store,
            outputs,
            explicit,
            key,
            proof,
            prepared,
            trace,
        } = spec;
        // Snapshot every declared entry, including ignored ones. The latter are not proof outputs.
        let snapshot = walk(root, prepared, trace, None, None)?;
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
        let store = Store::open(root, proof_store, outputs, explicit)?;
        let roots = walk(root, prepared, trace, Some(&expected), Some(&store))?;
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
                Err(error) => assert_eq!(error, "out existed before the run"),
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
            let mut walker = Walk {
                root: "out",
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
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
            let mut walker = Walk {
                root: "out",
                expected: None,
                store: None,
                entries: Vec::new(),
                count: &mut count,
                bytes: &mut bytes,
            };
            assert_eq!(
                walker.visit(&parent, OsStr::new("out"), "out".into()),
                Err("out holds more than 262144 entries".into())
            );
            fs::write(fixture.0.join("out/a"), "").unwrap();
            fs::write(fixture.0.join("out/b"), "").unwrap();
            let directory = File::open(fixture.0.join("out")).unwrap();
            assert_eq!(
                names(&directory, 1).unwrap_err().kind(),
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
        fn mutant_removing_preopen_chmod_breaks_strict_umask() {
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
            // SAFETY: this runs in a separate test process with no other test threads.
            let old = unsafe { libc::umask(0o777) };
            let result = capture_impl(Capture {
                root: &fixture.0,
                proof_store: &store,
                outputs: &outputs,
                explicit: false,
                key: "k",
                proof: &proof,
                prepared: &prepared,
                trace: &fixture.trace(),
            });
            // SAFETY: restore this process's own umask after capture.
            unsafe {
                libc::umask(old);
            }
            let captured = result.unwrap_or_else(|error| panic!("{error}"));
            let hash = captured.restore.manifest.strip_prefix("m-").unwrap();
            let manifest = outputs
                .join("v1/manifests")
                .join(&hash[..2])
                .join(format!("{}.json", &hash[2..]));
            assert_eq!(fs::metadata(&outputs).unwrap().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(&manifest).unwrap().mode() & 0o777, 0o600);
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

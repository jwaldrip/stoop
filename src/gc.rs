#[cfg(not(windows))]
use std::path::Path;

#[cfg(unix)]
const DEFAULT_MAX_SIZE: u64 = 256 * 1024 * 1024;

#[cfg(not(windows))]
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

#[cfg(unix)]
mod unix {
    use super::{Path, DEFAULT_MAX_SIZE};
    use crate::proof;
    use serde_json::Value;
    use std::ffi::{CStr, CString, OsStr, OsString};
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_ID: AtomicU64 = AtomicU64::new(0);

    // The callbacks exist only in test builds, to exercise races at deterministic boundaries.
    #[cfg(test)]
    type TestHook = Box<dyn FnMut(&str)>;

    #[cfg(test)]
    thread_local! {
        static TEST_HOOK: std::cell::RefCell<Option<TestHook>> =
            const { std::cell::RefCell::new(None) };
    }

    #[cfg(test)]
    #[allow(dead_code)] // The integration test includes this module; the binary test does not use it.
    pub(crate) fn set_test_hook(hook: impl FnMut(&str) + 'static) {
        TEST_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    #[cfg(test)]
    fn test_hook(phase: &str) {
        TEST_HOOK.with(|slot| {
            if let Some(hook) = slot.borrow_mut().as_mut() {
                hook(phase);
            }
        });
    }

    fn invalid(message: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, message)
    }

    fn name_cstr(name: &OsStr) -> io::Result<CString> {
        CString::new(name.as_bytes()).map_err(|_| invalid("invalid directory entry"))
    }

    fn open_at(parent: &File, name: &OsStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
        let name = name_cstr(name)?;
        // SAFETY: parent is live, name is NUL terminated, and openat returns an owned descriptor.
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                mode as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn stat_at(parent: &File, name: &OsStr) -> io::Result<libc::stat> {
        let name = name_cstr(name)?;
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the pointers are valid, and fstatat initializes stat on success.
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
        Ok(unsafe { stat.assume_init() })
    }

    fn owner() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn check_dir(file: &File, ancestor: bool) -> io::Result<fs::Metadata> {
        let meta = file.metadata()?;
        let trusted_owner = meta.uid() == owner() || (ancestor && meta.uid() == 0);
        let writable = meta.mode() & 0o022 != 0;
        let safe_sticky_ancestor = ancestor && meta.mode() & 0o1000 != 0;
        if !meta.is_dir() || !trusted_owner || (writable && !safe_sticky_ancestor) {
            return Err(invalid("unsafe store directory type, owner or permissions"));
        }
        Ok(meta)
    }

    fn check_file(file: &File) -> io::Result<fs::Metadata> {
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != owner() || meta.mode() & 0o022 != 0 || meta.nlink() != 1
        {
            return Err(invalid(
                "unsafe store file type, owner, permissions or links",
            ));
        }
        Ok(meta)
    }

    #[cfg(test)]
    #[allow(dead_code)]
    pub(crate) fn check_file_for_test(file: &File) -> io::Result<()> {
        check_file(file).map(|_| ())
    }

    #[allow(clippy::unnecessary_cast)] // mode_t differs between Unix platforms.
    fn same_entry(parent: &File, name: &OsStr, file: &File) -> io::Result<()> {
        let stat = stat_at(parent, name)?;
        let meta = file.metadata()?;
        if stat.st_dev as u64 != meta.dev()
            || stat.st_ino as u64 != meta.ino()
            || stat.st_uid != meta.uid()
            || (stat.st_mode as u32 & libc::S_IFMT as u32) != (meta.mode() & libc::S_IFMT as u32)
        {
            return Err(invalid("store entry changed during prune"));
        }
        Ok(())
    }

    struct Link {
        parent: File,
        name: OsString,
        dir: File,
        ancestor: bool,
    }

    struct Store {
        root: File,
        chain: Vec<Link>,
        proofs: Option<File>,
        stats: Option<File>,
        locks: Option<File>,
    }

    fn root_dir() -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open("/")
    }

    fn optional_dir(parent: &File, name: &str) -> io::Result<Option<File>> {
        match open_at(
            parent,
            OsStr::new(name),
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        ) {
            Ok(dir) => {
                check_dir(&dir, false)?;
                same_entry(parent, OsStr::new(name), &dir)?;
                Ok(Some(dir))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn absolute(path: &Path) -> io::Result<PathBuf> {
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else {
            Ok(std::env::current_dir()?.join(path))
        }
    }

    // Check inode identities, rather than a lexical prefix, including the repository's ancestors.
    fn contains_repository(store: &File, repository: &Path) -> io::Result<bool> {
        let repository = fs::canonicalize(repository)?;
        let wanted = store.metadata()?;
        let mut dir = root_dir()?;
        let mut meta = dir.metadata()?;
        if meta.dev() == wanted.dev() && meta.ino() == wanted.ino() {
            return Ok(true);
        }
        for component in repository.components() {
            match component {
                Component::RootDir | Component::CurDir => {}
                Component::Normal(name) => {
                    dir = open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                    meta = dir.metadata()?;
                    if meta.dev() == wanted.dev() && meta.ino() == wanted.ino() {
                        return Ok(true);
                    }
                }
                _ => return Err(invalid("invalid repository path")),
            }
        }
        Ok(false)
    }

    impl Store {
        fn open(path: &Path, repository: &Path) -> io::Result<Self> {
            let path = absolute(path)?;
            let parts: Vec<OsString> = path
                .components()
                .filter_map(|component| match component {
                    Component::RootDir | Component::CurDir => None,
                    Component::Normal(name) => Some(Ok(name.to_os_string())),
                    _ => Some(Err(invalid("store path contains a parent component"))),
                })
                .collect::<io::Result<_>>()?;
            let mut dir = root_dir()?;
            let mut chain = Vec::with_capacity(parts.len());
            for (index, name) in parts.iter().enumerate() {
                let next = open_at(&dir, name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                let ancestor = index + 1 != parts.len();
                check_dir(&next, ancestor)?;
                same_entry(&dir, name, &next)?;
                chain.push(Link {
                    parent: dir,
                    name: name.clone(),
                    dir: next.try_clone()?,
                    ancestor,
                });
                dir = next;
            }
            check_dir(&dir, false)?;
            if contains_repository(&dir, repository)? {
                return Err(invalid("store is the repository root or an ancestor"));
            }
            // Preflight all three before creating locks or changing a proof.
            let proofs = optional_dir(&dir, "proofs")?;
            let stats = optional_dir(&dir, "stats")?;
            let locks = optional_dir(&dir, "locks")?;
            let store = Self {
                root: dir,
                chain,
                proofs,
                stats,
                locks,
            };
            store.verify()?;
            Ok(store)
        }

        fn verify_child(&self, name: &str, child: &Option<File>) -> io::Result<()> {
            match child {
                Some(file) => {
                    check_dir(file, false)?;
                    same_entry(&self.root, OsStr::new(name), file)
                }
                None => match stat_at(&self.root, OsStr::new(name)) {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error),
                    Ok(_) => Err(invalid("store directory appeared during prune")),
                },
            }
        }

        // An uncooperative same-UID process can still rename an already pinned directory
        // between this check and a syscall. Operations remain relative to that inode, but
        // it may then reside outside the selected store, including when creating our own
        // lock or temporary file. These checks cannot make ancestry validation atomic.
        fn verify(&self) -> io::Result<()> {
            for link in &self.chain {
                check_dir(&link.dir, link.ancestor)?;
                same_entry(&link.parent, &link.name, &link.dir)?;
            }
            check_dir(&self.root, false)?;
            self.verify_child("proofs", &self.proofs)?;
            self.verify_child("stats", &self.stats)?;
            self.verify_child("locks", &self.locks)
        }

        fn ensure_locks(&mut self) -> io::Result<()> {
            if self.locks.is_some() {
                return Ok(());
            }
            self.verify()?;
            let name = CString::new("locks").expect("literal");
            // SAFETY: root and name are valid, and mkdirat never follows the final component.
            if unsafe { libc::mkdirat(self.root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error);
                }
            }
            self.locks = optional_dir(&self.root, "locks")?;
            if self.locks.is_none() {
                return Err(invalid("locks directory disappeared"));
            }
            self.verify()
        }

        fn lock_key(&mut self, key: &str) -> io::Result<File> {
            self.ensure_locks()?;
            self.verify()?;
            let locks = self.locks.as_ref().expect("locks opened");
            let name = OsString::from(format!("{}.lock", proof::sanitize(key)));
            let file = open_at(locks, &name, libc::O_RDWR | libc::O_CREAT, 0o600)?;
            check_file(&file)?;
            same_entry(locks, &name, &file)?;
            // Use the same File locking API as Store::lock_key, without blocking writers.
            file.try_lock().map_err(io::Error::from)?;
            self.verify()?;
            check_file(&file)?;
            same_entry(locks, &name, &file)?;
            Ok(file)
        }

        fn verify_lock(&self, key: &str, file: &File) -> io::Result<()> {
            self.verify()?;
            check_file(file)?;
            let locks = self
                .locks
                .as_ref()
                .ok_or_else(|| invalid("locks directory missing"))?;
            same_entry(
                locks,
                OsStr::new(&format!("{}.lock", proof::sanitize(key))),
                file,
            )
        }
    }

    struct DirStream(*mut libc::DIR);
    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: fdopendir returned this stream and it is closed exactly once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }

    fn names(dir: &File) -> io::Result<Vec<OsString>> {
        // A fresh open description avoids sharing a directory offset between scans.
        let fresh = open_at(dir, OsStr::new("."), libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let fd = fresh.into_raw_fd();
        // SAFETY: fd is a newly opened directory descriptor transferred to fdopendir.
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            let error = io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            return Err(error);
        }
        let stream = DirStream(stream);
        let mut result = Vec::new();
        loop {
            extern "C" {
                #[cfg_attr(
                    any(target_vendor = "apple", target_os = "freebsd"),
                    link_name = "__error"
                )]
                #[cfg_attr(
                    any(
                        target_os = "android",
                        target_os = "netbsd",
                        target_os = "openbsd",
                        target_os = "nuttx",
                        target_os = "cygwin",
                        target_env = "newlib"
                    ),
                    link_name = "__errno"
                )]
                #[cfg_attr(
                    any(target_os = "solaris", target_os = "illumos"),
                    link_name = "___errno"
                )]
                #[cfg_attr(target_os = "haiku", link_name = "_errnop")]
                #[cfg_attr(target_os = "aix", link_name = "_Errno")]
                #[cfg_attr(
                    any(
                        target_os = "linux",
                        target_os = "dragonfly",
                        target_os = "hurd",
                        target_os = "redox",
                        target_os = "emscripten",
                        target_os = "fuchsia"
                    ),
                    link_name = "__errno_location"
                )]
                fn stoop_errno_location() -> *mut libc::c_int;
            }
            let errno = unsafe { stoop_errno_location() };
            // SAFETY: errno is thread-local and stream is open until the end of this function.
            let entry = unsafe {
                *errno = 0;
                libc::readdir(stream.0)
            };
            if entry.is_null() {
                let code = unsafe { *errno };
                if code != 0 {
                    return Err(io::Error::from_raw_os_error(code));
                }
                break;
            }
            // SAFETY: d_name is terminated and remains valid until the next readdir.
            let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            if bytes != b"." && bytes != b".." {
                result.push(OsString::from_vec(bytes.to_vec()));
            }
        }
        result.sort();
        Ok(result)
    }

    fn bytes(dir: &File, device: u64) -> io::Result<u64> {
        let mut total = 0u64;
        for name in names(dir)? {
            let stat = match stat_at(dir, &name) {
                Ok(stat) => stat,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if stat.st_uid != owner() {
                return Err(invalid("store entry is not owned by the effective user"));
            }
            if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
                let child = open_at(dir, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
                let meta = check_dir(&child, false)?;
                same_entry(dir, &name, &child)?;
                if meta.dev() != device {
                    return Err(invalid("store crosses a filesystem boundary"));
                }
                total = total.saturating_add(bytes(&child, device)?);
            } else {
                total = total.saturating_add(stat.st_size.max(0) as u64);
            }
        }
        Ok(total)
    }

    fn proof_names(store: &Store) -> io::Result<Vec<OsString>> {
        store.verify()?;
        let Some(dir) = &store.proofs else {
            return Ok(Vec::new());
        };
        Ok(names(dir)?
            .into_iter()
            .filter(|name| name.as_bytes().ends_with(b".json"))
            .collect())
    }

    struct Decoded {
        key: String,
        value: Value,
        digest: blake3::Hash,
        file: File,
    }

    fn decoded(dir: &File, name: &OsStr) -> io::Result<Option<Decoded>> {
        let mut file = open_at(dir, name, libc::O_RDONLY, 0)?;
        check_file(&file)?;
        same_entry(dir, name, &file)?;
        let mut body = Vec::new();
        file.read_to_end(&mut body)?;
        let Some(key) = proof::readable_proof_key(&body) else {
            return Ok(None);
        };
        if name != OsStr::new(&format!("{}.json", proof::sanitize(&key))) {
            return Ok(None);
        }
        let Ok(value) = serde_json::from_slice(&body) else {
            return Ok(None);
        };
        Ok(Some(Decoded {
            key,
            value,
            digest: blake3::hash(&body),
            file,
        }))
    }

    fn newest(value: &Value) -> u64 {
        value["proofs"]
            .as_array()
            .and_then(|proofs| {
                proofs
                    .iter()
                    .filter_map(|proof| proof.get("created").and_then(Value::as_u64))
                    .max()
            })
            .unwrap_or(0)
    }

    fn unlink_at(parent: &File, name: &OsStr) -> io::Result<()> {
        let name = name_cstr(name)?;
        // SAFETY: the directory descriptor and the single-component name are valid.
        if unsafe { libc::unlinkat(parent.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn replace(
        store: &Store,
        key: &str,
        lock: &File,
        name: &OsStr,
        old: &File,
        value: &Value,
    ) -> io::Result<()> {
        let proofs = store
            .proofs
            .as_ref()
            .ok_or_else(|| invalid("proofs directory missing"))?;
        store.verify_lock(key, lock)?;
        same_entry(proofs, name, old)?;
        let mut created = None;
        for _ in 0..32 {
            let id = TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = OsString::from(format!(".stoop-prune-{}-{id}.tmp", std::process::id()));
            match open_at(
                proofs,
                &candidate,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
                0o600,
            ) {
                Ok(file) => {
                    created = Some((candidate, file));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let (temp_name, mut temp) =
            created.ok_or_else(|| invalid("cannot allocate prune temporary file"))?;
        check_file(&temp)?;
        serde_json::to_writer(&mut temp, value).map_err(io::Error::other)?;
        temp.flush()?;
        store.verify_lock(key, lock)?;
        same_entry(proofs, name, old)?;
        same_entry(proofs, &temp_name, &temp)?;
        let from = name_cstr(&temp_name)?;
        let to = name_cstr(name)?;
        // SAFETY: both names are single components under the pinned proofs directory.
        if unsafe {
            libc::renameat(
                proofs.as_raw_fd(),
                from.as_ptr(),
                proofs.as_raw_fd(),
                to.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    // A missing sidecar is safe; an unsafe or substituted sidecar refuses the proof deletion.
    fn sidecar(store: &Store, name: &OsStr) -> io::Result<Option<File>> {
        let Some(stats) = &store.stats else {
            return Ok(None);
        };
        match open_at(stats, name, libc::O_RDONLY, 0) {
            Ok(file) => {
                check_file(&file)?;
                same_entry(stats, name, &file)?;
                Ok(Some(file))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn update(
        store: &mut Store,
        name: &OsStr,
        age: Option<u64>,
        ranked: Option<(u64, blake3::Hash)>,
    ) -> io::Result<usize> {
        store.verify()?;
        let Some(proofs) = &store.proofs else {
            return Ok(0);
        };
        let Some(first) = decoded(proofs, name)? else {
            return Ok(0);
        };
        let key = first.key;
        let lock = store.lock_key(&key)?;
        store.verify_lock(&key, &lock)?;
        #[cfg(test)]
        test_hook("locked");
        let proofs = store
            .proofs
            .as_ref()
            .ok_or_else(|| invalid("proofs directory missing"))?;
        let Some(mut current) = decoded(proofs, name)? else {
            return Ok(0);
        };
        if current.key != key {
            return Err(invalid("proof key changed"));
        }
        if let Some((ranked_newest, ranked_digest)) = ranked {
            if newest(&current.value) != ranked_newest || current.digest != ranked_digest {
                return Ok(0);
            }
        }
        let entries = current.value["proofs"]
            .as_array_mut()
            .expect("validated proof array");
        let before = entries.len();
        if ranked.is_some() {
            entries.clear();
        } else if let Some(age) = age.filter(|age| *age > 0) {
            let now = proof::now();
            entries.retain(|entry| {
                entry
                    .get("created")
                    .and_then(Value::as_u64)
                    .is_some_and(|created| now.saturating_sub(created) <= age)
            });
        }
        let removed = before - entries.len();
        if entries.is_empty() {
            let stats_file = sidecar(store, name)?;
            if let (Some(stats), Some(mut file)) = (&store.stats, stats_file) {
                #[cfg(test)]
                test_hook("sidecar-pinned");
                let mut body = Vec::new();
                file.read_to_end(&mut body)?;
                store.verify_lock(&key, &lock)?;
                check_file(&file)?;
                same_entry(stats, name, &file)?;
                if proof::readable_stats(&body, &key) {
                    unlink_at(stats, name)?;
                }
            }
            store.verify_lock(&key, &lock)?;
            same_entry(proofs, name, &current.file)?;
            unlink_at(proofs, name)?;
        } else if removed > 0 {
            replace(store, &key, &lock, name, &current.file, &current.value)?;
        }
        Ok(removed)
    }

    fn warn(error: impl std::fmt::Display) {
        eprintln!(
            "stoop: prune: {}; continuing",
            crate::safe_workflow(&error.to_string())
        );
    }

    fn size(store: &Store) -> io::Result<u64> {
        store.verify()?;
        bytes(&store.root, store.root.metadata()?.dev())
    }

    pub(super) fn prune(
        path: &Path,
        max_age: Option<u64>,
        max_size: Option<u64>,
        repository: &Path,
    ) {
        let age = max_age.unwrap_or(crate::run::DEFAULT_MAX_AGE);
        let limit = max_size.unwrap_or(DEFAULT_MAX_SIZE);
        let mut store = match Store::open(path, repository) {
            Ok(store) => store,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                eprintln!(
                    "stoop: pruned 0 proofs from {} (0 KiB, now 0 KiB)",
                    crate::safe_workflow(&path.display().to_string())
                );
                return;
            }
            Err(error) => {
                warn(error);
                return;
            }
        };
        let before = match size(&store) {
            Ok(size) => size,
            Err(error) => {
                warn(error);
                return;
            }
        };
        let names = match proof_names(&store) {
            Ok(names) => names,
            Err(error) => {
                warn(error);
                return;
            }
        };
        #[cfg(test)]
        test_hook("listed");
        let mut removed = 0usize;
        for name in names {
            match update(&mut store, &name, Some(age), None) {
                Ok(count) => removed = removed.saturating_add(count),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => warn(error),
            }
        }
        let mut candidates = Vec::new();
        match proof_names(&store) {
            Ok(names) => {
                for name in names {
                    let result = store.proofs.as_ref().map(|dir| decoded(dir, &name));
                    match result {
                        Some(Ok(Some(item))) => {
                            candidates.push((newest(&item.value), name, item.digest))
                        }
                        Some(Ok(None)) => {}
                        Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
                        Some(Err(error)) => warn(error),
                        None => break,
                    }
                }
            }
            Err(error) => {
                warn(error);
                return;
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        #[cfg(test)]
        test_hook("ranked");
        for (ranked_newest, name, digest) in candidates {
            match size(&store) {
                Ok(size) if size <= limit => break,
                Ok(_) => {}
                Err(error) => {
                    warn(error);
                    return;
                }
            }
            match update(&mut store, &name, None, Some((ranked_newest, digest))) {
                Ok(count) => removed = removed.saturating_add(count),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => warn(error),
            }
        }
        let after = match size(&store) {
            Ok(size) => size,
            Err(error) => {
                warn(error);
                return;
            }
        };
        if after > limit {
            let excess = after - limit;
            let excess_kib = excess.div_ceil(1024);
            eprintln!(
                "stoop: store is still {excess_kib} KiB over the {} KiB limit (kept: unrecognized files, locked keys)",
                limit / 1024
            );
        }
        eprintln!(
            "stoop: pruned {removed} proofs from {} ({} KiB, now {} KiB)",
            crate::safe_workflow(&path.display().to_string()),
            before / 1024,
            after / 1024
        );
    }
}

#[cfg(unix)]
pub(crate) fn prune(store_path: &Path, max_age: Option<u64>, max_size: Option<u64>, root: &Path) {
    unix::prune(store_path, max_age, max_size, root);
}

#[cfg(all(unix, test))]
#[allow(unused_imports)]
pub(crate) use unix::{check_file_for_test, set_test_hook};

#[cfg(all(not(unix), not(windows)))]
pub(crate) fn prune(
    _store_path: &Path,
    _max_age: Option<u64>,
    _max_size: Option<u64>,
    _root: &Path,
) {
}

//! Unix host operations rooted at descriptors opened before the observed mount.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

fn component(name: &OsStr) -> io::Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn open_at(parent: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
            mode as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn stat_at(parent: &File, name: &CStr) -> io::Result<libc::stat> {
    let mut stat = std::mem::MaybeUninit::uninit();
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

fn read_link_at(parent: &File, name: &CStr) -> io::Result<OsString> {
    let mut size = 256;
    loop {
        let mut bytes = vec![0u8; size];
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
        if (n as usize) < bytes.len() {
            bytes.truncate(n as usize);
            return Ok(OsString::from_vec(bytes));
        }
        size = size
            .checked_mul(2)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENAMETOOLONG))?;
        if size > 1024 * 1024 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
    }
}

/// The host serializes directory reads, so a dup can safely share and rewind its offset.
fn directory_names(dir: &File) -> io::Result<Vec<OsString>> {
    let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        unsafe {
            libc::close(fd);
        }
        return Err(io::Error::last_os_error());
    }
    struct Stream(*mut libc::DIR);
    impl Drop for Stream {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Stream(stream);
    unsafe {
        libc::rewinddir(stream.0);
    }
    let mut names = Vec::new();
    loop {
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        #[cfg(not(target_os = "macos"))]
        unsafe {
            *libc::__errno_location() = 0;
        }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                return Err(error);
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name != b"." && name != b".." {
            names.push(OsString::from_vec(name.to_vec()));
        }
    }
    Ok(names)
}

/// Reopens a directory for reading by its alias. The object opened must still be the directory
/// that was looked up, or the listing is refused.
fn reopen_readable(alias: &Alias, stat: &libc::stat) -> io::Result<File> {
    let readable = open_at(
        &alias.parent,
        &alias.name,
        libc::O_RDONLY | libc::O_DIRECTORY,
        0,
    )?;
    let opened = stat_fd(&readable)?;
    if (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino) {
        return Err(errno(libc::ESTALE));
    }
    Ok(readable)
}

/// Sets the mode the command asked for, exactly. A FUSE request already carries the command's
/// umask, and the observer's own umask would otherwise apply a second time at the create.
fn set_mode_at(parent: &File, name: &CStr, mode: u32) -> io::Result<()> {
    syscall_result(unsafe {
        libc::fchmodat(
            parent.as_raw_fd(),
            name.as_ptr(),
            (mode & 0o7777) as libc::mode_t,
            0,
        )
    })
}

fn set_fd_mode(file: &File, mode: u32) -> io::Result<()> {
    syscall_result(unsafe { libc::fchmod(file.as_raw_fd(), (mode & 0o7777) as libc::mode_t) })
}

/// The access mode a descriptor was opened with, or None when the kernel will not say.
fn access_of(file: &File) -> Option<i32> {
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    (flags >= 0).then_some(flags & libc::O_ACCMODE)
}

/// Whether a descriptor opened with access `held` serves a request for `access`. A read needs a
/// descriptor that is not write-only, and a write needs one that is not read-only.
fn serves(held: i32, access: i32) -> bool {
    let (reads, writes) = (held != libc::O_WRONLY, held != libc::O_RDONLY);
    let (need_read, need_write) = (access != libc::O_WRONLY, access != libc::O_RDONLY);
    (!need_read || reads) && (!need_write || writes)
}

/// Flags for a directory opened without read permission: search only, so names beneath it
/// still resolve, as native lookup does.
#[cfg(target_os = "linux")]
const SEARCH_ONLY: i32 = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(target_os = "macos")]
const SEARCH_ONLY: i32 = libc::O_SEARCH;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const SEARCH_ONLY: i32 = libc::O_RDONLY | libc::O_DIRECTORY;

/// Opens a directory for a lookup. A directory that refuses reading is opened search-only.
fn open_directory_at(parent: &File, name: &CStr) -> io::Result<File> {
    match open_at(parent, name, libc::O_RDONLY | libc::O_DIRECTORY, 0) {
        Err(err) if err.raw_os_error() == Some(libc::EACCES) => {
            open_at(parent, name, SEARCH_ONLY, 0)
        }
        result => result,
    }
}

type Directory = Arc<File>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn descriptor_operations_do_not_follow_a_final_symlink() {
        let root =
            std::env::temp_dir().join(format!("stoop-host-primitives-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        std::fs::write(root.join("file"), b"content").unwrap();
        symlink("file", root.join("link")).unwrap();
        let dir = File::open(&root).unwrap();
        let link = component(OsStr::new("link")).unwrap();
        assert!(open_at(&dir, &link, libc::O_RDONLY, 0).is_err());
        assert_eq!(read_link_at(&dir, &link).unwrap(), OsStr::new("file"));
        assert_eq!(
            stat_at(&dir, &link).unwrap().st_mode & libc::S_IFMT,
            libc::S_IFLNK
        );
        assert_eq!(directory_names(&dir).unwrap().len(), 2);
        assert_eq!(directory_names(&dir).unwrap().len(), 2);
    }

    /// A directory observation carries the permission bits the run saw, the four octal digits and
    /// nothing of the file type, so a protected-named directory can be shared with the bits it had.
    #[test]
    fn a_directory_observation_carries_its_permission_bits() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!("stoop-host-dirmode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let parent: Directory = Arc::new(File::open(&root).unwrap());
        for mode in [0o755, 0o700, 0o1777, 0o555] {
            std::fs::create_dir(root.join("dir")).unwrap();
            std::fs::set_permissions(root.join("dir"), std::fs::Permissions::from_mode(mode))
                .unwrap();
            let name = component(OsStr::new("dir")).unwrap();
            let stat = stat_at(&parent, &name).unwrap();
            let alias = Alias {
                parent: parent.clone(),
                name,
                path: root.join("dir"),
            };
            match observed(&stat, &alias).unwrap() {
                Seen::Dir(seen) => assert_eq!(seen.mode, mode, "{mode:o}"),
                other => panic!("not a directory observation: {other:?}"),
            }
            std::fs::set_permissions(root.join("dir"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::remove_dir(root.join("dir")).unwrap();
        }
    }
}

use super::recorder::Recorder;
use super::{Attr, DirEntry, Host, Kind, Listing, NewKind, Node, SetAttr, Statfs};
use crate::trace::identity::{self, DirSeen, FileStat, LinkSeen, Seen};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone)]
struct Alias {
    parent: Directory,
    name: CString,
    path: PathBuf,
}

struct Entry {
    aliases: Vec<Alias>,
    handle: Option<Directory>,
    identity: (u64, u64),
    export: u32,
    kind: Kind,
    content_read: bool,
    /// Native bytes observed during portable recording may not subsequently change.
    native_read: bool,
    /// FUSE opens not yet released. A file holds a descriptor only while this is nonzero.
    opens: u32,
    /// The names the inode had before the run changed any of them, as the host first saw them. A name the run
    /// wrote, and a name under a parent that has none, is not an original, and a run-created inode has none. A
    /// read after none of the current names is an original binds the prior of each original name.
    original: Vec<PathBuf>,
    /// The run created this inode, so no lookup gives it an original name.
    created: bool,
}

impl Entry {
    /// Drops a name the run removed from the inode. The original name stays, so a later read still binds it.
    fn detach(&mut self, path: &Path) {
        self.aliases.retain(|item| item.path.as_path() != path);
    }
}

struct PendingChange {
    path: PathBuf,
    prior: Option<String>,
    inode: Option<(u64, u64)>,
    parent: Option<(u64, u64)>,
    created_dir: bool,
}

#[derive(Default)]
struct Table {
    next: u64,
    roots: Vec<Node>,
    by_inode: HashMap<(u32, u64, u64), Node>,
    entries: HashMap<Node, Entry>,
}

/// A host and its recorder live for one command. Roots are opened before any mount.
pub(crate) struct UnixHost {
    table: Mutex<Table>,
    /// Inodes are shared across exports, even though their table entries are not.
    native_reads: Mutex<HashSet<(u64, u64)>>,
    recorder: Recorder,
    /// Set by a frontend that sends no opens: its by-name data paths may use the owner override.
    owner_override: AtomicBool,
    /// A portable recording: see `overlay::portable`.
    portable: bool,
    /// Set by the first portable refusal. No proof can follow, so names then answer as the volume
    /// does: a client that was told a name is absent and then cannot create it would ask forever.
    refused: AtomicBool,
    hidden: HashSet<PathBuf>,
    #[cfg(target_os = "linux")]
    root_0: Node,
    #[cfg(target_os = "linux")]
    stop: Option<Arc<super::stop::StopGate>>,
}

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

fn stat_fd(fd: &File) -> io::Result<libc::stat> {
    let mut result = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), result.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { result.assume_init() })
}

fn kind(stat: &libc::stat) -> io::Result<Kind> {
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFREG => Ok(Kind::File),
        libc::S_IFDIR => Ok(Kind::Dir),
        libc::S_IFLNK => Ok(Kind::Symlink),
        libc::S_IFIFO => Ok(Kind::Fifo),
        libc::S_IFSOCK => Ok(Kind::Socket),
        libc::S_IFCHR => Ok(Kind::CharDev),
        libc::S_IFBLK => Ok(Kind::BlockDev),
        _ => Err(errno(libc::EINVAL)),
    }
}

fn wall_time(seconds: i64, nanos: i64) -> SystemTime {
    let ns = i128::from(seconds) * 1_000_000_000 + i128::from(nanos);
    let duration = Duration::new(
        (ns.unsigned_abs() / 1_000_000_000) as u64,
        (ns.unsigned_abs() % 1_000_000_000) as u32,
    );
    if ns < 0 {
        UNIX_EPOCH - duration
    } else {
        UNIX_EPOCH + duration
    }
}

// libc's stat field widths differ between Darwin and Linux.
#[allow(clippy::unnecessary_cast)]
fn attrs(stat: &libc::stat) -> io::Result<Attr> {
    Ok(Attr {
        kind: kind(stat)?,
        mode: (stat.st_mode as u32) & 0o7777,
        nlink: stat.st_nlink as u32,
        uid: stat.st_uid,
        gid: stat.st_gid,
        size: stat.st_size.max(0) as u64,
        used: (stat.st_blocks.max(0) as u64).saturating_mul(512),
        rdev: (
            libc::major(stat.st_rdev) as u32,
            libc::minor(stat.st_rdev) as u32,
        ),
        atime: wall_time(stat.st_atime, stat.st_atime_nsec),
        mtime: wall_time(stat.st_mtime, stat.st_mtime_nsec),
        ctime: wall_time(stat.st_ctime, stat.st_ctime_nsec),
        #[cfg(target_os = "macos")]
        birthtime: Some(wall_time(stat.st_birthtime, stat.st_birthtime_nsec)),
        #[cfg(not(target_os = "macos"))]
        birthtime: None,
        fileid: stat.st_ino,
    })
}

#[allow(clippy::unnecessary_cast)]
fn observed(stat: &libc::stat, alias: &Alias) -> io::Result<Seen> {
    let dev = stat.st_dev as u64;
    let ino = stat.st_ino;
    let mtime_ns = i128::from(stat.st_mtime) * 1_000_000_000 + i128::from(stat.st_mtime_nsec);
    let ctime_ns = i128::from(stat.st_ctime) * 1_000_000_000 + i128::from(stat.st_ctime_nsec);
    Ok(match kind(stat)? {
        Kind::File => Seen::File(
            FileStat {
                dev,
                ino,
                size: stat.st_size.max(0) as u64,
                mtime_ns,
                ctime_ns,
                mode: stat.st_mode as u32,
            },
            crate::trace::identity::ReadHash::NotNeeded,
        ),
        Kind::Dir => Seen::Dir(DirSeen {
            dev,
            ino,
            mtime_ns,
            ctime_ns,
            mode: (stat.st_mode as u32) & 0o7777,
        }),
        Kind::Symlink => Seen::Symlink(LinkSeen {
            dev,
            ino,
            ctime_ns,
            target: read_link_at(&alias.parent, &alias.name)?,
        }),
        _ => Seen::Special,
    })
}

impl UnixHost {
    pub(crate) fn new(
        roots: &[PathBuf],
        hidden: impl IntoIterator<Item = PathBuf>,
    ) -> io::Result<Self> {
        if roots.is_empty() || roots.len() > u32::MAX as usize {
            return Err(errno(libc::EINVAL));
        }
        let roots: Vec<PathBuf> = roots
            .iter()
            .map(std::fs::canonicalize)
            .collect::<io::Result<_>>()?;
        let root = roots[0].clone();
        let mut hidden_paths = HashSet::new();
        for path in hidden {
            let paths: Vec<_> = if path.is_absolute() {
                vec![path]
            } else {
                roots.iter().map(|root| root.join(&path)).collect()
            };
            for path in paths {
                let mut normalized = PathBuf::new();
                for part in path.components() {
                    match part {
                        std::path::Component::ParentDir => {
                            normalized.pop();
                        }
                        std::path::Component::CurDir => {}
                        other => normalized.push(other.as_os_str()),
                    }
                }
                if let Ok(physical) = std::fs::canonicalize(&normalized) {
                    hidden_paths.insert(physical);
                }
                hidden_paths.insert(normalized);
            }
        }
        let hidden = hidden_paths;
        let mut table = Table::default();
        for (export, path) in roots.into_iter().enumerate() {
            let handle = Arc::new(File::open(&path)?);
            let stat = stat_fd(&handle)?;
            if kind(&stat)? != Kind::Dir {
                return Err(errno(libc::ENOTDIR));
            }
            let alias = Alias {
                parent: Arc::clone(&handle),
                name: CString::new(".").unwrap(),
                path,
            };
            let original = vec![alias.path.clone()];
            let node = table.intern(alias, stat, Some(handle), export as u32, original)?;
            table.roots.push(node);
        }
        #[cfg(target_os = "linux")]
        let root_0 = table.roots[0];
        #[cfg(target_os = "linux")]
        let stop = super::stop::current();
        Ok(Self {
            table: Mutex::new(table),
            native_reads: Mutex::new(HashSet::new()),
            recorder: Recorder::new(root),
            owner_override: AtomicBool::new(false),
            portable: false,
            refused: AtomicBool::new(false),
            hidden,
            #[cfg(target_os = "linux")]
            root_0,
            #[cfg(target_os = "linux")]
            stop,
        })
    }

    /// A frontend that sends no opens (NFS) turns the owner override on for its by-name data paths.
    /// A FUSE host never does: its opens arrive, and a truncate by path must fail as it does natively.
    pub(crate) fn with_owner_override(self) -> Self {
        self.owner_override.store(true, Ordering::Relaxed);
        self
    }

    /// Answers names byte for byte and refuses a proof that would not hold on Linux.
    #[cfg(target_os = "macos")]
    pub(crate) fn portable(mut self) -> Self {
        self.portable = true;
        self
    }

    /// Whether the owner override is on. Tests read it to prove the declaration arrived or was cleared.
    #[cfg(test)]
    pub(crate) fn no_opens(&self) -> bool {
        self.owner_override.load(Ordering::Relaxed)
    }

    pub(crate) fn with_ignore(mut self, ignore: &crate::ignore::Ignore) -> Self {
        self.recorder.set_ignore(ignore);
        self
    }

    #[cfg(test)]
    pub(crate) fn prior_bytes_used(&self) -> u64 {
        self.recorder.prior_bytes_used()
    }

    fn is_hidden(&self, path: &Path) -> bool {
        self.hidden.iter().any(|hidden| path.starts_with(hidden))
    }

    /// S4 must use the same filter when validating overlay listings with identity::matches.
    pub(crate) fn hidden(&self) -> &HashSet<PathBuf> {
        &self.hidden
    }

    pub(crate) fn finish(self) -> crate::trace::Trace {
        if std::env::var_os("STOOP_DEBUG").is_some() {
            let table = self.table.lock().unwrap();
            let files = table
                .entries
                .values()
                .filter(|entry| entry.kind == Kind::File && entry.handle.is_some())
                .count();
            let directories = table
                .entries
                .values()
                .filter(|entry| entry.kind == Kind::Dir && entry.handle.is_some())
                .count();
            eprintln!(
                "stoop: overlay host descriptors: files_pinned={files} directories={directories}"
            );
        }
        self.recorder.finish()
    }
}

impl Table {
    fn get(&self, node: Node) -> io::Result<&Entry> {
        self.entries.get(&node).ok_or_else(|| errno(libc::ESTALE))
    }

    fn directory(&self, node: Node) -> io::Result<(Directory, PathBuf)> {
        let entry = self.get(node)?;
        if entry.kind != Kind::Dir {
            return Err(errno(libc::ENOTDIR));
        }
        let handle = entry.handle.as_ref().ok_or_else(|| errno(libc::ESTALE))?;
        let path = &entry
            .aliases
            .first()
            .ok_or_else(|| errno(libc::ESTALE))?
            .path;
        Ok((Arc::clone(handle), path.clone()))
    }

    #[allow(clippy::unnecessary_cast)]
    fn intern(
        &mut self,
        alias: Alias,
        stat: libc::stat,
        handle: Option<Directory>,
        export: u32,
        original: Vec<PathBuf>,
    ) -> io::Result<Node> {
        let identity = (stat.st_dev as u64, stat.st_ino);
        let scoped_identity = (export, identity.0, identity.1);
        if let Some(node) = self.by_inode.get(&scoped_identity).copied() {
            let entry = self.entries.get_mut(&node).unwrap();
            if !entry.aliases.iter().any(|a| a.path == alias.path) {
                entry.aliases.push(alias);
            }
            if !entry.created {
                for path in original {
                    if !entry.original.contains(&path) {
                        entry.original.push(path);
                    }
                }
            }
            return Ok(node);
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| errno(libc::EOVERFLOW))?;
        let node = Node(self.next);
        self.by_inode.insert(scoped_identity, node);
        self.entries.insert(
            node,
            Entry {
                aliases: vec![alias],
                original,
                handle,
                identity,
                kind: kind(&stat)?,
                export,
                content_read: false,
                native_read: false,
                opens: 0,
                created: false,
            },
        );
        Ok(node)
    }
}

/// Whether an error reports that the process has no file descriptors left.
fn is_exhausted(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE) | Some(libc::ENFILE))
}

/// Raises this process's soft descriptor limit to its hard limit. The observer serves every
/// protocol request in this process, so it needs far more descriptors than the command it watches.
/// Callers run it after the process that starts the command exists, which keeps the limit that
/// process started with. On macOS the kernel caps a soft limit at `kern.maxfilesperproc`.
pub(crate) fn raise_descriptor_limit() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    let target = descriptor_ceiling(limit.rlim_max);
    if target > limit.rlim_cur {
        let raised = libc::rlimit {
            rlim_cur: target,
            rlim_max: limit.rlim_max,
        };
        unsafe {
            libc::setrlimit(libc::RLIMIT_NOFILE, &raised);
        }
    }
}

#[cfg(target_os = "macos")]
fn descriptor_ceiling(hard: libc::rlim_t) -> libc::rlim_t {
    let mut cap: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let Ok(name) = std::ffi::CString::new("kern.maxfilesperproc") else {
        return hard;
    };
    let read = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut cap as *mut libc::c_int).cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if read == 0 && cap > 0 {
        hard.min(cap as libc::rlim_t)
    } else {
        hard
    }
}

#[cfg(not(target_os = "macos"))]
fn descriptor_ceiling(hard: libc::rlim_t) -> libc::rlim_t {
    hard
}

impl UnixHost {
    /// Whether the node holds a descriptor for FUSE opens. Tests read the pin through this.
    #[cfg(test)]
    pub(crate) fn pinned(&self, node: Node) -> bool {
        self.table
            .lock()
            .unwrap()
            .entries
            .get(&node)
            .is_some_and(|entry| entry.handle.is_some())
    }

    /// The access mode of a node's pinned descriptor (`O_RDONLY`, `O_WRONLY`, `O_RDWR`), or
    /// `None` when the node holds no pin. Tests read it to prove a read-only open never gets a
    /// writable descriptor.
    #[cfg(test)]
    pub(crate) fn pin_access(&self, node: Node) -> Option<i32> {
        let table = self.table.lock().unwrap();
        let handle = table.entries.get(&node)?.handle.as_ref()?;
        let mode = unsafe { libc::fcntl(handle.as_raw_fd(), libc::F_GETFL) };
        (mode >= 0).then_some(mode & libc::O_ACCMODE)
    }

    /// File descriptors the host holds for FUSE opens: one per pinned file. Directories keep one
    /// descriptor each for their lookup and are not counted, so a leak of file pins is visible on
    /// its own. Tests read it to prove nothing leaks across open cycles.
    #[cfg(test)]
    pub(crate) fn open_descriptors(&self) -> usize {
        self.table
            .lock()
            .unwrap()
            .entries
            .values()
            .filter(|entry| entry.kind == Kind::File && entry.handle.is_some())
            .count()
    }

    /// Descriptor exhaustion in the observer means its answer may differ from the command's.
    /// The proof is vetoed, and the error goes back to the command.
    fn checked<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if let Err(err) = &result {
            if is_exhausted(err) {
                self.recorder.veto("overlay ran out of file descriptors");
            }
        }
        result
    }

    /// Opens a node's current name for one call and keeps nothing. A names-only listing leaves
    /// files without a handle, so a read or a mode change opens the file here instead.
    fn open_current(&self, entry: &Entry, flags: i32) -> io::Result<File> {
        let (_, alias) = self.current(entry)?;
        self.open_at_checked(entry, &alias, flags)
    }

    /// Opens a named file and checks that it is still the node's inode.
    #[allow(clippy::unnecessary_cast)]
    fn open_at_checked(&self, entry: &Entry, alias: &Alias, flags: i32) -> io::Result<File> {
        let file = self.checked(open_at(&alias.parent, &alias.name, flags, 0))?;
        let opened = stat_fd(&file)?;
        if (opened.st_dev as u64, opened.st_ino) != entry.identity {
            return Err(errno(libc::ESTALE));
        }
        Ok(file)
    }

    /// Opens a named file for a by-name data request: a read, a write, a truncate or a sync. A
    /// frontend that sends no opens leaves access to the mode checks, so when the owner override is
    /// on and the open is refused to the file's owner, the owner is served as the kernel NFS server
    /// serves it. A FUSE host never sets the override: its own open is the permission check.
    fn open_for_data(&self, entry: &Entry, alias: &Alias, flags: i32) -> io::Result<File> {
        match self.open_at_checked(entry, alias, flags) {
            Err(err)
                if err.raw_os_error() == Some(libc::EACCES)
                    && self.owner_override.load(Ordering::Relaxed) =>
            {
                self.open_as_owner(entry, alias, flags)
            }
            result => result,
        }
    }

    /// Opens a node's current name for a by-name data request, with the owner override.
    fn open_named_for_data(&self, entry: &Entry, flags: i32) -> io::Result<File> {
        let (_, alias) = self.current(entry)?;
        self.open_for_data(entry, &alias, flags)
    }

    /// Opens a file its owner may not open, for a frontend that sends no opens. The owner bit the
    /// request needs is added while the open runs, and the exact old mode goes back through the
    /// descriptor that changed it, whether or not the open worked. The mode change goes through a
    /// descriptor identified first, so a name swapped in the meantime cannot send the bit elsewhere.
    #[allow(clippy::unnecessary_cast)]
    fn open_as_owner(&self, entry: &Entry, alias: &Alias, flags: i32) -> io::Result<File> {
        let needed: u32 = match flags & libc::O_ACCMODE {
            libc::O_RDONLY => 0o400,
            libc::O_WRONLY => 0o200,
            _ => 0o600,
        };
        let holder = self
            .checked(open_at(&alias.parent, &alias.name, libc::O_RDONLY, 0))
            .or_else(|_| self.checked(open_at(&alias.parent, &alias.name, libc::O_WRONLY, 0)));
        let holder = match holder {
            Ok(holder) => holder,
            // The owner may open the file neither for read nor for write, so no descriptor can change its mode.
            Err(err) if err.raw_os_error() == Some(libc::EACCES) => {
                return self.open_as_owner_by_name(entry, alias, flags, needed);
            }
            Err(err) => return Err(err),
        };
        let held = stat_fd(&holder)?;
        if (held.st_dev as u64, held.st_ino) != entry.identity {
            return Err(errno(libc::ESTALE));
        }
        if held.st_uid != unsafe { libc::geteuid() } {
            return Err(errno(libc::EACCES));
        }
        let old = (held.st_mode & 0o7777) as u32;
        set_fd_mode(&holder, old | needed)?;
        let opened = self.checked(open_at(&alias.parent, &alias.name, flags, 0));
        let restored = set_fd_mode(&holder, old);
        let file = opened?;
        restored?;
        let now = stat_fd(&file)?;
        if (now.st_dev as u64, now.st_ino) != entry.identity {
            return Err(errno(libc::ESTALE));
        }
        Ok(file)
    }

    /// Whether a stat is the inode a node holds.
    #[allow(clippy::unnecessary_cast)]
    fn holds(stat: &libc::stat, identity: (u64, u64)) -> bool {
        (stat.st_dev as u64, stat.st_ino) == identity
    }

    /// The route for a file its owner may open neither for read nor for write, such as a mode of 0000. No
    /// descriptor can change its mode, so the file is identified by name, its mode is changed by name, the request
    /// is opened, and the old mode goes back through the opened descriptor. A process outside the run that renames
    /// the file between the identity check and the open is outside what the proof tracks.
    #[allow(clippy::unnecessary_cast)]
    fn open_as_owner_by_name(
        &self,
        entry: &Entry,
        alias: &Alias,
        flags: i32,
        needed: u32,
    ) -> io::Result<File> {
        let before = stat_at(&alias.parent, &alias.name)?;
        if !Self::holds(&before, entry.identity) {
            return Err(errno(libc::ESTALE));
        }
        if before.st_uid != unsafe { libc::geteuid() } {
            return Err(errno(libc::EACCES));
        }
        let old = (before.st_mode & 0o7777) as u32;
        set_mode_at(&alias.parent, &alias.name, old | needed)?;
        match self.checked(open_at(&alias.parent, &alias.name, flags, 0)) {
            Ok(file) => {
                let restored = set_fd_mode(&file, old);
                let now = stat_fd(&file);
                restored?;
                if !Self::holds(&now?, entry.identity) {
                    return Err(errno(libc::ESTALE));
                }
                Ok(file)
            }
            Err(err) => {
                // Nothing was opened to restore through, so the mode goes back by name while the name still holds this inode.
                let still = stat_at(&alias.parent, &alias.name);
                if still.is_ok_and(|now| Self::holds(&now, entry.identity)) {
                    set_mode_at(&alias.parent, &alias.name, old)?;
                }
                Err(err)
            }
        }
    }

    /// Opens the file for an access request when the node holds no pin. A write-only request may fall
    /// back to O_WRONLY on EACCES. No other request does, so a read never gets a write-only descriptor.
    fn open_for_access(&self, entry: &Entry, access: i32) -> io::Result<File> {
        match access {
            libc::O_RDONLY => self.open_current(entry, libc::O_RDONLY),
            libc::O_WRONLY => match self.open_current(entry, libc::O_RDWR) {
                Ok(file) => Ok(file),
                Err(err) if err.raw_os_error() == Some(libc::EACCES) => {
                    self.open_current(entry, libc::O_WRONLY)
                }
                Err(err) => Err(err),
            },
            _ => self.open_current(entry, libc::O_RDWR),
        }
    }

    /// Reopens a pinned file with `flags` on the same inode. The name is tried first. When the name is
    /// gone or names another inode (ENOENT, ESTALE), the pinned descriptor's own /proc path reaches the
    /// inode on Linux, and that open's failure is returned as its own error. Any other failure of the
    /// name route, such as a permission error, is returned as it is.
    #[allow(clippy::unnecessary_cast)]
    fn upgrade_pin(&self, entry: &Entry, flags: i32) -> io::Result<File> {
        match self.open_current(entry, flags) {
            Ok(file) => Ok(file),
            Err(by_name) if matches!(by_name.raw_os_error(), Some(libc::ENOENT | libc::ESTALE)) => {
                #[cfg(target_os = "linux")]
                if let Some(pin) = entry.handle.as_ref() {
                    let path = format!("/proc/self/fd/{}", pin.as_raw_fd());
                    let c = CString::new(path).map_err(|_| errno(libc::EINVAL))?;
                    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC) };
                    let opened = if fd < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(unsafe { File::from_raw_fd(fd) })
                    };
                    let file = self.checked(opened)?;
                    let stat = stat_fd(&file)?;
                    if (stat.st_dev as u64, stat.st_ino) != entry.identity {
                        return Err(errno(libc::ESTALE));
                    }
                    return Ok(file);
                }
                Err(by_name)
            }
            Err(by_name) => Err(by_name),
        }
    }

    fn record(&self, entry: &Entry, stat: &libc::stat, content: bool) {
        for alias in &entry.aliases {
            match observed(stat, alias) {
                Ok(seen) => self
                    .recorder
                    .touch(&alias.path, seen, content || entry.content_read),
                Err(err) => self.recorder.veto(format!(
                    "overlay cannot observe {}: {err}",
                    alias.path.display()
                )),
            }
        }
    }

    fn snapshot(&self, alias: &Alias, stat: Option<&libc::stat>) -> Option<String> {
        let Some(stat) = stat else {
            return Some("a".into());
        };
        match kind(stat).ok()? {
            Kind::File => {
                let mut file = match open_at(&alias.parent, &alias.name, libc::O_RDONLY, 0) {
                    Ok(file) => file,
                    Err(_) => {
                        self.recorder.unplannable(format!(
                            "could not read the prior for {}",
                            alias.path.display()
                        ));
                        return None;
                    }
                };
                let before = stat_fd(&file).ok()?;
                if (before.st_dev, before.st_ino) != (stat.st_dev, stat.st_ino) {
                    self.recorder
                        .veto("overlay prior target changed during capture");
                    return None;
                }
                let size = before.st_size.max(0) as u64;
                if !self.recorder.reserve_prior(size) {
                    return None;
                }
                let mut hasher = blake3::Hasher::new();
                use std::io::Read;
                let limit = size.saturating_add(1);
                let mut reader = (&mut file).take(limit);
                let read_ok = hasher.update_reader(&mut reader).is_ok();
                if !read_ok || limit - reader.limit() != size {
                    self.recorder
                        .veto("overlay could not capture a stable file prior");
                    return None;
                }
                let after = stat_fd(&file).ok()?;
                if observed(&before, alias).ok()? != observed(&after, alias).ok()? {
                    self.recorder.veto("overlay prior changed during capture");
                    return None;
                }
                Some(crate::input::file_id(
                    stat.st_mode & 0o111 != 0,
                    hasher.finalize().to_hex().as_ref(),
                ))
            }
            Kind::Dir => Some("d".into()),
            Kind::Symlink => match read_link_at(&alias.parent, &alias.name) {
                Ok(target) => match target.into_string() {
                    Ok(target) => Some(format!("l:{target}")),
                    Err(_) => {
                        self.recorder
                            .veto("overlay symlink target is not valid UTF-8");
                        None
                    }
                },
                Err(_) => {
                    self.recorder
                        .veto("overlay could not capture a symlink prior");
                    None
                }
            },
            _ => {
                self.recorder
                    .unplannable(format!("{} is a special file", alias.path.display()));
                None
            }
        }
    }

    #[allow(clippy::unnecessary_cast)]
    fn before_change(
        &self,
        alias: &Alias,
        stat: Option<&libc::stat>,
        parent: Option<(u64, u64)>,
        created_dir: bool,
    ) -> PendingChange {
        let capture_prior =
            !self.recorder.is_ignored(&alias.path) && !self.recorder.was_written(&alias.path);
        if capture_prior {
            let current = match stat {
                Some(stat) => observed(stat, alias),
                None => Ok(Seen::Absent),
            };
            match current {
                Ok(current) => self.recorder.verify_before_change(&alias.path, &current),
                Err(_) => self
                    .recorder
                    .veto("overlay could not verify an input before changing it"),
            }
        }
        PendingChange {
            path: alias.path.clone(),
            prior: if capture_prior {
                self.snapshot(alias, stat)
            } else {
                None
            },
            inode: stat.map(|s| (s.st_dev as u64, s.st_ino)),
            parent,
            created_dir,
        }
    }

    fn commit_changes(&self, changes: Vec<PendingChange>) {
        for change in changes {
            self.recorder.change(
                &change.path,
                change.prior,
                change.inode,
                change.parent,
                change.created_dir,
            );
        }
    }

    fn commit_once(&self, changes: &mut Option<Vec<PendingChange>>) {
        if let Some(changes) = changes.take() {
            self.commit_changes(changes);
        }
    }

    #[allow(clippy::unnecessary_cast)]
    fn current(&self, entry: &Entry) -> io::Result<(libc::stat, Alias)> {
        if let Some(alias) = entry
            .aliases
            .iter()
            .find(|alias| alias.name.as_bytes() == b".")
        {
            return Ok((stat_fd(&alias.parent)?, alias.clone()));
        }
        for alias in &entry.aliases {
            if let Ok(stat) = stat_at(&alias.parent, &alias.name) {
                if (stat.st_dev as u64, stat.st_ino) == entry.identity {
                    return Ok((stat, alias.clone()));
                }
            }
        }
        Err(errno(libc::ESTALE))
    }

    fn alias(parent: Directory, path: PathBuf, name: &OsStr) -> io::Result<Alias> {
        Ok(Alias {
            parent,
            name: component(name)?,
            path: path.join(name),
        })
    }
}

fn socket_at(parent: &File, name: &CStr, mode: u32) -> io::Result<()> {
    let mut pipe = [0; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let child = unsafe { libc::fork() };
    if child < 0 {
        unsafe {
            libc::close(pipe[0]);
            libc::close(pipe[1]);
        }
        return Err(io::Error::last_os_error());
    }
    if child == 0 {
        unsafe {
            libc::close(pipe[0]);
            libc::umask((!mode & 0o777) as libc::mode_t);
            let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
            let mut error = 0i32;
            if fd < 0 || libc::fchdir(parent.as_raw_fd()) != 0 {
                error = *errno_pointer();
            } else {
                let mut addr: libc::sockaddr_un = std::mem::zeroed();
                addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
                #[cfg(target_os = "macos")]
                {
                    addr.sun_len = std::mem::size_of::<libc::sockaddr_un>() as u8;
                }
                let bytes = name.to_bytes_with_nul();
                if bytes.len() > addr.sun_path.len() {
                    error = libc::ENAMETOOLONG;
                } else {
                    std::ptr::copy_nonoverlapping(
                        bytes.as_ptr().cast(),
                        addr.sun_path.as_mut_ptr(),
                        bytes.len(),
                    );
                    if libc::bind(
                        fd,
                        (&addr as *const libc::sockaddr_un).cast(),
                        std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                    ) != 0
                    {
                        error = *errno_pointer();
                    }
                }
            }
            let _ = libc::write(
                pipe[1],
                (&error as *const i32).cast(),
                std::mem::size_of::<i32>(),
            );
            libc::_exit(0);
        }
    }
    unsafe {
        libc::close(pipe[1]);
    }
    let mut code = 0i32;
    let count = unsafe {
        libc::read(
            pipe[0],
            (&mut code as *mut i32).cast(),
            std::mem::size_of::<i32>(),
        )
    };
    unsafe {
        libc::close(pipe[0]);
        libc::waitpid(child, std::ptr::null_mut(), 0);
    }
    if count != std::mem::size_of::<i32>() as isize {
        return Err(errno(libc::EIO));
    }
    if code != 0 {
        return Err(errno(code));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
unsafe fn errno_pointer() -> *mut libc::c_int {
    unsafe { libc::__error() }
}
#[cfg(not(target_os = "macos"))]
unsafe fn errno_pointer() -> *mut libc::c_int {
    unsafe { libc::__errno_location() }
}

impl Host for UnixHost {
    fn export_count(&self) -> u32 {
        self.table.lock().unwrap().roots.len() as u32
    }

    fn export_path(&self, export: u32) -> Option<PathBuf> {
        let table = self.table.lock().unwrap();
        let node = *table.roots.get(export as usize)?;
        table
            .entries
            .get(&node)?
            .aliases
            .first()
            .map(|alias| alias.path.clone())
    }

    fn root(&self, export: u32) -> Node {
        self.table
            .lock()
            .unwrap()
            .roots
            .get(export as usize)
            .copied()
            .unwrap_or(Node(0))
    }

    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        #[cfg(target_os = "macos")]
        if self.portable
            && !self.refused.load(Ordering::Relaxed)
            && self.spelled_otherwise(dir, name)?
        {
            let table = self.table.lock().unwrap();
            let (parent, path) = table.directory(dir)?;
            let alias = Self::alias(parent, path, name)?;
            self.recorder.touch(&alias.path, Seen::Absent, false);
            return Err(errno(libc::ENOENT));
        }
        self.lookup_entry(dir, name, true)
    }

    fn getattr(&self, node: Node) -> io::Result<Attr> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        let stat = match self.current(entry) {
            Ok((stat, _)) => stat,
            Err(_) => stat_fd(entry.handle.as_ref().ok_or_else(|| errno(libc::ESTALE))?)?,
        };
        if !self.is_probe_node(node) {
            self.record(entry, &stat, false);
        }
        attrs(&stat)
    }

    fn readlink(&self, node: Node) -> io::Result<OsString> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::Symlink {
            return Err(errno(libc::EINVAL));
        }
        let (stat, alias) = self.current(entry)?;
        self.record(entry, &stat, false);
        self.recorder.mark_readlinked(&alias.path);
        read_link_at(&alias.parent, &alias.name)
    }

    fn note_read_access(&self, node: Node) {
        if let Some(entry) = self.table.lock().unwrap().entries.get(&node) {
            for alias in &entry.aliases {
                self.recorder.note_read_access(&alias.path);
            }
        }
    }

    fn set_no_opens(&self, on: bool) {
        self.owner_override.store(on, Ordering::Relaxed);
    }

    fn read(&self, node: Node, offset: u64, buffer: &mut [u8]) -> io::Result<(usize, bool)> {
        let mut table = self.table.lock().unwrap();
        let entry = table
            .entries
            .get_mut(&node)
            .ok_or_else(|| errno(libc::ESTALE))?;
        if entry.kind != Kind::File {
            return Err(errno(libc::EINVAL));
        }
        let fd = match &entry.handle {
            Some(fd) => Arc::clone(fd),
            None => match self.open_named_for_data(entry, libc::O_RDONLY) {
                Ok(file) => Arc::new(file),
                Err(err) => {
                    // Without a pinned descriptor the bytes of a replaced or removed file cannot be
                    // reached, so the proof is refused rather than bound to bytes it never saw.
                    self.recorder
                        .veto("a command read a file the host cannot reach by name or descriptor");
                    return Err(err);
                }
            },
        };
        let stat = stat_fd(&fd)?;
        if self.portable && !entry.content_read {
            use std::os::unix::fs::FileExt;
            let mut head = [0; super::portable::HEAD];
            let length = fd.read_at(&mut head, 0)?;
            if let Some(alias) = entry.aliases.first() {
                entry.native_read =
                    super::portable::native_reason("read", &alias.path, &head[..length], None)
                        .is_some();
                if entry.native_read {
                    self.native_reads.lock().unwrap().insert(entry.identity);
                }
                self.refuse_native("read", alias, &head[..length], Some(&fd));
            }
        }
        entry.content_read = true;
        if !entry.original.is_empty()
            && !entry
                .aliases
                .iter()
                .any(|alias| entry.original.contains(&alias.path))
        {
            // None of the inode's current names is one it had before the run. A stored prior for an original name binds.
            // Otherwise a name under a folder the run renamed is left alone: the shared comparison decides names under a
            // folder the run renamed (issue #330). Any other name is refused, naming it.
            for path in entry.original.clone() {
                if !self.recorder.tracks(&path) {
                    continue;
                }
                if self.recorder.bind_stored_prior(&path) || self.recorder.under_renamed(&path) {
                    continue;
                }
                self.recorder.veto(format!(
                    "a command read {} after that name was moved or removed, and its earlier bytes were not captured",
                    path.display()
                ));
            }
        }
        self.record(entry, &stat, true);
        let offset = libc::off_t::try_from(offset).map_err(|_| errno(libc::EOVERFLOW))?;
        let count = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                offset,
            )
        };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((
            count as usize,
            offset as u64 + count as u64 >= stat.st_size.max(0) as u64,
        ))
    }

    fn open(&self, node: Node, flags: u32) -> io::Result<()> {
        let mut table = self.table.lock().unwrap();
        let entry = table
            .entries
            .get_mut(&node)
            .ok_or_else(|| errno(libc::ESTALE))?;
        if entry.kind != Kind::File {
            return Ok(());
        }
        let access = flags as i32 & libc::O_ACCMODE;
        // The pin serves the request when it holds each access the request needs. A pin that lacks
        // one is upgraded to O_RDWR on the same inode, and the upgrade's error is the open's error.
        // A read open of a file the host may not read fails here, as a native open does.
        let serving = entry
            .handle
            .as_ref()
            .map(|pin| access_of(pin).is_some_and(|held| serves(held, access)));
        match serving {
            Some(true) => {}
            Some(false) => {
                let file = self.upgrade_pin(entry, libc::O_RDWR)?;
                entry.handle = Some(Arc::new(file));
            }
            None => {
                let file = self.open_for_access(entry, access)?;
                entry.handle = Some(Arc::new(file));
            }
        }
        entry.opens += 1;
        if access != libc::O_WRONLY {
            for alias in &entry.aliases {
                self.recorder.note_read_access(&alias.path);
            }
        }
        Ok(())
    }

    fn release(&self, node: Node) {
        let mut table = self.table.lock().unwrap();
        if let Some(entry) = table.entries.get_mut(&node) {
            if entry.kind == Kind::File {
                entry.opens = entry.opens.saturating_sub(1);
                if entry.opens == 0 {
                    entry.handle = None;
                }
            }
        }
    }

    fn write(&self, node: Node, offset: u64, data: &[u8]) -> io::Result<Attr> {
        let permit = self.admit_node_mutation(node)?;
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::File {
            return Err(errno(libc::EINVAL));
        }
        if self.portable && self.native_reads.lock().unwrap().contains(&entry.identity) {
            self.refuse("a native file was written after it was read");
            return Err(errno(libc::EPERM));
        }
        let current = self.current(entry);
        // A file FUSE opened is written through the descriptor it holds, so a file replaced or
        // unlinked after the open still takes the write.
        let stat = match (&entry.handle, &current) {
            (Some(handle), _) => stat_fd(handle)?,
            (None, Ok((stat, _))) => *stat,
            (None, Err(_)) => return Err(errno(libc::ESTALE)),
        };
        let mut changes = if permit.is_probe() {
            None
        } else {
            Some(
                entry
                    .aliases
                    .iter()
                    .map(|item| self.before_change(item, Some(&stat), None, false))
                    .collect(),
            )
        };
        let file = match (&entry.handle, current) {
            (Some(handle), _) => Arc::clone(handle),
            (None, Ok((_, alias))) => {
                Arc::new(self.open_for_data(entry, &alias, libc::O_WRONLY)?)
            }
            (None, Err(_)) => return Err(errno(libc::ESTALE)),
        };
        let actual = stat_fd(&file)?;
        if (actual.st_dev, actual.st_ino) != (stat.st_dev, stat.st_ino) {
            self.recorder
                .veto("overlay write target changed during open");
            return Err(errno(libc::ESTALE));
        }
        let mut pos = 0usize;
        let offset = libc::off_t::try_from(offset).map_err(|_| errno(libc::EOVERFLOW))?;
        while pos < data.len() {
            let off = offset
                .checked_add(pos as libc::off_t)
                .ok_or_else(|| errno(libc::EOVERFLOW))?;
            let n = unsafe {
                libc::pwrite(
                    file.as_raw_fd(),
                    data[pos..].as_ptr().cast(),
                    data.len() - pos,
                    off,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                return Err(errno(libc::EIO));
            }
            self.commit_once(&mut changes);
            pos += n as usize;
        }
        // A binary the command made and then runs may be read from the client's cache alone.
        // The header may arrive over several writes, so any write into it re-reads it.
        if self.portable && (offset as u64) < super::portable::HEAD as u64 {
            use std::os::unix::fs::FileExt;
            if let Some(alias) = entry.aliases.first() {
                let mut head = [0; super::portable::HEAD];
                // The written descriptor may be write-only.
                let length = file.read_at(&mut head, 0).or_else(|_| {
                    self.open_for_data(entry, alias, libc::O_RDONLY)?
                        .read_at(&mut head, 0)
                });
                match length {
                    Ok(length) => self.refuse_native("wrote", alias, &head[..length], None),
                    Err(_) => self.refuse("a written file's header cannot be read"),
                }
            }
        }
        // Completed pwrite calls are visible to host reads; crash durability is not required.
        attrs(&stat_fd(&file)?)
    }

    fn fsync(&self, node: Node, data_only: bool) -> io::Result<()> {
        let file = {
            let table = self.table.lock().unwrap();
            let entry = table.get(node)?;
            if let Some(file) = &entry.handle {
                Arc::clone(file)
            } else {
                let (expected, alias) = self.current(entry)?;
                let file = self
                    .open_for_data(entry, &alias, libc::O_RDONLY)
                    .or_else(|_| self.open_for_data(entry, &alias, libc::O_WRONLY))?;
                let actual = stat_fd(&file)?;
                if (actual.st_dev, actual.st_ino) != (expected.st_dev, expected.st_ino) {
                    self.recorder
                        .veto("overlay fsync target changed during open");
                    return Err(errno(libc::ESTALE));
                }
                Arc::new(file)
            }
        };
        if data_only {
            file.sync_data()
        } else {
            file.sync_all()
        }
    }

    fn list(&self, dir: Node, with_attrs: bool) -> io::Result<Arc<Listing>> {
        let table = self.table.lock().unwrap();
        let entry = table.get(dir)?;
        let (directory, path) = table.directory(dir)?;
        let stat = stat_fd(&directory)?;
        self.record(entry, &stat, false);
        let listed = match self.checked(directory_names(&directory)) {
            Ok(listed) => listed,
            // A directory held search-only cannot be read, so it is reopened by its alias.
            Err(err) if err.raw_os_error() == Some(libc::EBADF) => {
                let readable = reopen_readable(
                    entry.aliases.first().ok_or_else(|| errno(libc::ESTALE))?,
                    &stat,
                )?;
                directory_names(&readable)?
            }
            Err(err) => return Err(err),
        };
        let mut entries = Vec::new();
        let mut names = identity::Names::new();
        for name in listed {
            let alias = Self::alias(Arc::clone(&directory), path.clone(), &name)?;
            if self.is_hidden(&alias.path) {
                continue;
            }
            let child = match stat_at(&alias.parent, &alias.name) {
                Ok(stat) => stat,
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(err) => return Err(err),
            };
            names.insert(name.as_bytes().into());
            // Protocol entries need stable handles, assigned by lookup below outside this lock.
            entries.push((name, child));
        }
        let seen = match observed(&stat, &entry.aliases[0])? {
            Seen::Dir(seen) => seen,
            _ => return Err(errno(libc::ENOTDIR)),
        };
        self.recorder.listing(&path, seen, names);
        drop(table);
        let mut result = Vec::with_capacity(entries.len());
        for (name, _) in entries {
            match self.lookup_entry(dir, &name, with_attrs) {
                Ok((node, attr)) => result.push(DirEntry {
                    name,
                    node,
                    kind: attr.kind,
                    attr: with_attrs.then_some(attr),
                }),
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {
                    self.recorder
                        .veto("overlay directory changed while building a listing");
                }
                Err(err) => return Err(err),
            }
        }
        Ok(Arc::new(Listing { entries: result }))
    }

    fn setattr(&self, node: Node, set: &SetAttr) -> io::Result<Attr> {
        let permit = self.admit_node_mutation(node)?;
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if self.portable
            && set.size.is_some()
            && self.native_reads.lock().unwrap().contains(&entry.identity)
        {
            self.refuse("a native file was truncated after it was read");
            return Err(errno(libc::EPERM));
        }
        // The pin is the file the command opened. Mode, size, owner, group and times go through it
        // whether or not the name still exists, as the native calls do on an open file. A file with
        // no pin is reached by its name alone.
        let pinned = entry.handle.clone();
        let named = self.current(entry);
        let owner_or_times =
            set.uid.is_some() || set.gid.is_some() || set.atime.is_some() || set.mtime.is_some();
        if pinned.is_none() && named.is_err() && owner_or_times {
            return Err(errno(libc::ESTALE));
        }
        let mut changes = if permit.is_probe() {
            None
        } else {
            match &named {
                Ok((stat, _)) => Some(
                    entry
                        .aliases
                        .iter()
                        .map(|item| self.before_change(item, Some(stat), None, false))
                        .collect(),
                ),
                Err(_) => None,
            }
        };
        if let Some(mode) = set.mode {
            if entry.kind == Kind::Symlink {
                return Err(errno(libc::EOPNOTSUPP));
            }
            match &pinned {
                Some(fd) => {
                    if unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                // chmod needs ownership of the file, not access to it, so a file its owner may not read is
                // changed by name, after checking that the name still holds this node's inode.
                None => {
                    let (stat, alias) = match &named {
                        Ok(found) => found,
                        Err(err) => return Err(errno(err.raw_os_error().unwrap_or(libc::ESTALE))),
                    };
                    if !Self::holds(stat, entry.identity) {
                        return Err(errno(libc::ESTALE));
                    }
                    set_mode_at(&alias.parent, &alias.name, mode)?;
                }
            }
            self.commit_once(&mut changes);
        }
        if let Some(size) = set.size {
            let size = libc::off_t::try_from(size).map_err(|_| errno(libc::EOVERFLOW))?;
            let fd = match (&pinned, &named) {
                // A pin open for writing takes the truncate as the command's own descriptor.
                (Some(fd), _) if access_of(fd).is_some_and(|held| held != libc::O_RDONLY) => {
                    Arc::clone(fd)
                }
                // Otherwise the name serves the truncate: identity-checked, and the owner rule applies.
                (_, Ok((_, alias))) => {
                    Arc::new(self.open_for_data(entry, alias, libc::O_WRONLY)?)
                }
                // A read-only pin whose name is gone: the pinned inode is reopened for writing.
                (Some(_), Err(_)) => Arc::new(self.upgrade_pin(entry, libc::O_RDWR)?),
                (None, Err(err)) => return Err(errno(err.raw_os_error().unwrap_or(libc::ESTALE))),
            };
            if unsafe { libc::ftruncate(fd.as_raw_fd(), size) } != 0 {
                return Err(io::Error::last_os_error());
            }
            self.commit_once(&mut changes);
        }
        if set.uid.is_some() || set.gid.is_some() {
            let (uid, gid) = (set.uid.unwrap_or(u32::MAX), set.gid.unwrap_or(u32::MAX));
            let done = match (&pinned, &named) {
                (Some(fd), _) => unsafe { libc::fchown(fd.as_raw_fd(), uid, gid) },
                (None, Ok((_, alias))) => unsafe {
                    libc::fchownat(
                        alias.parent.as_raw_fd(),
                        alias.name.as_ptr(),
                        uid,
                        gid,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                },
                (None, Err(_)) => return Err(errno(libc::ESTALE)),
            };
            if done != 0 {
                return Err(io::Error::last_os_error());
            }
            self.commit_once(&mut changes);
        }
        if set.atime.is_some() || set.mtime.is_some() {
            let times = [to_timespec(set.atime), to_timespec(set.mtime)];
            let done = match (&pinned, &named) {
                (Some(fd), _) => unsafe { libc::futimens(fd.as_raw_fd(), times.as_ptr()) },
                (None, Ok((_, alias))) => unsafe {
                    libc::utimensat(
                        alias.parent.as_raw_fd(),
                        alias.name.as_ptr(),
                        times.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                },
                (None, Err(_)) => return Err(errno(libc::ESTALE)),
            };
            if done != 0 {
                return Err(io::Error::last_os_error());
            }
            self.commit_once(&mut changes);
        }
        // The pin answers for the command's file when there is one. A file with no pin answers by
        // its name, and a file with neither was refused before anything changed.
        match (pinned, named) {
            (Some(fd), _) => attrs(&stat_fd(&fd)?),
            (None, Ok((_, alias))) => attrs(&stat_at(&alias.parent, &alias.name)?),
            (None, Err(err)) => Err(err),
        }
    }

    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        self.create_inner(dir, name, kind, exclusive, None)
    }

    /// Creates a file and keeps the descriptor that created it as the FUSE pin, so the writes that
    /// follow take the same file even when its mode forbids writing (git writes its objects 0444).
    /// The pin is held with one open, which the kernel releases.
    fn create_open(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
        flags: u32,
    ) -> io::Result<(Node, Attr)> {
        let mut creating = None;
        let (node, attr) = self.create_inner(dir, name, kind, exclusive, Some(&mut creating))?;
        match creating {
            // The creating descriptor is the pin. Its access is O_RDWR, so it serves a write
            // request in full, and a read request reads through it as well.
            Some(file) => {
                let mut table = self.table.lock().unwrap();
                if let Some(entry) = table.entries.get_mut(&node) {
                    // An open that already holds O_RDWR keeps its descriptor. Any other pin is replaced
                    // by the creating descriptor, which is O_RDWR. Each open adds one; each release takes one.
                    let wide = entry
                        .handle
                        .as_ref()
                        .is_some_and(|held| access_of(held) == Some(libc::O_RDWR));
                    if !wide {
                        entry.handle = Some(Arc::new(file));
                    }
                    entry.opens += 1;
                }
            }
            // Not a regular file: fall back to an open by name, as the default does.
            None => self.open(node, flags)?,
        }
        Ok((node, attr))
    }
    #[allow(clippy::unnecessary_cast)]
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
        let permit = self.admit_remove(dir, rmdir, name)?;
        {
            let mut table = self.table.lock().unwrap();
            let (parent, path) = table.directory(dir)?;
            let alias = Self::alias(parent, path, name)?;
            if self.is_hidden(&alias.path) {
                return Err(errno(libc::EACCES));
            }
            let stat = stat_at(&alias.parent, &alias.name)?;
            let is_probe = permit.is_probe()
                && (stat.st_mode as u32) & (libc::S_IFMT as u32) == libc::S_IFREG as u32;
            if permit.is_probe() && !is_probe {
                permit.mark_dirty();
            }
            let parent_id = table.get(dir)?.identity;
            let change = (!is_probe)
                .then(|| self.before_change(&alias, Some(&stat), Some(parent_id), false));
            if let Err(error) = syscall_result(unsafe {
                libc::unlinkat(
                    alias.parent.as_raw_fd(),
                    alias.name.as_ptr(),
                    if rmdir { libc::AT_REMOVEDIR } else { 0 },
                )
            }) {
                if rmdir
                    && matches!(
                        error.raw_os_error(),
                        Some(libc::ENOTEMPTY) | Some(libc::EEXIST)
                    )
                {
                    self.recorder.nonempty_directory_removal(&alias.path);
                }
                return Err(error);
            }
            if let Some(change) = change {
                self.commit_changes(vec![change]);
            }
            let identity = (table.get(dir)?.export, stat.st_dev as u64, stat.st_ino);
            if let Some(node) = table.by_inode.get(&identity).copied() {
                let entry = table.entries.get_mut(&node).unwrap();
                entry.detach(&alias.path);
                if stat.st_nlink <= 1 || rmdir {
                    table.by_inode.remove(&identity);
                }
            }
        }
        permit.note_probe_removed();
        Ok(())
    }

    fn rename(&self, from_dir: Node, from: &OsStr, to_dir: Node, to: &OsStr) -> io::Result<()> {
        self.rename_flags(from_dir, from, to_dir, to, 0)
    }

    #[allow(clippy::unnecessary_cast)]
    fn rename_flags(
        &self,
        from_dir: Node,
        from: &OsStr,
        to_dir: Node,
        to: &OsStr,
        flags: u32,
    ) -> io::Result<()> {
        let permit = self.admit_rename(from_dir, to_dir, flags, from, to)?;
        // Linux RENAME_EXCHANGE cannot be combined with NOREPLACE or WHITEOUT.
        if flags & !7 != 0 || (flags & 2 != 0 && flags & 5 != 0) {
            return Err(errno(libc::EINVAL));
        }
        let mut table = self.table.lock().unwrap();
        if table.get(from_dir)?.export != table.get(to_dir)?.export {
            if permit.is_probe() {
                permit.mark_dirty();
            }
            let aliases = table.directory(from_dir).and_then(|(parent, path)| {
                let source = Self::alias(parent, path, from)?;
                let (parent, path) = table.directory(to_dir)?;
                Ok((source, Self::alias(parent, path, to)?))
            });
            if let Ok((source, target)) = aliases {
                if !self.is_hidden(&source.path) && !self.is_hidden(&target.path) {
                    if stat_at(&source.parent, &source.name)
                        .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
                    {
                        self.recorder.directory_rename(&source.path, &target.path);
                    }
                    if flags & 2 != 0
                        && stat_at(&target.parent, &target.name)
                            .is_ok_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
                    {
                        self.recorder.directory_rename(&target.path, &source.path);
                    }
                }
            }
            return Err(errno(libc::EXDEV));
        }
        let (source, source_path) = table.directory(from_dir)?;
        let (target, target_path) = table.directory(to_dir)?;
        let source = Self::alias(source, source_path, from)?;
        let target = Self::alias(target, target_path, to)?;
        if self.is_hidden(&source.path) || self.is_hidden(&target.path) {
            return Err(errno(libc::EACCES));
        }
        let source_stat = stat_at(&source.parent, &source.name)?;
        let target_stat = match stat_at(&target.parent, &target.name) {
            Ok(stat) => Some(stat),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => None,
            Err(err) => return Err(err),
        };
        #[cfg(target_os = "macos")]
        if target_stat.is_some() {
            self.refuse_collision(&target)?;
        }
        let is_probe = permit.is_probe()
            && flags == 0
            && target_stat.is_none()
            && (source_stat.st_mode as u32) & (libc::S_IFMT as u32) == libc::S_IFREG as u32;
        if permit.is_probe() && !is_probe {
            permit.mark_dirty();
        }
        if !is_probe && source_stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
            self.recorder.directory_rename(&source.path, &target.path);
        }
        if !is_probe
            && flags & 2 != 0
            && target_stat
                .as_ref()
                .is_some_and(|stat| stat.st_mode & libc::S_IFMT == libc::S_IFDIR)
        {
            self.recorder.directory_rename(&target.path, &source.path);
        }
        let from_dir_id = table.get(from_dir)?.identity;
        let to_dir_id = table.get(to_dir)?.identity;
        let changes = (!is_probe).then(|| {
            vec![
                self.before_change(&source, Some(&source_stat), Some(from_dir_id), false),
                self.before_change(&target, target_stat.as_ref(), Some(to_dir_id), false),
            ]
        });
        let result = if flags == 0 {
            unsafe {
                libc::renameat(
                    source.parent.as_raw_fd(),
                    source.name.as_ptr(),
                    target.parent.as_raw_fd(),
                    target.name.as_ptr(),
                )
            }
        } else {
            #[cfg(target_os = "linux")]
            {
                unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        source.parent.as_raw_fd(),
                        source.name.as_ptr(),
                        target.parent.as_raw_fd(),
                        target.name.as_ptr(),
                        flags,
                    ) as libc::c_int
                }
            }
            #[cfg(target_os = "macos")]
            {
                if flags & 4 != 0 {
                    return Err(errno(libc::EOPNOTSUPP));
                }
                let native = if flags == 1 {
                    libc::RENAME_EXCL
                } else {
                    libc::RENAME_SWAP
                };
                unsafe {
                    libc::renameatx_np(
                        source.parent.as_raw_fd(),
                        source.name.as_ptr(),
                        target.parent.as_raw_fd(),
                        target.name.as_ptr(),
                        native,
                    )
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                return Err(errno(libc::EOPNOTSUPP));
            }
        };
        syscall_result(result)?;
        if target_stat.as_ref().is_some_and(|target| {
            (target.st_dev, target.st_ino) == (source_stat.st_dev, source_stat.st_ino)
        }) {
            return Ok(());
        }
        if let Some(changes) = changes {
            self.commit_changes(changes);
        }
        let exchange = flags & 2 != 0;
        if !exchange {
            if let Some(replaced) = target_stat {
                let identity = (
                    table.get(to_dir)?.export,
                    replaced.st_dev as u64,
                    replaced.st_ino,
                );
                if let Some(node) = table.by_inode.get(&identity).copied() {
                    table.entries.get_mut(&node).unwrap().detach(&target.path);
                    if replaced.st_nlink <= 1 {
                        table.by_inode.remove(&identity);
                    }
                }
            }
        }
        let export = table.get(from_dir)?.export;
        for entry in table.entries.values_mut() {
            if entry.export != export {
                continue;
            }
            for alias in &mut entry.aliases {
                if alias.path == source.path {
                    *alias = target.clone();
                } else if exchange && alias.path == target.path {
                    *alias = source.clone();
                } else if let Ok(suffix) = alias.path.strip_prefix(&source.path) {
                    alias.path = target.path.join(suffix);
                } else if exchange {
                    if let Ok(suffix) = alias.path.strip_prefix(&target.path) {
                        alias.path = source.path.join(suffix);
                    }
                }
            }
        }
        Ok(())
    }

    fn link(&self, node: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        let _permit = self.admit_mutation()?;
        let mut table = self.table.lock().unwrap();
        if table.get(node)?.export != table.get(dir)?.export {
            return Err(errno(libc::EXDEV));
        }
        let entry = table.get(node)?;
        let (stat, source) = self.current(entry)?;
        let (parent, path) = table.directory(dir)?;
        let target = Self::alias(parent, path, name)?;
        if self.is_hidden(&target.path) {
            return Err(errno(libc::EACCES));
        }
        #[cfg(target_os = "macos")]
        if stat_at(&target.parent, &target.name).is_ok() {
            self.refuse_collision(&target)?;
        }
        let mut changes: Vec<_> = entry
            .aliases
            .iter()
            .map(|alias| self.before_change(alias, Some(&stat), None, false))
            .collect();
        changes.push(self.before_change(&target, None, Some(table.get(dir)?.identity), false));
        syscall_result(unsafe {
            libc::linkat(
                source.parent.as_raw_fd(),
                source.name.as_ptr(),
                target.parent.as_raw_fd(),
                target.name.as_ptr(),
                0,
            )
        })?;
        self.commit_changes(changes);
        let updated = stat_at(&target.parent, &target.name)?;
        table.entries.get_mut(&node).unwrap().aliases.push(target);
        attrs(&updated)
    }

    #[allow(clippy::useless_conversion)]
    fn statfs(&self) -> io::Result<Statfs> {
        let table = self.table.lock().unwrap();
        let root = *table.roots.first().ok_or_else(|| errno(libc::EINVAL))?;
        let (dir, _) = table.directory(root)?;
        let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
        if unsafe { libc::fstatvfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let stat = unsafe { stat.assume_init() };
        Ok(Statfs {
            total_bytes: u64::from(stat.f_blocks).saturating_mul(stat.f_frsize),
            free_bytes: u64::from(stat.f_bfree).saturating_mul(stat.f_frsize),
            avail_bytes: u64::from(stat.f_bavail).saturating_mul(stat.f_frsize),
            total_files: u64::from(stat.f_files),
            free_files: u64::from(stat.f_ffree),
        })
    }
}

fn syscall_result(result: i32) -> io::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn to_timespec(time: Option<SystemTime>) -> libc::timespec {
    let Some(time) = time else {
        return libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        };
    };
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => libc::timespec {
            tv_sec: d.as_secs() as libc::time_t,
            tv_nsec: d.subsec_nanos() as _,
        },
        Err(e) => {
            let d = e.duration();
            if d.subsec_nanos() == 0 {
                libc::timespec {
                    tv_sec: -(d.as_secs() as libc::time_t),
                    tv_nsec: 0,
                }
            } else {
                libc::timespec {
                    tv_sec: -(d.as_secs() as libc::time_t) - 1,
                    tv_nsec: (1_000_000_000 - d.subsec_nanos()) as _,
                }
            }
        }
    }
}

#[cfg(test)]
mod host_tests {
    use super::*;
    use crate::ignore::Ignore;
    use crate::pathutil::Physical;
    use crate::run::build_inputs;
    use std::collections::BTreeSet;
    use std::fs::hard_link;
    use std::os::unix::fs::symlink;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);
    pub(super) struct Fixture(pub(super) PathBuf);
    impl Fixture {
        pub(super) fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-overlay-host-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(std::fs::canonicalize(path).unwrap())
        }
        fn host(&self) -> UnixHost {
            UnixHost::new(std::slice::from_ref(&self.0), []).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn portable_native_read_blocks_write_through_another_export() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("other")).unwrap();
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(b"\x7fELF");
        std::fs::write(f.0.join("binary"), &bytes).unwrap();
        hard_link(f.0.join("binary"), f.0.join("other/alias")).unwrap();
        let mut host = UnixHost::new(&[f.0.clone(), f.0.join("other")], []).unwrap();
        host.portable = true;
        let (first, _) = host.lookup(host.root(0), OsStr::new("binary")).unwrap();
        let (second, _) = host.lookup(host.root(1), OsStr::new("alias")).unwrap();
        host.read(first, 0, &mut [0; 4]).unwrap();
        assert_eq!(
            host.write(second, 128, b"x").unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(std::fs::read(f.0.join("binary")).unwrap(), bytes);
    }

    #[test]
    fn portable_native_read_blocks_later_write_and_truncate() {
        let f = Fixture::new();
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(b"\x7fELF");
        std::fs::write(f.0.join("binary"), &bytes).unwrap();
        hard_link(f.0.join("binary"), f.0.join("alias")).unwrap();
        let mut host = f.host();
        host.portable = true;
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("binary")).unwrap();
        let (alias, _) = host.lookup(root, OsStr::new("alias")).unwrap();
        let mut read = [0; 4];
        host.read(node, 0, &mut read).unwrap();
        assert_eq!(&read, b"\x7fELF");
        assert_eq!(
            host.write(alias, 128, b"x").unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(
            host.setattr(
                node,
                &SetAttr {
                    size: Some(1),
                    ..Default::default()
                }
            )
            .unwrap_err()
            .raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(std::fs::read(f.0.join("binary")).unwrap(), bytes);
    }

    #[test]
    fn observed_inputs_match_identify_for_files_links_and_directories() {
        let f = Fixture::new();
        std::fs::write(f.0.join("data"), b"the data").unwrap();
        hard_link(f.0.join("data"), f.0.join("hard")).unwrap();
        symlink("data", f.0.join("link")).unwrap();
        std::fs::create_dir(f.0.join("folder")).unwrap();
        std::fs::write(f.0.join("folder/inside"), b"child").unwrap();
        let fifo = CString::new(f.0.join("pipe").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let host = f.host();
        let root = host.root(0);
        for name in ["data", "hard", "link", "folder", "pipe"] {
            host.lookup(root, OsStr::new(name)).unwrap();
        }
        assert!(host.lookup(root, OsStr::new("missing")).is_err());
        let (folder, _) = host.lookup(root, OsStr::new("folder")).unwrap();
        drop(host.list(folder, false).unwrap());
        host.lookup(folder, OsStr::new("inside")).unwrap();
        let trace = host.finish();
        let mut physical = Physical::new(&f.0, &f.0);
        let (inputs, _) = build_inputs(
            &f.0,
            &mut physical,
            &trace,
            &Ignore::new(&[], None, &[]),
            &BTreeSet::new(),
        )
        .unwrap();
        let actual: Vec<_> = inputs
            .iter()
            .map(|input| (input.path.clone(), input.id.clone()))
            .collect();
        let expected: Vec<_> = ["data", "folder", "folder/inside", "hard", "link", "missing"]
            .into_iter()
            .map(|name| {
                (
                    name.to_string(),
                    crate::input::identify(&f.0.join(name), true, name == "folder").unwrap(),
                )
            })
            .collect();
        assert_eq!(actual, expected);
        assert!(trace.touched.contains_key(&f.0.join("pipe")));
        assert_eq!(
            trace.listings[&f.0.join("folder")]
                .names
                .as_ref()
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn writes_save_only_the_first_prior() {
        let f = Fixture::new();
        let path = f.0.join("data");
        std::fs::write(&path, b"initial").unwrap();
        let expected = crate::input::identify(&path, true, false).unwrap();
        let host = f.host();
        let (node, _) = host.lookup(host.root(0), OsStr::new("data")).unwrap();
        host.write(node, 0, b"first").unwrap();
        host.write(node, 0, b"again").unwrap();
        let trace = host.finish();
        assert_eq!(trace.priors["data"], expected);
        assert_eq!(std::fs::read(path).unwrap(), b"againal");
    }

    #[test]
    fn hard_link_aliases_record_content_in_both_lookup_orders() {
        let f = Fixture::new();
        std::fs::write(f.0.join("a"), b"shared").unwrap();
        hard_link(f.0.join("a"), f.0.join("b")).unwrap();
        for alias_before_read in [false, true] {
            let host = f.host();
            let root = host.root(0);
            let a = host.lookup(root, OsStr::new("a")).unwrap().0;
            if alias_before_read {
                assert_eq!(host.lookup(root, OsStr::new("b")).unwrap().0, a);
            }
            let mut bytes = [0u8; 6];
            assert_eq!(host.read(a, 0, &mut bytes).unwrap().0, 6);
            assert_eq!(&bytes, b"shared");
            if !alias_before_read {
                assert_eq!(host.lookup(root, OsStr::new("b")).unwrap().0, a);
            }
            let trace = host.finish();
            assert!(trace.touched[&f.0.join("a")].content);
            assert!(trace.touched[&f.0.join("b")].content);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn atomic_no_replace_preserves_existing_target_and_records_success() {
        let f = Fixture::new();
        std::fs::write(f.0.join("source"), b"source").unwrap();
        std::fs::write(f.0.join("target"), b"target").unwrap();
        let original = crate::input::identify(&f.0.join("source"), true, false).unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("source")).unwrap();
        let error = host
            .rename_flags(root, OsStr::new("source"), root, OsStr::new("target"), 1)
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(std::fs::read(f.0.join("source")).unwrap(), b"source");
        assert_eq!(std::fs::read(f.0.join("target")).unwrap(), b"target");
        host.rename_flags(root, OsStr::new("source"), root, OsStr::new("new"), 1)
            .unwrap();
        assert_eq!(host.lookup(root, OsStr::new("new")).unwrap().0, node);
        assert_eq!(std::fs::read(f.0.join("new")).unwrap(), b"source");
        let trace = host.finish();
        assert_eq!(trace.priors["source"], original);
        assert_eq!(trace.priors["new"], "a");
        assert!(!trace.priors.contains_key("target"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn atomic_exchange_updates_both_directory_subtrees_and_priors() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("left")).unwrap();
        std::fs::create_dir(f.0.join("right")).unwrap();
        std::fs::write(f.0.join("left/file"), b"left").unwrap();
        std::fs::write(f.0.join("right/file"), b"right").unwrap();
        let host = f.host();
        let root = host.root(0);
        let left = host.lookup(root, OsStr::new("left")).unwrap().0;
        let right = host.lookup(root, OsStr::new("right")).unwrap().0;
        let left_file = host.lookup(left, OsStr::new("file")).unwrap().0;
        let right_file = host.lookup(right, OsStr::new("file")).unwrap().0;
        host.rename_flags(root, OsStr::new("left"), root, OsStr::new("right"), 2)
            .unwrap();
        assert_eq!(host.lookup(root, OsStr::new("left")).unwrap().0, right);
        assert_eq!(host.lookup(root, OsStr::new("right")).unwrap().0, left);
        host.write(left_file, 0, b"L").unwrap();
        host.write(right_file, 0, b"R").unwrap();
        assert_eq!(std::fs::read(f.0.join("right/file")).unwrap(), b"Left");
        assert_eq!(std::fs::read(f.0.join("left/file")).unwrap(), b"Right");
        let trace = host.finish();
        assert_eq!(trace.priors["left"], "d");
        assert_eq!(trace.priors["right"], "d");
        assert!(trace.file_command_writes.contains(&f.0.join("left")));
        assert!(trace.file_command_writes.contains(&f.0.join("right")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn atomic_exchange_marks_each_directory_without_following_symlinks() {
        for case in [
            "file-directory",
            "directory-file",
            "directories",
            "files",
            "symlinks",
        ] {
            let f = Fixture::new();
            let left = f.0.join("left");
            let right = f.0.join("right");
            let expected = match case {
                "file-directory" => {
                    std::fs::write(&left, b"left").unwrap();
                    std::fs::create_dir(&right).unwrap();
                    vec!["it renamed the directory right to left"]
                }
                "directory-file" => {
                    std::fs::create_dir(&left).unwrap();
                    std::fs::write(&right, b"right").unwrap();
                    vec!["it renamed the directory left to right"]
                }
                "directories" => {
                    std::fs::create_dir(&left).unwrap();
                    std::fs::create_dir(&right).unwrap();
                    vec![
                        "it renamed the directory left to right",
                        "it renamed the directory right to left",
                    ]
                }
                "files" => {
                    std::fs::write(&left, b"left").unwrap();
                    std::fs::write(&right, b"right").unwrap();
                    vec![]
                }
                "symlinks" => {
                    std::fs::create_dir(f.0.join("target-dir")).unwrap();
                    std::fs::write(f.0.join("target-file"), b"target").unwrap();
                    symlink("target-dir", &left).unwrap();
                    symlink("target-file", &right).unwrap();
                    vec![]
                }
                _ => unreachable!(),
            };
            let left_prior = crate::input::identify(&left, true, false).unwrap();
            let right_prior = crate::input::identify(&right, true, false).unwrap();
            let host = f.host();
            let root = host.root(0);
            host.rename_flags(root, OsStr::new("left"), root, OsStr::new("right"), 2)
                .unwrap();
            let trace = host.finish();
            assert_eq!(trace.priors["left"], left_prior, "{case}");
            assert_eq!(trace.priors["right"], right_prior, "{case}");
            assert_eq!(trace.unplannable, expected, "{case}");
            assert_eq!(
                crate::input::identify(&left, true, false).unwrap(),
                right_prior,
                "{case}"
            );
            assert_eq!(
                crate::input::identify(&right, true, false).unwrap(),
                left_prior,
                "{case}"
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn no_replace_directory_rename_is_unplannable() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("old")).unwrap();
        std::fs::write(f.0.join("occupied"), b"target").unwrap();
        let host = f.host();
        let root = host.root(0);
        let err = host
            .rename_flags(root, OsStr::new("old"), root, OsStr::new("occupied"), 1)
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        host.rename_flags(root, OsStr::new("old"), root, OsStr::new("new"), 1)
            .unwrap();
        assert_eq!(
            host.finish().unplannable,
            [
                "it renamed the directory old to occupied",
                "it renamed the directory old to new",
            ]
        );
    }

    #[test]
    fn cross_export_exchange_marks_target_directory() {
        let f = Fixture::new();
        std::fs::write(f.0.join("file"), b"file").unwrap();
        std::fs::create_dir_all(f.0.join("sub/directory")).unwrap();
        let host = UnixHost::new(&[f.0.clone(), f.0.join("sub")], []).unwrap();
        let err = host
            .rename_flags(
                host.root(0),
                OsStr::new("file"),
                host.root(1),
                OsStr::new("directory"),
                2,
            )
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EXDEV));
        assert_eq!(
            host.finish().unplannable,
            ["it renamed the directory sub/directory to file"]
        );
    }

    #[test]
    fn outside_mutation_refuses_recording() {
        let f = Fixture::new();
        let path = f.0.join("data");
        std::fs::write(&path, b"initial").unwrap();
        let host = f.host();
        host.lookup(host.root(0), OsStr::new("data")).unwrap();
        std::fs::write(&path, b"outside change").unwrap();
        let trace = host.finish();
        let mut physical = Physical::new(&f.0, &f.0);
        assert!(build_inputs(
            &f.0,
            &mut physical,
            &trace,
            &Ignore::new(&[], None, &[]),
            &BTreeSet::new()
        )
        .is_err());
    }

    #[test]
    fn outside_mutation_before_own_write_still_vetoes() {
        let f = Fixture::new();
        let path = f.0.join("data");
        std::fs::write(&path, b"initial").unwrap();
        let host = f.host();
        let (node, _) = host.lookup(host.root(0), OsStr::new("data")).unwrap();
        std::fs::write(&path, b"outside change").unwrap();
        host.write(node, 0, b"own write").unwrap();
        let trace = host.finish();
        assert!(trace
            .unsound
            .iter()
            .any(|reason| reason.contains("changed before write")));
    }

    #[test]
    fn listing_records_snapshot_even_if_client_never_reads_it() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/a"), b"").unwrap();
        std::fs::write(f.0.join("dir/b"), b"").unwrap();
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        drop(host.list(dir, true).unwrap());
        let trace = host.finish();
        let names = trace.listings[&f.0.join("dir")].names.as_ref().unwrap();
        assert!(names.contains(b"a".as_slice()) && names.contains(b"b".as_slice()));
        assert!(trace.touched[&f.0.join("dir/a")].read);
        assert!(trace.touched[&f.0.join("dir/b")].read);
    }

    #[test]
    fn names_only_listing_does_not_claim_entry_attributes_were_read() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/a"), b"").unwrap();
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        drop(host.list(dir, false).unwrap());
        let trace = host.finish();
        assert!(trace.listings[&f.0.join("dir")]
            .names
            .as_ref()
            .unwrap()
            .contains(b"a".as_slice()));
        assert!(!trace.touched.contains_key(&f.0.join("dir/a")));
    }

    #[test]
    fn hidden_entry_causes_current_input_validator_to_veto() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/visible"), b"").unwrap();
        std::fs::write(f.0.join("dir/hidden"), b"").unwrap();
        let hidden = f.0.join("dir/hidden");
        let host =
            UnixHost::new(std::slice::from_ref(&f.0), [PathBuf::from("dir/hidden")]).unwrap();
        assert!(host.hidden().contains(&hidden));
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        let listing = host.list(dir, false).unwrap();
        assert_eq!(listing.entries.len(), 1);
        assert_eq!(listing.entries[0].name, "visible");
        let trace = host.finish();
        let mut physical = Physical::new(&f.0, &f.0);
        assert!(build_inputs(
            &f.0,
            &mut physical,
            &trace,
            &Ignore::new(&[], None, &[]),
            &BTreeSet::new()
        )
        .is_err());
    }

    #[test]
    fn failed_create_does_not_classify_an_input_as_output() {
        let f = Fixture::new();
        std::fs::write(f.0.join("data"), b"input").unwrap();
        let host = f.host();
        let root = host.root(0);
        host.lookup(root, OsStr::new("data")).unwrap();
        assert!(host
            .create(
                root,
                OsStr::new("data"),
                NewKind::File { mode: 0o600 },
                true
            )
            .is_err());
        let trace = host.finish();
        assert!(!trace.written.contains(&f.0.join("data")));
        let mut physical = Physical::new(&f.0, &f.0);
        let (inputs, _) = build_inputs(
            &f.0,
            &mut physical,
            &trace,
            &Ignore::new(&[], None, &[]),
            &BTreeSet::new(),
        )
        .unwrap();
        assert!(inputs.iter().any(|input| input.path == "data"));
    }

    #[test]
    fn open_file_remains_readable_and_writable_after_unlink() {
        let f = Fixture::new();
        std::fs::write(f.0.join("data"), b"input").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("data")).unwrap();
        host.open(node, libc::O_RDWR as u32).unwrap();
        host.remove(root, OsStr::new("data"), false).unwrap();
        host.write(node, 0, b"other").unwrap();
        let mut buffer = [0u8; 5];
        assert_eq!(host.read(node, 0, &mut buffer).unwrap().0, 5);
        assert_eq!(&buffer, b"other");
    }

    #[test]
    fn namespace_and_attribute_operations_write_through() {
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let (dir, _) = host
            .create(root, OsStr::new("dir"), NewKind::Dir { mode: 0o700 }, true)
            .unwrap();
        let (file, _) = host
            .create(dir, OsStr::new("file"), NewKind::File { mode: 0o600 }, true)
            .unwrap();
        host.write(file, 0, b"hello").unwrap();
        host.setattr(
            file,
            &SetAttr {
                mode: Some(0o640),
                size: Some(3),
                ..Default::default()
            },
        )
        .unwrap();
        host.link(file, dir, OsStr::new("hard")).unwrap();
        let (hard, _) = host.lookup(dir, OsStr::new("hard")).unwrap();
        assert_eq!(file, hard);
        host.rename(dir, OsStr::new("file"), root, OsStr::new("moved"))
            .unwrap();
        host.create(
            root,
            OsStr::new("sym"),
            NewKind::Symlink {
                target: OsString::from("moved"),
            },
            true,
        )
        .unwrap();
        host.create(
            root,
            OsStr::new("fifo"),
            NewKind::Fifo { mode: 0o600 },
            true,
        )
        .unwrap();
        host.create(
            root,
            OsStr::new("sock"),
            NewKind::Socket { mode: 0o600 },
            true,
        )
        .unwrap();
        assert_eq!(std::fs::read(f.0.join("moved")).unwrap(), b"hel");
        assert_eq!(
            std::fs::read_link(f.0.join("sym")).unwrap(),
            Path::new("moved")
        );
        assert_eq!(host.getattr(file).unwrap().mode, 0o640);
        host.remove(root, OsStr::new("sock"), false).unwrap();
        host.remove(root, OsStr::new("fifo"), false).unwrap();
    }

    #[test]
    fn exports_have_distinct_nodes_canonical_paths_and_boundaries() {
        let f = Fixture::new();
        let checkout = f.0.join("checkout");
        let tools = f.0.join("tools");
        std::fs::create_dir(&checkout).unwrap();
        std::fs::create_dir(&tools).unwrap();
        std::fs::write(checkout.join("file"), b"shared").unwrap();
        hard_link(checkout.join("file"), tools.join("file")).unwrap();
        std::fs::write(checkout.join("state"), b"hidden").unwrap();
        std::fs::write(tools.join("state"), b"hidden").unwrap();
        symlink("tools", f.0.join("tool-alias")).unwrap();
        let host = UnixHost::new(
            &[checkout.clone(), f.0.join("tool-alias"), checkout.clone()],
            [PathBuf::from("state")],
        )
        .unwrap();
        assert_eq!(host.export_count(), 3);
        assert_eq!(host.export_path(0), Some(checkout.clone()));
        assert_eq!(host.export_path(1), Some(tools.clone()));
        assert_eq!(host.export_path(2), Some(checkout.clone()));
        assert_eq!(host.export_path(3), None);
        assert_ne!(host.root(0), host.root(1));
        assert_ne!(host.root(0), host.root(2));
        let (first, _) = host.lookup(host.root(0), OsStr::new("file")).unwrap();
        let (second, _) = host.lookup(host.root(1), OsStr::new("file")).unwrap();
        let (third, _) = host.lookup(host.root(2), OsStr::new("file")).unwrap();
        assert_ne!(first, second);
        assert_ne!(first, third);
        assert_eq!(
            host.rename(
                host.root(0),
                OsStr::new("file"),
                host.root(1),
                OsStr::new("moved")
            )
            .unwrap_err()
            .raw_os_error(),
            Some(libc::EXDEV)
        );
        assert_eq!(
            host.link(first, host.root(1), OsStr::new("linked"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EXDEV)
        );
        assert!(host.lookup(host.root(0), OsStr::new("state")).is_err());
        assert!(host.lookup(host.root(1), OsStr::new("state")).is_err());
        let trace = host.finish();
        assert!(trace.touched.contains_key(&checkout.join("file")));
        assert!(trace.touched.contains_key(&tools.join("file")));
        assert!(!trace.touched.contains_key(&f.0.join("tool-alias/file")));
        assert!(!trace.touched.contains_key(&checkout.join("state")));
        assert!(!trace.touched.contains_key(&tools.join("state")));
    }

    /// Descriptors this process holds for files under `root`. Other tests run in this process and hold their own
    /// descriptors, so a count of every descriptor moves with them. The host's own are the ones under its fixture.
    fn review_open_descriptors(root: &Path) -> usize {
        let root = std::fs::canonicalize(root).unwrap();
        let dir = if cfg!(target_os = "linux") {
            "/proc/self/fd"
        } else {
            "/dev/fd"
        };
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
            .filter(|&fd| review_fd_path(fd).is_some_and(|path| path.starts_with(&root)))
            .count()
    }

    #[cfg(target_os = "linux")]
    fn review_fd_path(fd: i32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/self/fd/{fd}")).ok()
    }

    #[cfg(target_os = "macos")]
    fn review_fd_path(fd: i32) -> Option<PathBuf> {
        let mut buf = [0 as libc::c_char; libc::PATH_MAX as usize];
        if unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
            return None;
        }
        let path = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
        path.to_str().ok().map(PathBuf::from)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn review_fd_path(_fd: i32) -> Option<PathBuf> {
        None
    }

    /// R1: a file its owner may open neither for read nor for write is written and read as its owner, and its mode
    /// is restored to 0000 afterwards.
    #[test]
    fn review_r1_owner_writes_and_reads_a_created_0000_file() {
        let f = Fixture::new();
        let host = f.host().with_owner_override();
        let root = host.root(0);
        let (node, _) = host
            .create(
                root,
                OsStr::new("locked"),
                NewKind::File { mode: 0o000 },
                true,
            )
            .unwrap();
        host.write(node, 0, b"abc").unwrap();
        let mut bytes = [0u8; 3];
        assert_eq!(host.read(node, 0, &mut bytes).unwrap().0, 3);
        assert_eq!(&bytes, b"abc");
        let mode = std::fs::metadata(f.0.join("locked"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o000, "the owner's mode is restored");
    }

    /// R3: chmod needs ownership, not access. A file its owner may not read takes a mode change without a pin.
    #[test]
    fn review_r3_chmod_of_a_created_0200_file_without_a_pin() {
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host
            .create(root, OsStr::new("wo"), NewKind::File { mode: 0o200 }, true)
            .unwrap();
        host.setattr(
            node,
            &SetAttr {
                mode: Some(0o644),
                ..SetAttr::default()
            },
        )
        .unwrap();
        let mode = std::fs::metadata(f.0.join("wo"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o644);
    }

    /// The count moves with the descriptors a test holds under its own root and with nothing else, so the bound
    /// the lookup test asserts is measured against real descriptors and not a counter that always reads zero.
    #[test]
    fn review_open_descriptors_counts_this_roots_descriptors() {
        let f = Fixture::new();
        std::fs::write(f.0.join("file"), b"x").unwrap();
        let before = review_open_descriptors(&f.0);
        let held: Vec<std::fs::File> = (0..5)
            .map(|_| std::fs::File::open(f.0.join("file")).unwrap())
            .collect();
        assert_eq!(review_open_descriptors(&f.0), before + 5);
        drop(held);
        assert_eq!(review_open_descriptors(&f.0), before);
    }

    /// Restores a directory's permission bits when the test ends, so the fixture can be removed.
    struct RestoreMode(PathBuf);
    impl Drop for RestoreMode {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }

    #[test]
    fn review_f12_lookup_through_searchable_unreadable_directory() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("fixtures")).unwrap();
        std::fs::write(f.0.join("fixtures/config"), b"present").unwrap();
        std::fs::set_permissions(f.0.join("fixtures"), std::fs::Permissions::from_mode(0o111))
            .unwrap();
        let _restore = RestoreMode(f.0.join("fixtures"));
        assert!(
            std::fs::metadata(f.0.join("fixtures/config")).is_ok(),
            "precondition: native stat succeeds through a searchable directory"
        );
        let host = f.host();
        let (dir, _) = host
            .lookup(host.root(0), OsStr::new("fixtures"))
            .expect("lookup through a searchable, unreadable directory must succeed");
        let (file, _) = host
            .lookup(dir, OsStr::new("config"))
            .expect("lookup under a searchable, unreadable directory must succeed");
        let mut buffer = [0u8; 7];
        assert_eq!(host.read(file, 0, &mut buffer).unwrap().0, 7);
        let trace = host.finish();
        assert!(trace.touched.contains_key(&f.0.join("fixtures")));
        assert!(trace.touched.contains_key(&f.0.join("fixtures/config")));
    }

    #[test]
    fn review_f12_control_lookup_through_readable_directory() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("fixtures")).unwrap();
        std::fs::write(f.0.join("fixtures/config"), b"present").unwrap();
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("fixtures")).unwrap();
        let (file, _) = host.lookup(dir, OsStr::new("config")).unwrap();
        let mut buffer = [0u8; 7];
        assert_eq!(host.read(file, 0, &mut buffer).unwrap().0, 7);
        let trace = host.finish();
        assert!(trace.touched.contains_key(&f.0.join("fixtures/config")));
    }

    #[test]
    fn review_f14_names_only_listing_keeps_no_child_descriptors() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        for i in 0..300 {
            std::fs::write(f.0.join(format!("dir/e{i:03}")), b"x").unwrap();
        }
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        let before = review_open_descriptors(&f.0);
        let listing = host.list(dir, false).unwrap();
        let after = review_open_descriptors(&f.0);
        assert_eq!(listing.entries.len(), 300);
        assert_eq!(
            after,
            before,
            "a names-only listing of 300 children kept {} descriptors under the root",
            after.saturating_sub(before)
        );
    }

    #[test]
    fn review_f14_control_late_entry_reads_after_a_names_only_listing() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        for i in 0..300 {
            std::fs::write(f.0.join(format!("dir/e{i:03}")), format!("{i}")).unwrap();
        }
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        drop(host.list(dir, false).unwrap());
        let (late, attr) = host.lookup(dir, OsStr::new("e299")).unwrap();
        assert_eq!(attr.size, 3);
        let mut buffer = [0u8; 3];
        assert_eq!(host.read(late, 0, &mut buffer).unwrap().0, 3);
        assert_eq!(&buffer, b"299");
    }

    #[test]
    fn review_f15_create_keeps_the_requested_mode_under_a_nonzero_umask() {
        // The umask belongs to the process and the harness runs tests in parallel, so the
        // assertions run in a child process that sets its own umask first.
        if std::env::var_os("STOOP_REVIEW_UMASK_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "overlay::host_unix::host_tests::review_f15_create_keeps_the_requested_mode_under_a_nonzero_umask",
                    "--nocapture",
                ])
                .env("STOOP_REVIEW_UMASK_CHILD", "1")
                .status()
                .unwrap();
            assert!(status.success(), "umask child run failed: {status}");
            return;
        }
        unsafe { libc::umask(0o022) };
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let requests = [
            ("file", NewKind::File { mode: 0o666 }, 0o666),
            ("dir", NewKind::Dir { mode: 0o777 }, 0o777),
            ("fifo", NewKind::Fifo { mode: 0o666 }, 0o666),
            ("socket", NewKind::Socket { mode: 0o666 }, 0o666),
        ];
        let mut wrong = Vec::new();
        for (name, kind, want) in requests {
            host.create(root, OsStr::new(name), kind, true).unwrap();
            let got = std::fs::symlink_metadata(f.0.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            println!("review_f15 {name}: requested {want:o}, got {got:o}");
            if got != want {
                wrong.push(format!("{name} got {got:o}, requested {want:o}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "umask 022 changed the requested mode: {wrong:?}"
        );
    }
    /// H1: a truncate by path (a SETATTR that has no open of its own) while the file is open
    /// read-only must truncate the file. The read-only pin cannot be truncated; the name can.
    #[test]
    fn review_h1_truncate_by_path_with_a_read_only_pin_truncates_the_file() {
        let f = Fixture::new();
        std::fs::write(f.0.join("file"), b"abcdef").unwrap();
        let host = f.host();
        let (node, _) = host.lookup(host.root(0), OsStr::new("file")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        host.setattr(
            node,
            &SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(f.0.join("file")).unwrap(), b"");
        host.release(node);
    }

    /// H3: owner and group go through the pinned descriptor, as a native fchown does, so they
    /// succeed on an unlinked open file instead of being refused.
    #[test]
    fn review_h3_chown_through_the_pin_serves_an_unlinked_open_file() {
        let f = Fixture::new();
        std::fs::write(f.0.join("file"), b"abc").unwrap();
        let host = f.host();
        let (node, _) = host.lookup(host.root(0), OsStr::new("file")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        std::fs::remove_file(f.0.join("file")).unwrap();
        let uid = unsafe { libc::geteuid() };
        host.setattr(
            node,
            &SetAttr {
                uid: Some(uid),
                ..SetAttr::default()
            },
        )
        .unwrap();
        host.release(node);
    }

    /// H4: a non-exclusive create over an open file adds an open; the first release must not drop
    /// the pin the other open still holds.
    #[test]
    fn review_h4_create_over_an_open_file_keeps_the_pin_for_every_open() {
        let f = Fixture::new();
        std::fs::write(f.0.join("file"), b"abc").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("file")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        host.create_open(
            root,
            OsStr::new("file"),
            NewKind::File { mode: 0o644 },
            false,
            libc::O_RDWR as u32,
        )
        .unwrap();
        host.release(node);
        assert!(host.pinned(node), "the other open still holds the pin");
        host.release(node);
        assert!(!host.pinned(node), "the last release drops the pin");
    }

    /// H5: a read open must fail at the open when the pin cannot read, as a native open does.
    #[test]
    fn review_h5_read_open_of_a_write_only_pin_fails_at_the_open() {
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host
            .create(
                root,
                OsStr::new("wonly"),
                NewKind::File { mode: 0o200 },
                true,
            )
            .unwrap();
        host.open(node, libc::O_WRONLY as u32).unwrap();
        let read = host.open(node, libc::O_RDONLY as u32);
        assert_eq!(read.unwrap_err().raw_os_error(), Some(libc::EACCES));
        host.release(node);
    }

    /// H6: when the name is gone, a pin that cannot be upgraded reports the upgrade's own error, not
    /// the missing name's. The owner may not write this file, so the descriptor's /proc route refuses
    /// with EACCES, and that is the error the command gets.
    #[cfg(target_os = "linux")]
    #[test]
    fn review_h6_upgrade_reports_its_own_error_when_the_name_is_gone() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        std::fs::write(f.0.join("ro"), b"abc").unwrap();
        std::fs::set_permissions(f.0.join("ro"), std::fs::Permissions::from_mode(0o444)).unwrap();
        let host = f.host();
        let (node, _) = host.lookup(host.root(0), OsStr::new("ro")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        std::fs::remove_file(f.0.join("ro")).unwrap();
        let upgrade = host.open(node, libc::O_RDWR as u32);
        assert_eq!(upgrade.unwrap_err().raw_os_error(), Some(libc::EACCES));
        host.release(node);
    }

    /// Owner override: a file created 0444 takes a truncate and a write from its owner, and keeps
    /// its exact mode afterwards. Only a frontend without opens (NFS) gets this.
    #[test]
    fn review_owner_override_truncates_and_writes_a_created_0444_file_as_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let host = UnixHost::new(std::slice::from_ref(&f.0), [])
            .unwrap()
            .with_owner_override();
        let root = host.root(0);
        let (node, _) = host
            .create(root, OsStr::new("obj"), NewKind::File { mode: 0o444 }, true)
            .unwrap();
        host.setattr(
            node,
            &SetAttr {
                size: Some(0),
                ..SetAttr::default()
            },
        )
        .unwrap();
        host.write(node, 0, b"data").unwrap();
        assert_eq!(std::fs::read(f.0.join("obj")).unwrap(), b"data");
        let mode = std::fs::metadata(f.0.join("obj"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o444, "the exact mode is put back");
    }

    /// Owner override: a file created 0200 is read back by its owner, and keeps its mode.
    #[test]
    fn review_owner_override_reads_a_created_0200_file_as_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let f = Fixture::new();
        let host = UnixHost::new(std::slice::from_ref(&f.0), [])
            .unwrap()
            .with_owner_override();
        let root = host.root(0);
        let (node, _) = host
            .create(root, OsStr::new("wo"), NewKind::File { mode: 0o200 }, true)
            .unwrap();
        host.write(node, 0, b"abc").unwrap();
        let mut buf = [0u8; 3];
        let (count, _) = host.read(node, 0, &mut buf).unwrap();
        assert_eq!(&buf[..count], b"abc");
        let mode = std::fs::metadata(f.0.join("wo"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o200, "the exact mode is put back");
    }

    /// Control: without the override a host refuses the truncate of a 0444 file, as natively.
    #[test]
    fn review_owner_override_stays_off_without_the_flag() {
        let f = Fixture::new();
        let host = UnixHost::new(std::slice::from_ref(&f.0), []).unwrap();
        let root = host.root(0);
        let (node, _) = host
            .create(root, OsStr::new("obj"), NewKind::File { mode: 0o444 }, true)
            .unwrap();
        assert!(
            host.setattr(
                node,
                &SetAttr {
                    size: Some(0),
                    ..SetAttr::default()
                }
            )
            .is_err(),
            "a 0444 file refuses the truncate without the override"
        );
        assert!(
            host.write(node, 0, b"x").is_err(),
            "a 0444 file refuses a by-name write without the override"
        );
    }

    #[test]
    fn review_f14r_lookups_and_reads_hold_no_file_descriptors() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        for i in 0..3000 {
            std::fs::write(f.0.join(format!("dir/e{i:04}")), b"x").unwrap();
        }
        let host = f.host();
        let (dir, _) = host.lookup(host.root(0), OsStr::new("dir")).unwrap();
        let before = review_open_descriptors(&f.0);
        for i in 0..3000 {
            let name = format!("e{i:04}");
            let (file, _) = host.lookup(dir, OsStr::new(&name)).unwrap();
            let mut byte = [0u8; 1];
            assert_eq!(host.read(file, 0, &mut byte).unwrap().0, 1);
        }
        let after = review_open_descriptors(&f.0);
        assert_eq!(
            after,
            before,
            "3,000 lookups and reads kept {} descriptors under the root",
            after.saturating_sub(before)
        );
    }

    /// F2N: an NFS client renames the open file aside, renames a new file over the name and reads the old inode
    /// through its handle with no open. The old bytes bind the prior of the name the inode had before the run.
    #[test]
    fn review_f2n_renamed_aside_then_read_binds_the_original_name() {
        let f = Fixture::new();
        std::fs::write(f.0.join("config"), b"old").unwrap();
        let expected = crate::input::identify(&f.0.join("config"), true, false).unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.rename(root, OsStr::new("config"), root, OsStr::new(".nfs1"))
            .unwrap();
        let (tmp, _) = host
            .create(root, OsStr::new("tmp"), NewKind::File { mode: 0o644 }, true)
            .unwrap();
        host.write(tmp, 0, b"new").unwrap();
        host.rename(root, OsStr::new("tmp"), root, OsStr::new("config"))
            .unwrap();
        let mut bytes = [0u8; 3];
        host.read(node, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        let trace = host.finish();
        assert_eq!(trace.priors.get("config"), Some(&expected));
        assert!(trace.bound_priors.contains("config"));
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N: a command pins a file, renames it aside, writes a new file under its name and reads the old bytes
    /// through the pinned descriptor. The read binds the prior of the name the file had before the run.
    #[test]
    fn review_f2n_by_hand_sequence_through_a_pin_binds_the_original_name() {
        let f = Fixture::new();
        std::fs::write(f.0.join("config"), b"old").unwrap();
        let expected = crate::input::identify(&f.0.join("config"), true, false).unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        host.rename(root, OsStr::new("config"), root, OsStr::new("config.old"))
            .unwrap();
        let (fresh, _) = host
            .create(
                root,
                OsStr::new("config"),
                NewKind::File { mode: 0o644 },
                true,
            )
            .unwrap();
        host.write(fresh, 0, b"new").unwrap();
        let mut bytes = [0u8; 3];
        host.read(node, 0, &mut bytes).unwrap();
        host.release(node);
        assert_eq!(&bytes, b"old");
        let trace = host.finish();
        assert_eq!(trace.priors.get("config"), Some(&expected));
        assert!(trace.bound_priors.contains("config"));
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N: a file read through a folder the run renamed, after the lookup that observed it, binds nothing, hashes
    /// nothing and is not refused. The shared comparison decides names under a folder the run renamed (issue #330).
    #[test]
    fn review_f2n_lookup_then_folder_rename_then_read_binds_nothing() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/file"), b"old").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (dir, _) = host.lookup(root, OsStr::new("dir")).unwrap();
        let (file, _) = host.lookup(dir, OsStr::new("file")).unwrap();
        host.rename(root, OsStr::new("dir"), root, OsStr::new("dir.old"))
            .unwrap();
        let spent = host.prior_bytes_used();
        let mut bytes = [0u8; 3];
        host.read(file, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        assert_eq!(host.prior_bytes_used(), spent, "no prior was hashed");
        let trace = host.finish();
        assert!(trace.bound_priors.is_empty(), "{:?}", trace.bound_priors);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N: a file first reached under a folder the run renamed has no original name, so a read binds nothing and
    /// hashes nothing.
    #[test]
    fn review_f2n_fresh_lookup_under_a_renamed_folder_binds_nothing() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/file"), b"old").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (dir, _) = host.lookup(root, OsStr::new("dir")).unwrap();
        host.rename(root, OsStr::new("dir"), root, OsStr::new("dir.old"))
            .unwrap();
        let spent = host.prior_bytes_used();
        let (file, _) = host.lookup(dir, OsStr::new("file")).unwrap();
        let mut bytes = [0u8; 3];
        host.read(file, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        assert_eq!(host.prior_bytes_used(), spent, "no prior was hashed");
        assert!(host.original_names_of(file).is_empty());
        let trace = host.finish();
        assert!(trace.bound_priors.is_empty(), "{:?}", trace.bound_priors);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N: a command holds a file, moves its folder away, creates a file of the same name with other bytes, and reads
    /// the held file. The creation changed a name the run had observed, so verify_before_change refuses the proof, and
    /// that refusal is the only one.
    #[test]
    fn review_f2n_recreated_name_under_a_moved_folder_is_refused_as_changed_before_write() {
        let f = Fixture::new();
        std::fs::create_dir(f.0.join("dir")).unwrap();
        std::fs::write(f.0.join("dir/file"), b"old").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (dir, _) = host.lookup(root, OsStr::new("dir")).unwrap();
        let (held, _) = host.lookup(dir, OsStr::new("file")).unwrap();
        host.rename(root, OsStr::new("dir"), root, OsStr::new("dir.old"))
            .unwrap();
        let (fresh_dir, _) = host
            .create(root, OsStr::new("dir"), NewKind::Dir { mode: 0o755 }, true)
            .unwrap();
        let (fresh, _) = host
            .create(
                fresh_dir,
                OsStr::new("file"),
                NewKind::File { mode: 0o644 },
                true,
            )
            .unwrap();
        host.write(fresh, 0, b"new").unwrap();
        let mut bytes = [0u8; 3];
        host.read(held, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        let trace = host.finish();
        assert!(
            trace
                .unsound
                .iter()
                .any(|reason| reason.contains("input changed before write")
                    && reason.contains("dir/file")),
            "{:?}",
            trace.unsound
        );
        assert!(
            trace
                .unsound
                .iter()
                .all(|reason| reason.contains("input changed before write")),
            "{:?}",
            trace.unsound
        );
    }

    /// F2N: a command writes a file under its original name, renames it aside and reads it. The read binds the prior
    /// the write captured, which is the bytes before the write, and is not refused.
    #[test]
    fn review_f2n_written_then_renamed_aside_binds_the_stored_prior() {
        let f = Fixture::new();
        std::fs::write(f.0.join("config"), b"old").unwrap();
        let expected = crate::input::identify(&f.0.join("config"), true, false).unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.write(node, 0, b"new").unwrap();
        host.rename(root, OsStr::new("config"), root, OsStr::new("config.aside"))
            .unwrap();
        let mut bytes = [0u8; 3];
        host.read(node, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"new");
        let trace = host.finish();
        assert_eq!(trace.priors.get("config"), Some(&expected));
        assert!(trace.bound_priors.contains("config"));
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N: the run creates a file in a folder, renames the folder away and back, and looks the file up again. The
    /// file has no original name, because the run created it.
    #[test]
    fn review_f2n_created_file_moved_with_its_folder_has_no_original_name() {
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let (dir, _) = host
            .create(root, OsStr::new("d"), NewKind::Dir { mode: 0o755 }, true)
            .unwrap();
        let (created, _) = host
            .create(dir, OsStr::new("x"), NewKind::File { mode: 0o644 }, true)
            .unwrap();
        host.rename(root, OsStr::new("d"), root, OsStr::new("e"))
            .unwrap();
        host.rename(root, OsStr::new("e"), root, OsStr::new("d"))
            .unwrap();
        let (again, _) = host.lookup(dir, OsStr::new("x")).unwrap();
        assert!(again == created, "the same inode comes back");
        assert!(host.original_names_of(again).is_empty());
    }

    /// F2N: a command pins a file, the file stops being readable by name, and the command renames it aside and reads
    /// it through the pin. The rename could not capture what the name held, so the read is refused, naming the name.
    #[test]
    fn review_f2n_renamed_aside_without_a_captured_prior_is_refused_naming_the_file() {
        // Root reads any file by name, so the rename captures the prior and nothing is refused.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let f = Fixture::new();
        std::fs::write(f.0.join("config"), b"old").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.open(node, libc::O_RDONLY as u32).unwrap();
        std::fs::set_permissions(f.0.join("config"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        host.rename(root, OsStr::new("config"), root, OsStr::new("config.old"))
            .unwrap();
        let mut bytes = [0u8; 3];
        host.read(node, 0, &mut bytes).unwrap();
        host.release(node);
        assert_eq!(&bytes, b"old");
        let trace = host.finish();
        assert!(!trace.priors.contains_key("config"), "{:?}", trace.priors);
        assert!(
            trace.unsound.iter().any(|reason| reason.contains("config")
                && reason.contains("its earlier bytes were not captured")),
            "{:?}",
            trace.unsound
        );
    }

    /// F2N control: a file the run created, renamed and then read binds nothing and is not refused.
    #[test]
    fn review_f2n_control_created_renamed_then_read_binds_nothing() {
        let f = Fixture::new();
        let host = f.host();
        let root = host.root(0);
        let (tmp, _) = host
            .create(root, OsStr::new("tmp"), NewKind::File { mode: 0o644 }, true)
            .unwrap();
        host.write(tmp, 0, b"x").unwrap();
        host.rename(root, OsStr::new("tmp"), root, OsStr::new("out"))
            .unwrap();
        let (out, _) = host.lookup(root, OsStr::new("out")).unwrap();
        let mut byte = [0u8; 1];
        host.read(out, 0, &mut byte).unwrap();
        let trace = host.finish();
        assert!(trace.bound_priors.is_empty(), "{:?}", trace.bound_priors);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    /// F2N control: a name renamed aside and back again, then read, binds nothing extra and is not refused.
    #[test]
    fn review_f2n_control_renamed_aside_and_back_then_read_binds_nothing() {
        let f = Fixture::new();
        std::fs::write(f.0.join("config"), b"old").unwrap();
        let host = f.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.rename(root, OsStr::new("config"), root, OsStr::new("config.tmp"))
            .unwrap();
        host.rename(root, OsStr::new("config.tmp"), root, OsStr::new("config"))
            .unwrap();
        let mut bytes = [0u8; 3];
        host.read(node, 0, &mut bytes).unwrap();
        assert_eq!(&bytes, b"old");
        let trace = host.finish();
        assert!(trace.bound_priors.is_empty(), "{:?}", trace.bound_priors);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }
}

#[cfg(target_os = "linux")]
struct HostPermit<'a>(Option<super::stop::MutationPermit<'a>>);

#[cfg(target_os = "linux")]
impl HostPermit<'_> {
    fn is_probe(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(super::stop::MutationPermit::is_probe)
    }

    fn mark_dirty(&self) {
        if let Some(permit) = &self.0 {
            permit.mark_dirty();
        }
    }

    fn note_probe_created(&self) {
        if let Some(permit) = &self.0 {
            permit.note_probe_created();
        }
    }

    fn set_probe_node(&self, node: Node) {
        if let Some(permit) = &self.0 {
            permit.set_probe_node(node.0);
        }
    }

    fn note_probe_removed(&self) {
        if let Some(permit) = &self.0 {
            permit.note_probe_removed();
        }
    }
}

#[cfg(not(target_os = "linux"))]
struct HostPermit;

#[cfg(not(target_os = "linux"))]
impl HostPermit {
    #[inline(always)]
    fn is_probe(&self) -> bool {
        false
    }
    #[inline(always)]
    fn mark_dirty(&self) {}
    #[inline(always)]
    fn note_probe_created(&self) {}
    #[inline(always)]
    fn set_probe_node(&self, _node: Node) {}
    #[inline(always)]
    fn note_probe_removed(&self) {}
}

#[cfg(target_os = "linux")]
impl UnixHost {
    fn admit_mutation(&self) -> io::Result<HostPermit<'_>> {
        match &self.stop {
            Some(stop) => stop.admit_mutation().map(|permit| HostPermit(Some(permit))),
            None => Ok(HostPermit(None)),
        }
    }

    fn admit_create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: &NewKind,
        exclusive: bool,
    ) -> io::Result<HostPermit<'_>> {
        match &self.stop {
            Some(stop) => stop
                .admit_create(
                    dir == self.root_0,
                    exclusive,
                    matches!(kind, NewKind::File { .. }),
                    name,
                )
                .map(|permit| HostPermit(Some(permit))),
            None => Ok(HostPermit(None)),
        }
    }

    fn admit_node_mutation(&self, node: Node) -> io::Result<HostPermit<'_>> {
        match &self.stop {
            Some(stop) => stop
                .admit_node_mutation(node.0)
                .map(|permit| HostPermit(Some(permit))),
            None => Ok(HostPermit(None)),
        }
    }

    fn admit_rename(
        &self,
        from_dir: Node,
        to_dir: Node,
        flags: u32,
        from: &OsStr,
        to: &OsStr,
    ) -> io::Result<HostPermit<'_>> {
        match &self.stop {
            Some(stop) => stop
                .admit_rename(
                    from_dir == self.root_0,
                    to_dir == self.root_0,
                    flags,
                    from,
                    to,
                )
                .map(|permit| HostPermit(Some(permit))),
            None => Ok(HostPermit(None)),
        }
    }

    fn admit_remove(&self, dir: Node, rmdir: bool, name: &OsStr) -> io::Result<HostPermit<'_>> {
        match &self.stop {
            Some(stop) => stop
                .admit_remove(dir == self.root_0, rmdir, name)
                .map(|permit| HostPermit(Some(permit))),
            None => Ok(HostPermit(None)),
        }
    }

    fn is_probe_absent_lookup(&self, dir: Node, name: &OsStr) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|stop| stop.is_probe_absent_lookup(dir == self.root_0, name))
    }

    fn is_probe_node(&self, node: Node) -> bool {
        self.stop
            .as_ref()
            .is_some_and(|stop| stop.is_probe_node(node.0))
    }
}

#[cfg(not(target_os = "linux"))]
impl UnixHost {
    #[inline(always)]
    fn admit_mutation(&self) -> io::Result<HostPermit> {
        Ok(HostPermit)
    }

    #[inline(always)]
    fn admit_create(
        &self,
        _dir: Node,
        _name: &OsStr,
        _kind: &NewKind,
        _exclusive: bool,
    ) -> io::Result<HostPermit> {
        Ok(HostPermit)
    }

    #[inline(always)]
    fn admit_node_mutation(&self, _node: Node) -> io::Result<HostPermit> {
        Ok(HostPermit)
    }

    #[inline(always)]
    fn admit_rename(
        &self,
        _from_dir: Node,
        _to_dir: Node,
        _flags: u32,
        _from: &OsStr,
        _to: &OsStr,
    ) -> io::Result<HostPermit> {
        Ok(HostPermit)
    }

    #[inline(always)]
    fn admit_remove(&self, _dir: Node, _rmdir: bool, _name: &OsStr) -> io::Result<HostPermit> {
        Ok(HostPermit)
    }

    #[inline(always)]
    fn is_probe_absent_lookup(&self, _dir: Node, _name: &OsStr) -> bool {
        false
    }

    #[inline(always)]
    fn is_probe_node(&self, _node: Node) -> bool {
        false
    }
}

impl UnixHost {
    /// `keep` receives the descriptor that created a regular file, when the caller asked for it.
    fn create_inner(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
        keep: Option<&mut Option<File>>,
    ) -> io::Result<(Node, Attr)> {
        let permit = self.admit_create(dir, name, &kind, exclusive)?;
        let is_probe = permit.is_probe();
        let mut created_probe = false;
        let result = self.create_inner_unlocked(
            dir,
            name,
            kind,
            exclusive,
            keep,
            is_probe,
            &mut created_probe,
        );
        if created_probe {
            permit.note_probe_created();
            if let Ok((node, _)) = &result {
                permit.set_probe_node(*node);
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn create_inner_unlocked(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
        mut keep: Option<&mut Option<File>>,
        is_probe: bool,
        created_probe: &mut bool,
    ) -> io::Result<(Node, Attr)> {
        let table = self.table.lock().unwrap();
        let (parent, path) = table.directory(dir)?;
        let alias = Self::alias(parent, path, name)?;
        if self.is_hidden(&alias.path) {
            return Err(errno(libc::EACCES));
        }
        let old = match stat_at(&alias.parent, &alias.name) {
            Ok(stat) => Some(stat),
            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => None,
            Err(err) => return Err(err),
        };
        // The client skips truncation or appending on a file it believes it made. Told the name
        // exists, it looks again, now finds the file, and opens it as it would without this mode.
        #[cfg(target_os = "macos")]
        if old.is_some() && self.refuse_collision(&alias)? {
            return Err(errno(libc::EEXIST));
        }
        if matches!(&kind, NewKind::File { .. })
            && old
                .as_ref()
                .is_some_and(|stat| exclusive || stat.st_mode & libc::S_IFMT != libc::S_IFREG)
        {
            return Err(errno(libc::EEXIST));
        }
        let parent_id = table.get(dir)?.identity;
        let change = if is_probe || (old.is_some() && matches!(&kind, NewKind::File { .. })) {
            None
        } else {
            Some(self.before_change(
                &alias,
                old.as_ref(),
                Some(parent_id),
                old.is_none() && matches!(kind, NewKind::Dir { .. }),
            ))
        };
        let mut created = old.is_none();
        let result = match &kind {
            NewKind::File { mode } => {
                let pinning = keep.is_some();
                let flags = libc::O_CREAT
                    | if pinning {
                        libc::O_RDWR
                    } else {
                        libc::O_WRONLY
                    }
                    | if exclusive || old.is_none() {
                        libc::O_EXCL
                    } else {
                        0
                    };
                match self.checked(open_at(
                    &alias.parent,
                    &alias.name,
                    flags,
                    *mode as libc::mode_t,
                )) {
                    Ok(file) => {
                        if old.is_none() {
                            *created_probe = true;
                        }
                        let result = match &old {
                            Some(old) => {
                                let current = stat_fd(&file)?;
                                if (old.st_dev, old.st_ino) != (current.st_dev, current.st_ino) {
                                    self.recorder
                                        .veto("overlay create target changed during open");
                                }
                                Ok(())
                            }
                            None => set_fd_mode(&file, *mode),
                        };
                        if result.is_ok() {
                            if let Some(slot) = keep.as_mut() {
                                **slot = Some(file);
                            }
                        }
                        result
                    }
                    Err(err)
                        if !exclusive
                            && old.is_none()
                            && err.raw_os_error() == Some(libc::EEXIST) =>
                    {
                        self.recorder
                            .veto("overlay create raced with another writer");
                        created = false;
                        open_at(&alias.parent, &alias.name, libc::O_WRONLY, 0).map(drop)
                    }
                    Err(err) => Err(err),
                }
            }
            NewKind::Dir { mode } => syscall_result(unsafe {
                libc::mkdirat(
                    alias.parent.as_raw_fd(),
                    alias.name.as_ptr(),
                    *mode as libc::mode_t,
                )
            })
            .and_then(|()| set_mode_at(&alias.parent, &alias.name, *mode)),
            NewKind::Fifo { mode } => syscall_result(unsafe {
                libc::mkfifoat(
                    alias.parent.as_raw_fd(),
                    alias.name.as_ptr(),
                    *mode as libc::mode_t,
                )
            })
            .and_then(|()| set_mode_at(&alias.parent, &alias.name, *mode)),
            NewKind::Symlink { target } => {
                let target = CString::new(target.as_bytes()).map_err(|_| errno(libc::EINVAL))?;
                syscall_result(unsafe {
                    libc::symlinkat(
                        target.as_ptr(),
                        alias.parent.as_raw_fd(),
                        alias.name.as_ptr(),
                    )
                })
            }
            NewKind::Socket { mode } => {
                socket_at(&alias.parent, &alias.name, *mode).map_err(|error| {
                    if error.raw_os_error() == Some(libc::EADDRINUSE) {
                        errno(libc::EEXIST)
                    } else {
                        error
                    }
                })
            }
        };
        result?;
        if let (true, Some(change)) = (created, change) {
            self.commit_changes(vec![change]);
        }
        drop(table);
        let (node, attr) = self.lookup_entry(dir, name, !is_probe)?;
        if created {
            let mut table = self.table.lock().unwrap();
            let entry = table
                .entries
                .get_mut(&node)
                .ok_or_else(|| errno(libc::ESTALE))?;
            entry.created = true;
            if is_probe {
                entry.original.clear();
            }
        }
        Ok((node, attr))
    }
    fn lookup_entry(&self, dir: Node, name: &OsStr, record: bool) -> io::Result<(Node, Attr)> {
        let mut table = self.table.lock().unwrap();
        let (parent, path) = table.directory(dir)?;
        let alias = Self::alias(parent, path, name)?;
        if self.is_hidden(&alias.path) {
            return Err(errno(libc::ENOENT));
        }
        let stat = match stat_at(&alias.parent, &alias.name) {
            Ok(stat) => stat,
            Err(err) => {
                if record
                    && matches!(err.raw_os_error(), Some(libc::ENOENT) | Some(libc::ENOTDIR))
                    && !self.is_probe_absent_lookup(dir, name)
                {
                    self.recorder.touch(&alias.path, Seen::Absent, false);
                }
                return Err(err);
            }
        };
        // Files hold no descriptor after a lookup. FUSE OPEN pins one while the file is open.
        let handle = match kind(&stat)? {
            Kind::Dir => Some(Arc::new(
                self.checked(open_directory_at(&alias.parent, &alias.name))?,
            )),
            _ => None,
        };
        if let Some(fd) = &handle {
            let opened = stat_fd(fd)?;
            if (opened.st_dev, opened.st_ino) != (stat.st_dev, stat.st_ino) {
                self.recorder.veto("overlay entry changed during lookup");
                return Err(errno(libc::ESTALE));
            }
        }
        let export = table.get(dir)?.export;
        let original = self.first_sight_originals(&table, dir, &alias)?;
        let node = table.intern(alias, stat, handle, export, original)?;
        if record && !self.is_probe_node(node) {
            self.record(table.get(node)?, &stat, false);
        }
        Ok((node, attrs(&stat)?))
    }

    fn refuse(&self, reason: impl std::fmt::Display) {
        self.refused.store(true, Ordering::Relaxed);
        self.recorder
            .veto(format!("{}{reason}", super::portable::REFUSED));
    }

    /// Refuses the proof for a native binary, unless it is only read and belongs to a package
    /// version the recording allows.
    fn refuse_native(&self, used: &str, alias: &Alias, head: &[u8], file: Option<&File>) {
        if super::portable::native_reason(used, &alias.path, head, None).is_none() {
            return;
        }
        let package = Self::installed_package(alias);
        if used == "read"
            && package.as_deref().is_some_and(|package| {
                file.is_some_and(|file| super::portable::allow_native(package, &alias.path, file))
            })
        {
            return;
        }
        if let Some(reason) =
            super::portable::native_reason(used, &alias.path, head, package.as_deref())
        {
            self.refuse(reason);
        }
    }

    /// `name@version` of the installed package holding `alias`, read from its `package.json`
    /// through the folder descriptor, since the path itself may be mounted over.
    fn installed_package(alias: &Alias) -> Option<String> {
        const LIMIT: u64 = 1024 * 1024;
        let (folder, below) = super::portable::package_of(&alias.path)?;
        let manifest = CString::new(format!("{}package.json", "../".repeat(below))).ok()?;
        let fd = unsafe {
            libc::openat(
                alias.parent.as_raw_fd(),
                manifest.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(file, LIMIT), &mut bytes).ok()?;
        super::portable::package_version(&folder, &bytes)
    }

    /// The stored name of the entry `alias` reaches, when it is not the name asked for.
    #[cfg(target_os = "macos")]
    fn other_spelling(&self, alias: &Alias) -> io::Result<Option<OsString>> {
        let name = alias.name.to_bytes();
        if matches!(name, b"." | b"..")
            || super::portable::stored_as(alias.parent.as_raw_fd(), &alias.name, name)?
        {
            return Ok(None);
        }
        // The held descriptor, not a new open of `.`: a root's folder is covered by the mount.
        // Every caller holds the table lock, which serializes these reads.
        let listed = directory_names(&alias.parent)?;
        if listed.iter().any(|entry| entry.as_bytes() == name) {
            return Ok(None);
        }
        // Spellings the volume takes for one another: by case, or by Unicode form.
        let asked = stat_at(&alias.parent, &alias.name)?;
        for entry in listed {
            let stored = CString::new(entry.as_bytes())?;
            if stat_at(&alias.parent, &stored)
                .is_ok_and(|s| (s.st_dev, s.st_ino) == (asked.st_dev, asked.st_ino))
            {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    /// Whether `dir` holds `name` only under another spelling.
    #[cfg(target_os = "macos")]
    fn spelled_otherwise(&self, dir: Node, name: &OsStr) -> io::Result<bool> {
        let table = self.table.lock().unwrap();
        let (parent, path) = table.directory(dir)?;
        let alias = Self::alias(parent, path, name)?;
        if self.is_hidden(&alias.path) || stat_at(&alias.parent, &alias.name).is_err() {
            return Ok(false);
        }
        Ok(self.other_spelling(&alias)?.is_some())
    }

    /// Making `alias` where the volume already holds another spelling of it would make a second
    /// file on Linux.
    #[cfg(target_os = "macos")]
    fn refuse_collision(&self, alias: &Alias) -> io::Result<bool> {
        if !self.portable {
            return Ok(false);
        }
        let Some(stored) = self.other_spelling(alias)? else {
            return Ok(false);
        };
        self.refuse(format_args!(
            "it made {} while {} exists, and only their spelling differs",
            alias.path.display(),
            Path::new(&stored).display()
        ));
        Ok(true)
    }

    /// The original names a lookup gives an inode as the host first sees it: its own name, unless the run wrote that
    /// name, or a directory above it has moved away from its original name. A name under a moved directory has none,
    /// since the bytes it holds were not the bytes it held before the run.
    fn first_sight_originals(
        &self,
        table: &Table,
        dir: Node,
        alias: &Alias,
    ) -> io::Result<Vec<PathBuf>> {
        let parent = table.get(dir)?;
        let moved = parent.original.is_empty()
            || !parent
                .aliases
                .iter()
                .any(|item| parent.original.contains(&item.path));
        if moved || self.recorder.was_written(&alias.path) {
            return Ok(Vec::new());
        }
        Ok(vec![alias.path.clone()])
    }

    /// The original names of a node, for tests that check which names an inode had before the run.
    #[cfg(test)]
    pub(crate) fn original_names_of(&self, node: Node) -> Vec<PathBuf> {
        self.table
            .lock()
            .unwrap()
            .entries
            .get(&node)
            .map(|entry| entry.original.clone())
            .unwrap_or_default()
    }
}

#[cfg(all(test, target_os = "linux"))]
mod stop_tests {
    use super::*;
    use crate::overlay::stop::StopGate;
    use std::os::unix::net::UnixStream;

    #[test]
    fn host_mutations_mark_dirty_before_syscall_and_refuse_with_eio_after_stop() {
        let f = host_tests::Fixture::new();
        std::fs::write(f.0.join("existing"), b"hello").unwrap();

        for (label, action) in [
            (
                "create",
                Box::new(|host: &UnixHost, root: Node| {
                    host.create(
                        root,
                        OsStr::new("made"),
                        NewKind::File { mode: 0o644 },
                        true,
                    )
                    .map(|_| ())
                }) as Box<dyn Fn(&UnixHost, Node) -> io::Result<()>>,
            ),
            (
                "write",
                Box::new(|host: &UnixHost, root: Node| {
                    let (node, _) = host.lookup(root, OsStr::new("existing"))?;
                    host.write(node, 0, b"world").map(|_| ())
                }),
            ),
            (
                "setattr",
                Box::new(|host: &UnixHost, root: Node| {
                    let (node, _) = host.lookup(root, OsStr::new("existing"))?;
                    host.setattr(
                        node,
                        &SetAttr {
                            mode: Some(0o600),
                            ..SetAttr::default()
                        },
                    )
                    .map(|_| ())
                }),
            ),
            (
                "remove",
                Box::new(|host: &UnixHost, root: Node| {
                    host.remove(root, OsStr::new("existing"), false)
                }),
            ),
            (
                "rename_flags",
                Box::new(|host: &UnixHost, root: Node| {
                    host.rename_flags(root, OsStr::new("existing"), root, OsStr::new("moved"), 0)
                }),
            ),
            (
                "link",
                Box::new(|host: &UnixHost, root: Node| {
                    let (node, _) = host.lookup(root, OsStr::new("existing"))?;
                    host.link(node, root, OsStr::new("linked")).map(|_| ())
                }),
            ),
        ] {
            let sub = f.0.join(label);
            std::fs::create_dir(&sub).unwrap();
            std::fs::write(sub.join("existing"), b"hello").unwrap();

            // 1. Mutation sets dirty and blocks can_stop/try_stop.
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&sub), []).unwrap();
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.begin_attempt(None);
            gate.mark_started(parent_end);
            let root = host.root(0);
            action(&host, root).unwrap_or_else(|e| panic!("{label} dirty run failed: {e}"));
            assert!(!gate.can_stop(), "{label} should mark gate dirty");
            assert!(!gate.try_stop(), "{label} should refuse stop after dirty");
            let _ = host.finish();

            // 2. Post-stop mutation returns EIO and writes nothing to disk or recorder.
            let clean_dir = f.0.join(format!("{label}-stopped"));
            std::fs::create_dir(&clean_dir).unwrap();
            std::fs::write(clean_dir.join("existing"), b"hello").unwrap();
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&clean_dir), []).unwrap();
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.begin_attempt(None);
            gate.mark_started(parent_end);
            assert!(gate.try_stop());
            gate.mark_stopped();
            let root = host.root(0);
            let err = action(&host, root).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EIO),
                "{label} must fail with EIO"
            );
            let trace = host.finish();
            assert!(trace.written.is_empty(), "{label} left recorder writes");
            assert_eq!(std::fs::read(clean_dir.join("existing")).unwrap(), b"hello");
            assert!(!clean_dir.join("made").exists());
            assert!(!clean_dir.join("moved").exists());
            assert!(!clean_dir.join("linked").exists());
        }
    }

    #[test]
    fn userns_probe_mutations_before_started_leave_gate_stoppable() {
        let f = host_tests::Fixture::new();
        let first = OsStr::new(".stoop-write-probe-deadbeef");
        let second = OsStr::new(".stoop-write-probe-deadbeef-r");

        // 1. Pre-start exact-nonce probe lifecycle leaves trace empty and gate clean.
        {
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&f.0), []).unwrap();
            gate.begin_attempt(Some("deadbeef".into()));
            let root = host.root(0);
            assert!(host.lookup(root, first).is_err());
            let (node, _) = host
                .create_open(
                    root,
                    first,
                    NewKind::File { mode: 0o600 },
                    true,
                    libc::O_RDWR as u32,
                )
                .unwrap();
            host.getattr(node).unwrap();
            host.write(node, 0, b"x").unwrap();
            host.release(node);
            let _ = host.lookup(root, second);
            let _ = host.lookup(root, first);
            host.rename(root, first, root, second).unwrap();
            let _ = host.lookup(root, second);
            host.remove(root, second, false).unwrap();
            assert!(gate.can_stop());
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.mark_started(parent_end);
            assert!(gate.can_stop());
            assert!(gate.try_stop());
            let trace = host.finish();
            assert!(trace.touched.is_empty(), "{:?}", trace.touched.keys());
            assert!(trace.seen.as_ref().is_none_or(|seen| seen.is_empty()));
            assert!(trace.written.is_empty(), "{:?}", trace.written);
            assert!(
                trace.file_command_writes.is_empty(),
                "{:?}",
                trace.file_command_writes
            );
            assert!(trace.created_dirs.is_empty(), "{:?}", trace.created_dirs);
            assert!(trace.footprint.entries.is_empty());
            assert!(trace.footprint.inodes.is_empty());
            assert!(trace.footprint.parent_inodes.is_empty());
            assert!(trace.keys.is_empty());
            assert!(trace.priors.is_empty());
            assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
        }

        // 2. Pre-start lookups of real files and probe ops on a wrong nonce are recorded and dirty.
        {
            let wrong_dir = f.0.join("wrong-nonce");
            std::fs::create_dir(&wrong_dir).unwrap();
            std::fs::write(wrong_dir.join("real-input"), b"real").unwrap();
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&wrong_dir), []).unwrap();
            gate.begin_attempt(Some("deadbeef".into()));
            let root = host.root(0);
            let (input_node, _) = host.lookup(root, OsStr::new("real-input")).unwrap();
            let mut buf = [0u8; 4];
            host.read(input_node, 0, &mut buf).unwrap();
            assert!(gate.can_stop());

            let wrong_first = OsStr::new(".stoop-write-probe-cafebabe");
            let wrong_second = OsStr::new(".stoop-write-probe-cafebabe-r");
            let (wrong_node, _) = host
                .create_open(
                    root,
                    wrong_first,
                    NewKind::File { mode: 0o600 },
                    true,
                    libc::O_RDWR as u32,
                )
                .unwrap();
            host.write(wrong_node, 0, b"x").unwrap();
            host.release(wrong_node);
            host.rename(root, wrong_first, root, wrong_second).unwrap();
            host.remove(root, wrong_second, false).unwrap();
            assert!(!gate.can_stop());
            let trace = host.finish();
            assert!(trace.touched.contains_key(&wrong_dir.join("real-input")));
            assert!(trace.written.contains(&wrong_dir.join(wrong_first)));
            assert!(trace.written.contains(&wrong_dir.join(wrong_second)));
            assert!(trace
                .file_command_writes
                .contains(&wrong_dir.join(wrong_first)));
            assert!(!trace.footprint.entries.is_empty());
        }

        // 3. Same probe names AFTER mark_started are recorded and mark the gate dirty.
        {
            let after_dir = f.0.join("after-start");
            std::fs::create_dir(&after_dir).unwrap();
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&after_dir), []).unwrap();
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.begin_attempt(Some("deadbeef".into()));
            gate.mark_started(parent_end);
            let root = host.root(0);
            let (after_node, _) = host
                .create_open(
                    root,
                    first,
                    NewKind::File { mode: 0o600 },
                    true,
                    libc::O_RDWR as u32,
                )
                .unwrap();
            host.write(after_node, 0, b"x").unwrap();
            host.release(after_node);
            host.rename(root, first, root, second).unwrap();
            host.remove(root, second, false).unwrap();
            assert!(!gate.can_stop());
            let trace = host.finish();
            assert!(trace.written.contains(&after_dir.join(first)));
            assert!(trace.written.contains(&after_dir.join(second)));
            assert!(trace.file_command_writes.contains(&after_dir.join(first)));
            assert!(!trace.footprint.entries.is_empty());
        }

        // 4. Without a gate, probe-shaped names record normally and real input-changed vetoes hold.
        {
            assert!(crate::overlay::stop::current().is_none());
            let nogate_dir = f.0.join("no-gate");
            std::fs::create_dir(&nogate_dir).unwrap();
            std::fs::write(nogate_dir.join("watched"), b"before").unwrap();
            let host = UnixHost::new(std::slice::from_ref(&nogate_dir), []).unwrap();
            let root = host.root(0);
            let (node, _) = host
                .create_open(
                    root,
                    first,
                    NewKind::File { mode: 0o600 },
                    true,
                    libc::O_RDWR as u32,
                )
                .unwrap();
            host.write(node, 0, b"x").unwrap();
            host.release(node);
            host.rename(root, first, root, second).unwrap();
            host.remove(root, second, false).unwrap();

            let (watched, _) = host.lookup(root, OsStr::new("watched")).unwrap();
            std::fs::write(nogate_dir.join("watched"), b"modified-outside").unwrap();
            host.write(watched, 0, b"after").unwrap();
            let trace = host.finish();
            assert!(trace.written.contains(&nogate_dir.join(first)));
            assert!(trace.written.contains(&nogate_dir.join(second)));
            assert!(!trace.unsound.is_empty());
        }

        // 5. Even a failing non-probe mutation marks dirty before the syscall runs.
        {
            let gate = StopGate::new();
            let _guard = gate.install();
            let host = UnixHost::new(std::slice::from_ref(&f.0), []).unwrap();
            let (_helper_end, parent_end) = UnixStream::pair().unwrap();
            gate.begin_attempt(None);
            gate.mark_started(parent_end);
            assert!(host
                .remove(host.root(0), OsStr::new("does-not-exist"), false)
                .is_err());
            assert!(!gate.can_stop());
            assert!(!gate.try_stop());
        }
    }
}

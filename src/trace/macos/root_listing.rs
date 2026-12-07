//! A macOS-only witness for a stable repository-root directory listing.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    dev: u64,
    ino: u64,
}

impl Identity {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct DirectoryTimes {
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}

impl DirectoryTimes {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            mtime: metadata.mtime(),
            mtime_ns: metadata.mtime_nsec(),
            ctime: metadata.ctime(),
            ctime_ns: metadata.ctime_nsec(),
        }
    }
}

struct Directory {
    path: PathBuf,
    file: File,
    identity: Identity,
}

/// A witness is armed before a command starts and stays armed through the complete directory
/// scan. Any observed change makes it unusable permanently.
struct RootListingWatch {
    queue: OwnedFd,
    directories: Vec<Directory>,
    root_times: DirectoryTimes,
    dirty: bool,
}

fn unavailable(message: &str) -> io::Error {
    io::Error::other(message.to_owned())
}

fn apfs(file: &File) -> io::Result<bool> {
    // SAFETY: the file descriptor is open and statfs points to writable storage.
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatfs supplies a NUL-terminated filesystem name.
    let name = unsafe { std::ffi::CStr::from_ptr(stat.f_fstypename.as_ptr()) };
    Ok(name.to_bytes() == b"apfs" && stat.f_flags & libc::MNT_LOCAL as u32 != 0)
}

fn open_directory(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_EVTONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

impl RootListingWatch {
    fn arm(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() || fs::canonicalize(root)? != root {
            return Err(unavailable(
                "the repository root is not a canonical absolute path",
            ));
        }
        // SAFETY: kqueue returns a new descriptor on success.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a newly owned kqueue descriptor.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: F_SETFD accepts an integer flag and does not retain the descriptor.
        if unsafe { libc::fcntl(queue.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut paths: Vec<&Path> = root.ancestors().collect();
        paths.reverse();
        let mut directories = Vec::with_capacity(paths.len());
        let mut root_times = None;
        for path in paths {
            let file = open_directory(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_dir() {
                return Err(unavailable("a repository root ancestor is not a directory"));
            }
            if path == root {
                if !apfs(&file)? {
                    return Err(unavailable("the repository root is not on local APFS"));
                }
                root_times = Some(DirectoryTimes::from_metadata(&metadata));
            }
            let identity = Identity::from_metadata(&metadata);
            let flags = if path == root {
                libc::NOTE_WRITE
                    | libc::NOTE_EXTEND
                    | libc::NOTE_DELETE
                    | libc::NOTE_RENAME
                    | libc::NOTE_REVOKE
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_LINK
            } else {
                libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_REVOKE | libc::NOTE_ATTRIB
            };
            let change = libc::kevent {
                ident: file.as_raw_fd() as libc::uintptr_t,
                filter: libc::EVFILT_VNODE,
                flags: (libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR) as u16,
                fflags: flags as u32,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: change is initialized and the queue and directory descriptors stay open.
            if unsafe {
                libc::kevent(
                    queue.as_raw_fd(),
                    &change,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            directories.push(Directory {
                path: path.to_path_buf(),
                file,
                identity,
            });
        }
        let mut watch = Self {
            queue,
            directories,
            root_times: root_times
                .ok_or_else(|| unavailable("the repository root was not watched"))?,
            dirty: false,
        };
        watch.verify()?;
        Ok(watch)
    }

    fn verify(&mut self) -> io::Result<()> {
        if self.dirty {
            return Err(unavailable(
                "the repository root changed while it was watched",
            ));
        }
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
        // SAFETY: event is writable and timeout is an initialized nonblocking timeout.
        let received = unsafe {
            libc::kevent(
                self.queue.as_raw_fd(),
                std::ptr::null(),
                0,
                event.as_mut_ptr(),
                1,
                &timeout,
            )
        };
        if received < 0 {
            self.dirty = true;
            return Err(io::Error::last_os_error());
        }
        if received != 0 {
            self.dirty = true;
            return Err(unavailable(
                "the repository root or an ancestor changed while watched",
            ));
        }
        for directory in &self.directories {
            let named = fs::symlink_metadata(&directory.path)?;
            let held = directory.file.metadata()?;
            if !named.is_dir()
                || Identity::from_metadata(&named) != directory.identity
                || Identity::from_metadata(&held) != directory.identity
            {
                self.dirty = true;
                return Err(unavailable(
                    "the repository root or an ancestor was replaced",
                ));
            }
        }
        let root = self
            .directories
            .last()
            .ok_or_else(|| unavailable("the repository root was not watched"))?;
        if DirectoryTimes::from_metadata(&root.file.metadata()?) != self.root_times {
            self.dirty = true;
            return Err(unavailable("the repository root changed while watched"));
        }
        Ok(())
    }

    fn listing(&mut self) -> io::Result<String> {
        self.verify()?;
        let root = &self
            .directories
            .last()
            .ok_or_else(|| unavailable("the repository root was not watched"))?
            .path;
        let hash = crate::input::list_hash(root).ok_or_else(|| {
            unavailable("the repository root listing could not be read completely")
        })?;
        self.verify()?;
        Ok(format!("dl:{hash}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Root(PathBuf);
    impl Root {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-root-watch-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn stable_listing_is_fresh_and_includes_every_name() {
        let root = Root::new();
        fs::write(root.0.join("a"), b"first").unwrap();
        fs::write(root.0.join(".ignored"), b"ignored").unwrap();
        let mut watch = RootListingWatch::arm(&root.0).unwrap();
        let expected = format!("dl:{}", crate::input::list_hash(&root.0).unwrap());
        assert_eq!(watch.listing().unwrap(), expected);
        fs::write(root.0.join("a"), b"changed").unwrap();
        assert_eq!(watch.listing().unwrap(), expected);
    }

    #[test]
    fn create_remove_and_rename_each_invalidate_the_witness() {
        for change in ["add", "remove", "rename"] {
            let root = Root::new();
            fs::write(root.0.join("before"), b"x").unwrap();
            let mut watch = RootListingWatch::arm(&root.0).unwrap();
            match change {
                "add" => fs::write(root.0.join("new"), b"x").unwrap(),
                "remove" => fs::remove_file(root.0.join("before")).unwrap(),
                "rename" => fs::rename(root.0.join("before"), root.0.join("after")).unwrap(),
                _ => unreachable!(),
            }
            assert!(watch.listing().is_err(), "{change}");
            assert!(watch.listing().is_err(), "{change} must stay dirty");
        }
    }

    #[test]
    fn a_transient_entry_invalidates_even_when_names_are_restored() {
        let root = Root::new();
        let mut watch = RootListingWatch::arm(&root.0).unwrap();
        fs::write(root.0.join("transient"), b"x").unwrap();
        fs::remove_file(root.0.join("transient")).unwrap();
        assert!(watch.listing().is_err());
    }

    #[test]
    fn replacing_a_root_or_ancestor_invalidates_the_witness() {
        let root = Root::new();
        let watched = root.0.join("watched");
        fs::create_dir(&watched).unwrap();
        let mut watch = RootListingWatch::arm(&watched).unwrap();
        fs::rename(&watched, root.0.join("moved")).unwrap();
        fs::rename(root.0.join("moved"), &watched).unwrap();
        assert!(watch.listing().is_err());
    }
}

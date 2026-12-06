//! Linux read leases guard installed hook bytes across a traced launch.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

// F_SETSIG is part of Linux fcntl, but libc does not export it on every target.
const F_SETSIG: libc::c_int = 10;

pub(crate) struct InstallLeases(Vec<File>);

impl InstallLeases {
    /// Acquire a lease for every verified file, or leave the install unprotected.
    pub(crate) fn acquire(install: &Path, expected: &HashSet<(u64, u64)>) -> Option<Self> {
        let mut pending = vec![install.to_path_buf()];
        let mut seen = HashSet::new();
        let mut files = Vec::new();
        while let Some(path) = pending.pop() {
            let metadata = fs::symlink_metadata(&path).ok()?;
            if metadata.file_type().is_symlink() {
                return None;
            }
            let identity = (metadata.dev(), metadata.ino());
            if !seen.insert(identity) || !expected.contains(&identity) {
                return None;
            }
            if metadata.is_dir() {
                for entry in fs::read_dir(&path).ok()? {
                    pending.push(entry.ok()?.path());
                }
            } else if metadata.is_file() {
                let file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                    .open(&path)
                    .ok()?;
                let opened = file.metadata().ok()?;
                if !opened.is_file() || (opened.dev(), opened.ino()) != identity {
                    return None;
                }
                // SAFETY: fcntl acts on the owned descriptor, and SIGURG defaults to ignored.
                if unsafe { libc::fcntl(file.as_raw_fd(), F_SETSIG, libc::SIGURG) } < 0
                    || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) } < 0
                {
                    return None;
                }
                files.push(file);
            } else {
                return None;
            }
        }
        (seen == *expected).then_some(Self(files))
    }

    /// A pending break returns F_UNLCK even before the kernel releases the lease.
    pub(crate) fn intact(&self) -> bool {
        self.0.iter().all(|file| {
            // SAFETY: each file owns a live descriptor for the lifetime of self.
            (unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) }) == libc::F_RDLCK
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn read_leases_detect_conflicting_writers_and_require_all_identities() {
        let root = std::env::temp_dir().join(format!(
            "stoop-lease-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("hook");
        fs::write(&path, b"hook").unwrap();
        let identities = super::super::compose::install_inodes(&root).unwrap();
        assert!(InstallLeases::acquire(&root, &HashSet::new()).is_none());
        let leases = InstallLeases::acquire(&root, &identities).expect("read leases supported");
        assert!(leases.intact());
        let error = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::WouldBlock);
        assert!(!leases.intact());
        drop(leases);
        let writer = OpenOptions::new().write(true).open(&path).unwrap();
        assert!(InstallLeases::acquire(&root, &identities).is_none());
        drop(writer);
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // SAFETY: the file is four bytes long and the mapping is released below.
        let mapped = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                writer.as_raw_fd(),
                0,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED);
        drop(writer);
        assert!(InstallLeases::acquire(&root, &identities).is_none());
        // SAFETY: mapped is the live four-byte mapping created above.
        assert_eq!(unsafe { libc::munmap(mapped, 4) }, 0);
        assert!(InstallLeases::acquire(&root, &identities).is_some());
        fs::remove_dir_all(root).unwrap();
    }
}

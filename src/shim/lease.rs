//! Linux read leases guard installed hook bytes across a traced launch.

use super::compose::{Leases, Unleased};
use std::collections::{BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

// F_SETSIG is part of Linux fcntl, but libc does not export it on every target.
const F_SETSIG: libc::c_int = 10;
// ext2, ext3 and ext4 share this magic; mountinfo must also say ext4.
const EXT_SUPER_MAGIC: u64 = 0xef53;

pub(crate) struct InstallLeases {
    files: Vec<File>,
    filesystem: Result<(), Unleased>,
}

impl InstallLeases {
    /// Acquire a lease for every verified file, or leave the install unprotected.
    pub(crate) fn acquire(
        install: &Path,
        expected: &HashSet<(u64, u64)>,
    ) -> Result<Self, Unleased> {
        let mut pending = vec![install.to_path_buf()];
        let mut seen = HashSet::new();
        let mut files = Vec::new();
        let mut directories = Vec::new();
        while let Some(path) = pending.pop() {
            let metadata = fs::symlink_metadata(&path).map_err(|_| Unleased::Failed)?;
            if metadata.file_type().is_symlink() {
                return Err(Unleased::Failed);
            }
            let identity = (metadata.dev(), metadata.ino());
            if !seen.insert(identity) || !expected.contains(&identity) {
                return Err(Unleased::Failed);
            }
            let directory = metadata.is_dir();
            if !directory && !metadata.is_file() {
                return Err(Unleased::Failed);
            }
            let flags = libc::O_NOFOLLOW
                | libc::O_CLOEXEC
                | libc::O_NONBLOCK
                | if directory { libc::O_DIRECTORY } else { 0 };
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(flags)
                .open(&path)
                .map_err(|_| Unleased::Failed)?;
            let opened = file.metadata().map_err(|_| Unleased::Failed)?;
            if (opened.dev(), opened.ino()) != identity
                || (directory && !opened.is_dir())
                || (!directory && !opened.is_file())
            {
                return Err(Unleased::Failed);
            }
            if directory {
                for entry in fs::read_dir(&path).map_err(|_| Unleased::Failed)? {
                    pending.push(entry.map_err(|_| Unleased::Failed)?.path());
                }
                directories.push(file);
            } else {
                files.push(file);
            }
        }
        if seen != *expected {
            return Err(Unleased::Failed);
        }
        let filesystem = filesystem(files.iter().chain(directories.iter()));
        for file in &files {
            // SAFETY: fcntl acts on an owned descriptor, and SIGURG defaults to ignored.
            if unsafe { libc::fcntl(file.as_raw_fd(), F_SETSIG, libc::SIGURG) } < 0
                || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLEASE, libc::F_RDLCK) } < 0
            {
                return Err(filesystem.err().unwrap_or(Unleased::Failed));
            }
        }
        Ok(Self { files, filesystem })
    }

    /// A pending break returns F_UNLCK even before the kernel releases the lease.
    pub(crate) fn state(&self) -> Leases {
        if !self.intact() {
            return Leases::Broken;
        }
        match &self.filesystem {
            Ok(()) => Leases::Trusted,
            Err(problem) => Leases::Unproven(problem.clone()),
        }
    }

    fn intact(&self) -> bool {
        self.files.iter().all(|file| {
            // SAFETY: each file owns a live descriptor for the lifetime of self.
            (unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) }) == libc::F_RDLCK
        })
    }
}

fn filesystem<'a>(files: impl Iterator<Item = &'a File>) -> Result<(), Unleased> {
    let placements: Vec<_> = files.map(placement).collect();
    let mounts = fs::read("/proc/self/mountinfo").map_err(|_| Unleased::Unidentified)?;
    judge(&placements, &mounts)
}

fn placement(file: &File) -> Option<(u64, u64)> {
    // SAFETY: statfs is initialized by fstatfs on the live file descriptor.
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatfs(file.as_raw_fd(), &mut info) } != 0 {
        return None;
    }
    let text = fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd())).ok()?;
    let mut ids = text
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:"))
        .map(|value| value.trim().parse::<u64>().ok());
    let id = ids.next()??;
    if ids.next().is_some() {
        return None;
    }
    // f_type is signed on glibc and unsigned on musl.
    #[allow(clippy::unnecessary_cast)]
    let magic = info.f_type as u64;
    Some((id, magic))
}

fn mount_type(mounts: &[u8], id: u64) -> Option<&[u8]> {
    let mut found: Option<&[u8]> = None;
    for line in mounts.split(|byte| *byte == b'\n') {
        let mut fields = line.split(|byte| *byte == b' ');
        let line_id = fields
            .next()
            .and_then(|field| std::str::from_utf8(field).ok())
            .and_then(|field| field.parse::<u64>().ok());
        if line_id != Some(id) {
            continue;
        }
        for _ in 0..5 {
            if fields.next().is_none_or(|field| field.is_empty()) {
                return None;
            }
        }
        fields.find(|field| *field == b"-")?;
        let kind = fields.next().filter(|field| !field.is_empty())?;
        if found.is_some_and(|previous| previous != kind) {
            return None;
        }
        found = Some(kind);
    }
    found
}

fn judge(placements: &[Option<(u64, u64)>], mounts: &[u8]) -> Result<(), Unleased> {
    if placements.is_empty() {
        return Err(Unleased::Unidentified);
    }
    let mut rejected = BTreeSet::new();
    let mut unidentified = false;
    for placement in placements {
        let Some((id, magic)) = placement else {
            unidentified = true;
            continue;
        };
        match mount_type(mounts, *id) {
            Some(b"ext4") if *magic == EXT_SUPER_MAGIC => {}
            Some(b"ext4") | None => unidentified = true,
            Some(kind) => {
                rejected.insert(String::from_utf8_lossy(kind).into_owned());
            }
        }
    }
    if !rejected.is_empty() {
        return Err(Unleased::Filesystem(
            rejected.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }
    if unidentified {
        return Err(Unleased::Unidentified);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn filesystem_types_require_the_exact_ext4_mount_and_magic() {
        let mounts = b"30 1 8:1 / / rw - ext4 /dev/disk rw\n\
31 30 0:44 / /dev/shm rw - tmpfs tmpfs rw\n\
32 30 0:45 / /overlay rw shared:1 - overlay overlay rw\n\
33 30 0:46 / /fuse\\040-\\040mount rw - fuse.bindfs ext4 rw\n\
34 30 8:2 / /old rw - ext3 /dev/old rw\n\
35 30 0:47 / /shift rw - shiftfs /dev/old rw\n\
36 30 8:3 / /older rw - ext2 /dev/old rw\n\
37 30 0:48 / /fuseblk rw - fuseblk /dev/fuse rw\n\
38 30 8:1 /subdir /bind rw shared:1 master:2 - ext4 /dev/disk rw\n";
        assert_eq!(judge(&[Some((30, EXT_SUPER_MAGIC))], mounts), Ok(()));
        assert_eq!(
            judge(&[Some((34, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Filesystem("ext3".into()))
        );
        assert_eq!(
            judge(&[Some((33, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Filesystem("fuse.bindfs".into()))
        );
        assert_eq!(
            judge(&[Some((35, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Filesystem("shiftfs".into()))
        );
        assert_eq!(
            judge(&[Some((36, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Filesystem("ext2".into()))
        );
        assert_eq!(
            judge(&[Some((37, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Filesystem("fuseblk".into()))
        );
        assert_eq!(judge(&[Some((38, EXT_SUPER_MAGIC))], mounts), Ok(()));
        assert_eq!(
            judge(
                &[Some((30, EXT_SUPER_MAGIC)), Some((32, 0x794c7630))],
                mounts
            ),
            Err(Unleased::Filesystem("overlay".into()))
        );
        assert_eq!(
            judge(&[Some((32, 0x794c7630)), Some((31, 0x01021994))], mounts),
            Err(Unleased::Filesystem("overlay, tmpfs".into()))
        );
        assert_eq!(
            judge(&[Some((32, 0x794c7630)), None], mounts),
            Err(Unleased::Filesystem("overlay".into()))
        );
        assert_eq!(
            judge(&[Some((30, 0x01021994))], mounts),
            Err(Unleased::Unidentified)
        );
        assert_eq!(
            judge(&[Some((99, EXT_SUPER_MAGIC))], mounts),
            Err(Unleased::Unidentified)
        );
        assert_eq!(judge(&[None], mounts), Err(Unleased::Unidentified));
        assert_eq!(
            judge(
                &[Some((30, EXT_SUPER_MAGIC))],
                b"30 1 8:1 / / rw ext4 /dev/a rw\n"
            ),
            Err(Unleased::Unidentified)
        );
        let conflict = b"30 1 8:1 / / rw - ext4 /dev/a rw\n30 1 8:1 / / rw - overlay /dev/a rw\n";
        assert_eq!(
            judge(&[Some((30, EXT_SUPER_MAGIC))], conflict),
            Err(Unleased::Unidentified)
        );
        let identical = b"30 1 8:1 / / rw - ext4 /dev/a rw\n30 1 8:1 / / rw - ext4 /dev/a rw\n";
        assert_eq!(judge(&[Some((30, EXT_SUPER_MAGIC))], identical), Ok(()));
        let unrelated_non_utf8 = b"bad\xff line\n30 1 8:1 / / rw - ext4 /dev/a rw\n";
        assert_eq!(
            judge(&[Some((30, EXT_SUPER_MAGIC))], unrelated_non_utf8),
            Ok(())
        );
    }

    #[test]
    fn descriptor_filesystems_reject_tmpfs_even_when_ext4_is_also_present() {
        let root = std::env::var_os("RUNNER_TEMP")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let host = File::open(&root).unwrap();
        let shared = match File::open("/dev/shm") {
            Ok(file) => file,
            Err(error) => {
                assert!(
                    std::env::var_os("RUNNER_TEMP").is_none(),
                    "cannot open /dev/shm: {error}"
                );
                return;
            }
        };
        let mounts = fs::read("/proc/self/mountinfo").unwrap();
        let host_placement = placement(&host).unwrap();
        let shared_placement = placement(&shared).unwrap();
        if std::env::var_os("RUNNER_TEMP").is_some() {
            assert_eq!(judge(&[Some(host_placement)], &mounts), Ok(()));
            assert_eq!(shared_placement.1, 0x01021994);
        }
        assert_eq!(
            judge(&[Some(shared_placement)], &mounts),
            Err(Unleased::Filesystem("tmpfs".into()))
        );
        let combined = judge(&[Some(host_placement), Some(shared_placement)], &mounts);
        assert!(
            matches!(&combined, Err(Unleased::Filesystem(kinds)) if kinds.split(", ").any(|kind| kind == "tmpfs")),
            "{combined:?}"
        );
    }

    #[test]
    fn unlisted_tmpfs_retains_lease_break_detection() {
        let shared = Path::new("/dev/shm");
        if !shared.is_dir() {
            assert!(
                std::env::var_os("RUNNER_TEMP").is_none(),
                "missing /dev/shm"
            );
            return;
        }
        let root = shared.join(format!(
            "stoop-lease-tmpfs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        let path = root.join("hook");
        fs::write(&path, b"hook").unwrap();
        let identities = super::super::compose::install_inodes(&root).unwrap();
        match InstallLeases::acquire(&root, &identities) {
            Ok(leases) => {
                assert_eq!(
                    leases.state(),
                    Leases::Unproven(Unleased::Filesystem("tmpfs".into()))
                );
                let error = OpenOptions::new()
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap_err();
                assert_eq!(error.kind(), ErrorKind::WouldBlock);
                assert_eq!(leases.state(), Leases::Broken);
            }
            Err(Unleased::Filesystem(kind)) => assert_eq!(kind, "tmpfs"),
            Err(problem) => panic!("could not identify tmpfs: {problem:?}"),
        }
        fs::remove_dir_all(root).unwrap();
    }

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
        assert!(InstallLeases::acquire(&root, &HashSet::new()).is_err());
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
        assert!(InstallLeases::acquire(&root, &identities).is_err());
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
        assert!(InstallLeases::acquire(&root, &identities).is_err());
        // SAFETY: mapped is the live four-byte mapping created above.
        assert_eq!(unsafe { libc::munmap(mapped, 4) }, 0);
        assert!(InstallLeases::acquire(&root, &identities).is_ok());
        fs::remove_dir_all(root).unwrap();
    }
}

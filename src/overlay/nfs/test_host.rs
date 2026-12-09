use crate::overlay::{Attr, DirEntry, Host, Kind, Listing, NewKind, Node, SetAttr, Statfs};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

struct Entry {
    path: PathBuf,
    file: Option<File>,
}
#[derive(Default)]
struct Table {
    next: u64,
    by_inode: HashMap<(u64, u64), Node>,
    entries: HashMap<Node, Entry>,
}
pub(super) struct TestHost {
    roots: Vec<PathBuf>,
    table: Mutex<Table>,
}
impl TestHost {
    pub(super) fn new(root: PathBuf) -> Self {
        Self::with_roots(vec![root])
    }
    pub(super) fn with_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            roots,
            table: Mutex::new(Table::default()),
        }
    }
    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap()
    }
    fn register(&self, path: &Path) -> io::Result<(Node, Attr)> {
        let m = fs::symlink_metadata(path)?;
        let mut t = self.table();
        let identity = (m.dev(), m.ino());
        let node = if let Some(node) = t.by_inode.get(&identity) {
            *node
        } else {
            t.next += 1;
            let node = Node(t.next);
            let file = if m.is_file() {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                    .or_else(|_| File::open(path))
                    .ok()
            } else {
                None
            };
            t.entries.insert(
                node,
                Entry {
                    path: path.to_owned(),
                    file,
                },
            );
            t.by_inode.insert(identity, node);
            node
        };
        Ok((node, attrs(&m)))
    }
    fn path(&self, node: Node) -> io::Result<PathBuf> {
        self.table()
            .entries
            .get(&node)
            .map(|e| e.path.clone())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }
}
fn time(sec: i64, nsec: i64) -> std::time::SystemTime {
    UNIX_EPOCH + Duration::new(sec.max(0) as u64, nsec.clamp(0, 999_999_999) as u32)
}
fn attrs(m: &fs::Metadata) -> Attr {
    let f = m.file_type();
    let kind = if f.is_file() {
        Kind::File
    } else if f.is_dir() {
        Kind::Dir
    } else if f.is_symlink() {
        Kind::Symlink
    } else if f.is_fifo() {
        Kind::Fifo
    } else if f.is_socket() {
        Kind::Socket
    } else if f.is_block_device() {
        Kind::BlockDev
    } else {
        Kind::CharDev
    };
    Attr {
        kind,
        mode: m.mode() & 0o7777,
        nlink: m.nlink() as u32,
        uid: m.uid(),
        gid: m.gid(),
        size: m.size(),
        used: m.blocks() * 512,
        rdev: (0, 0),
        atime: time(m.atime(), m.atime_nsec()),
        mtime: time(m.mtime(), m.mtime_nsec()),
        ctime: time(m.ctime(), m.ctime_nsec()),
        birthtime: None,
        fileid: m.ino(),
    }
}
impl Host for TestHost {
    fn export_count(&self) -> u32 {
        self.roots.len() as u32
    }
    fn root(&self, export: u32) -> Node {
        self.register(&self.roots[export as usize]).unwrap().0
    }
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        self.register(&self.path(dir)?.join(name))
    }
    fn getattr(&self, n: Node) -> io::Result<Attr> {
        let t = self.table();
        let entry = t
            .entries
            .get(&n)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?;
        if let Some(file) = &entry.file {
            file.metadata().map(|m| attrs(&m))
        } else {
            fs::symlink_metadata(&entry.path).map(|m| attrs(&m))
        }
    }
    fn setattr(&self, n: Node, set: &SetAttr) -> io::Result<Attr> {
        let path = self.path(n)?;
        if let Some(size) = set.size {
            OpenOptions::new().write(true).open(&path)?.set_len(size)?;
        }
        if let Some(mode) = set.mode {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
        self.getattr(n)
    }
    fn readlink(&self, n: Node) -> io::Result<OsString> {
        Ok(fs::read_link(self.path(n)?)?.into_os_string())
    }
    fn read(&self, n: Node, off: u64, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        let t = self.table();
        let file = t
            .entries
            .get(&n)
            .and_then(|e| e.file.as_ref())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        let len = file.read_at(buf, off)?;
        Ok((len, off + len as u64 >= file.metadata()?.len()))
    }
    fn write(&self, n: Node, off: u64, data: &[u8]) -> io::Result<Attr> {
        let t = self.table();
        let file = t
            .entries
            .get(&n)
            .and_then(|e| e.file.as_ref())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?;
        file.write_all_at(data, off)?;
        file.metadata().map(|m| attrs(&m))
    }
    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        let path = self.path(dir)?.join(name);
        match kind {
            NewKind::File { mode } => {
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .create_new(exclusive)
                    .mode(mode)
                    .open(&path)?;
            }
            NewKind::Dir { mode } => {
                fs::create_dir(&path)?;
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
            NewKind::Symlink { target } => std::os::unix::fs::symlink(target, &path)?,
            _ => return Err(io::Error::from_raw_os_error(libc::ENOTSUP)),
        }
        self.register(&path)
    }
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
        let path = self.path(dir)?.join(name);
        if rmdir {
            fs::remove_dir(path)
        } else {
            fs::remove_file(path)
        }
    }
    fn rename(&self, fd: Node, from: &OsStr, td: Node, to: &OsStr) -> io::Result<()> {
        let source = self.path(fd)?.join(from);
        let dest = self.path(td)?.join(to);
        fs::rename(&source, &dest)?;
        for entry in self.table().entries.values_mut() {
            if entry.path == source {
                entry.path = dest.clone();
            }
        }
        Ok(())
    }
    fn link(&self, n: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        fs::hard_link(self.path(n)?, self.path(dir)?.join(name))?;
        self.getattr(n)
    }
    fn list(&self, dir: Node, with_attrs: bool) -> io::Result<Arc<Listing>> {
        let mut entries = Vec::new();
        for item in fs::read_dir(self.path(dir)?)? {
            let item = item?;
            let (node, attr) = self.register(&item.path())?;
            entries.push(DirEntry {
                name: item.file_name(),
                node,
                kind: attr.kind,
                attr: with_attrs.then_some(attr),
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Arc::new(Listing { entries }))
    }
    fn statfs(&self) -> io::Result<Statfs> {
        Ok(Statfs {
            total_bytes: 1 << 30,
            free_bytes: 1 << 29,
            avail_bytes: 1 << 29,
            total_files: 1 << 20,
            free_files: 1 << 19,
        })
    }
}

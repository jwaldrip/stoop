//! Private AppleDouble files used by the macOS NFS client.

use crate::overlay::{Attr, DirEntry, Host, Kind, Listing, NewKind, Node, SetAttr, Statfs};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

#[derive(Clone)]
enum Object {
    Host(Node),
    Sidecar { attr: Attr, bytes: Arc<Vec<u8>> },
}

#[derive(Default)]
struct Table {
    next: u64,
    host_to_view: HashMap<(u32, Node), Node>,
    exports: HashMap<Node, u32>,
    objects: HashMap<Node, Object>,
    names: HashMap<(Node, OsString), Node>,
    parents: HashMap<Node, Node>,
}

impl Table {
    fn fresh(&mut self, export: u32) -> Node {
        self.next = self.next.checked_add(1).expect("NFS node ids exhausted");
        let node = Node(self.next);
        self.exports.insert(node, export);
        node
    }
    fn export(&self, node: Node) -> io::Result<u32> {
        self.exports
            .get(&node)
            .copied()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }
    fn host(&mut self, export: u32, real: Node) -> Node {
        if let Some(id) = self.host_to_view.get(&(export, real)) {
            return *id;
        }
        let id = self.fresh(export);
        self.host_to_view.insert((export, real), id);
        self.objects.insert(id, Object::Host(real));
        id
    }
    fn object(&self, n: Node) -> io::Result<Object> {
        self.objects
            .get(&n)
            .cloned()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }
    fn lookup_virtual(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        let id = *self
            .names
            .get(&(dir, name.to_os_string()))
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
        match self.object(id)? {
            Object::Sidecar { attr, .. } => Ok((id, attr)),
            Object::Host(_) => Err(io::Error::from_raw_os_error(libc::EIO)),
        }
    }
}

pub(super) struct VirtualHost {
    inner: Arc<dyn Host>,
    table: Mutex<Table>,
    #[cfg(target_os = "macos")]
    late: Option<Arc<super::LateWrites>>,
}

impl VirtualHost {
    pub(super) fn new(inner: Arc<dyn Host>) -> Self {
        Self {
            inner,
            table: Mutex::new(Table::default()),
            #[cfg(target_os = "macos")]
            late: None,
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn counting(inner: Arc<dyn Host>, late: Arc<super::LateWrites>) -> Self {
        let mut host = Self::new(inner);
        host.late = Some(late);
        host
    }

    fn changing<T>(&self, change: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let result = change();
        #[cfg(target_os = "macos")]
        if let Some(late) = &self.late {
            late.changed(result.is_err());
        }
        result
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }
    pub(super) fn export(&self, node: Node) -> io::Result<u32> {
        self.lock().export(node)
    }
    fn object(&self, node: Node) -> io::Result<Object> {
        self.lock().object(node)
    }
    fn host_node(&self, node: Node) -> io::Result<Node> {
        match self.object(node)? {
            Object::Host(real) => Ok(real),
            Object::Sidecar { .. } => Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
        }
    }
    /// On macOS, `._` names are the client's AppleDouble sidecars and the view answers them.
    /// Elsewhere they are ordinary files, so the real host answers and records them.
    fn is_sidecar(name: &OsStr) -> bool {
        cfg!(target_os = "macos") && name.as_bytes().starts_with(b"._")
    }
    fn is_virtual(name: &OsStr) -> bool {
        Self::is_sidecar(name) || name.as_bytes() == b".metadata_never_index"
    }
    fn attributes(id: Node) -> Attr {
        let now = SystemTime::now();
        Attr {
            kind: Kind::File,
            mode: 0o600,
            nlink: 1,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            size: 0,
            used: 0,
            rdev: (0, 0),
            atime: now,
            mtime: now,
            ctime: now,
            birthtime: Some(now),
            fileid: id.0,
        }
    }
}

impl Host for VirtualHost {
    fn export_count(&self) -> u32 {
        self.inner.export_count()
    }
    fn root(&self, export: u32) -> Node {
        let root = self.inner.root(export);
        let mut table = self.lock();
        let id = table.host(export, root);
        table.parents.entry(id).or_insert(id);
        id
    }
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        if name.as_bytes() == b"." || name.as_bytes() == b".." {
            let parent = if name.as_bytes() == b"." {
                dir
            } else {
                *self
                    .lock()
                    .parents
                    .get(&dir)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))?
            };
            return self.getattr(parent).map(|attr| (parent, attr));
        }
        if Self::is_sidecar(name) {
            // A real AppleDouble file is what the command sees, so the real host answers first.
            let real_dir = self.host_node(dir)?;
            match self.inner.lookup(real_dir, name) {
                Ok((real, attr)) => {
                    let mut table = self.lock();
                    let export = table.export(dir)?;
                    return Ok((table.host(export, real), attr));
                }
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                Err(err) => return Err(err),
            }
            return self.lock().lookup_virtual(dir, name);
        }
        if name.as_bytes() == b".metadata_never_index" {
            let mut table = self.lock();
            if let Ok(existing) = table.lookup_virtual(dir, name) {
                return Ok(existing);
            }
            let export = table.export(dir)?;
            let id = table.fresh(export);
            let mut a = Self::attributes(id);
            a.mode = 0o444;
            table.objects.insert(
                id,
                Object::Sidecar {
                    attr: a.clone(),
                    bytes: Arc::new(Vec::new()),
                },
            );
            table.names.insert((dir, name.to_os_string()), id);
            return Ok((id, a));
        }
        let real = self.host_node(dir)?;
        let (child, a) = self.inner.lookup(real, name)?;
        let mut table = self.lock();
        let export = table.export(dir)?;
        let id = table.host(export, child);
        if a.kind == Kind::Dir {
            table.parents.insert(id, dir);
        }
        Ok((id, a))
    }
    fn getattr(&self, n: Node) -> io::Result<Attr> {
        match self.object(n)? {
            Object::Host(real) => self.inner.getattr(real),
            Object::Sidecar { attr, .. } => Ok(attr),
        }
    }
    fn setattr(&self, n: Node, set: &SetAttr) -> io::Result<Attr> {
        if let Object::Host(real) = self.object(n)? {
            let changes = set.mode.is_some()
                || set.uid.is_some()
                || set.gid.is_some()
                || set.size.is_some()
                || set.atime.is_some()
                || set.mtime.is_some();
            return if changes {
                self.changing(|| self.inner.setattr(real, set))
            } else {
                self.inner.setattr(real, set)
            };
        }
        let mut table = self.lock();
        match table.objects.get_mut(&n) {
            Some(Object::Sidecar { attr, bytes }) => {
                let bytes = Arc::make_mut(bytes);
                if let Some(size) = set.size {
                    let size = usize::try_from(size)
                        .map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
                    bytes
                        .try_reserve(size.saturating_sub(bytes.len()))
                        .map_err(|_| io::Error::from_raw_os_error(libc::ENOSPC))?;
                    bytes.resize(size, 0);
                    attr.size = size as u64;
                    attr.used = size as u64;
                }
                if let Some(mode) = set.mode {
                    attr.mode = mode;
                }
                if let Some(uid) = set.uid {
                    attr.uid = uid;
                }
                if let Some(gid) = set.gid {
                    attr.gid = gid;
                }
                if let Some(atime) = set.atime {
                    attr.atime = atime;
                }
                if let Some(mtime) = set.mtime {
                    attr.mtime = mtime;
                }
                attr.ctime = SystemTime::now();
                Ok(attr.clone())
            }
            _ => Err(io::Error::from_raw_os_error(libc::ESTALE)),
        }
    }
    fn readlink(&self, n: Node) -> io::Result<OsString> {
        match self.object(n)? {
            Object::Host(real) => self.inner.readlink(real),
            _ => Err(io::Error::from_raw_os_error(libc::EINVAL)),
        }
    }
    fn note_read_access(&self, n: Node) {
        if let Ok(real) = self.host_node(n) {
            self.inner.note_read_access(real);
        }
    }
    fn read(&self, n: Node, off: u64, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        match self.object(n)? {
            Object::Host(real) => self.inner.read(real, off, buf),
            Object::Sidecar { bytes, .. } => {
                let start = usize::try_from(off).unwrap_or(usize::MAX).min(bytes.len());
                let count = buf.len().min(bytes.len() - start);
                buf[..count].copy_from_slice(&bytes[start..start + count]);
                Ok((count, start + count == bytes.len()))
            }
        }
    }
    fn write(&self, n: Node, off: u64, data: &[u8]) -> io::Result<Attr> {
        if let Object::Host(real) = self.object(n)? {
            return self.changing(|| self.inner.write(real, off, data));
        }
        let offset = usize::try_from(off).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFBIG))?;
        let mut table = self.lock();
        match table.objects.get_mut(&n) {
            Some(Object::Sidecar { attr, bytes }) => {
                let bytes = Arc::make_mut(bytes);
                bytes
                    .try_reserve(end.saturating_sub(bytes.len()))
                    .map_err(|_| io::Error::from_raw_os_error(libc::ENOSPC))?;
                if end > bytes.len() {
                    bytes.resize(end, 0);
                }
                bytes[offset..end].copy_from_slice(data);
                attr.size = bytes.len() as u64;
                attr.used = attr.size;
                attr.mtime = SystemTime::now();
                attr.ctime = attr.mtime;
                Ok(attr.clone())
            }
            _ => Err(io::Error::from_raw_os_error(libc::ESTALE)),
        }
    }
    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        if !Self::is_virtual(name) {
            let real = self.host_node(dir)?;
            let (node, a) = self.changing(|| self.inner.create(real, name, kind, exclusive))?;
            let mut table = self.lock();
            let export = table.export(dir)?;
            let node = table.host(export, node);
            if a.kind == Kind::Dir {
                table.parents.insert(node, dir);
            }
            return Ok((node, a));
        }
        if !matches!(kind, NewKind::File { .. }) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        self.host_node(dir)?;
        let mut table = self.lock();
        if let Ok(existing) = table.lookup_virtual(dir, name) {
            return if exclusive {
                Err(io::Error::from_raw_os_error(libc::EEXIST))
            } else {
                Ok(existing)
            };
        }
        let export = table.export(dir)?;
        let id = table.fresh(export);
        let mut attr = Self::attributes(id);
        if let NewKind::File { mode } = kind {
            attr.mode = mode;
        }
        table.objects.insert(
            id,
            Object::Sidecar {
                attr: attr.clone(),
                bytes: Arc::new(Vec::new()),
            },
        );
        table.names.insert((dir, name.to_os_string()), id);
        Ok((id, attr))
    }
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
        if !Self::is_virtual(name) {
            return self.changing(|| self.inner.remove(self.host_node(dir)?, name, rmdir));
        }
        if rmdir {
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        self.lock()
            .names
            .remove(&(dir, name.to_os_string()))
            .map(|_| ())
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
    }
    fn rename(&self, fd: Node, from: &OsStr, td: Node, to: &OsStr) -> io::Result<()> {
        let export = self.export(fd)?;
        if export != self.export(td)? {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        match (Self::is_virtual(from), Self::is_virtual(to)) {
            (false, false) => {
                let source = self.host_node(fd)?;
                let destination = self.host_node(td)?;
                let moved = self.inner.lookup(source, from).ok();
                self.changing(|| self.inner.rename(source, from, destination, to))?;
                if let Some((real, attr)) = moved {
                    if attr.kind == Kind::Dir {
                        let mut table = self.lock();
                        let node = table.host(export, real);
                        table.parents.insert(node, td);
                    }
                }
                Ok(())
            }
            (true, true) => {
                self.host_node(td)?;
                let mut t = self.lock();
                let node = t
                    .names
                    .remove(&(fd, from.to_os_string()))
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))?;
                t.names.insert((td, to.to_os_string()), node);
                Ok(())
            }
            _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }
    fn link(&self, n: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        if self.export(n)? != self.export(dir)? {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }
        match self.object(n)? {
            Object::Host(real) if !Self::is_virtual(name) => {
                self.changing(|| self.inner.link(real, self.host_node(dir)?, name))
            }
            Object::Sidecar { mut attr, .. } if Self::is_virtual(name) => {
                self.host_node(dir)?;
                let mut t = self.lock();
                let key = (dir, name.to_os_string());
                if t.names.contains_key(&key) {
                    return Err(io::Error::from_raw_os_error(libc::EEXIST));
                }
                t.names.insert(key, n);
                attr.nlink += 1;
                if let Some(Object::Sidecar { attr: existing, .. }) = t.objects.get_mut(&n) {
                    *existing = attr.clone();
                }
                Ok(attr)
            }
            _ => Err(io::Error::from_raw_os_error(libc::EXDEV)),
        }
    }
    fn list(&self, dir: Node, attrs: bool) -> io::Result<Arc<Listing>> {
        let list = self.inner.list(self.host_node(dir)?, attrs)?;
        let mut table = self.lock();
        let export = table.export(dir)?;
        let entries = list
            .entries
            .iter()
            .filter(|e| !Self::is_virtual(&e.name))
            .map(|e| {
                let node = table.host(export, e.node);
                if e.kind == Kind::Dir {
                    table.parents.insert(node, dir);
                }
                DirEntry {
                    name: e.name.clone(),
                    node,
                    kind: e.kind,
                    attr: e.attr.clone(),
                }
            })
            .collect();
        Ok(Arc::new(Listing { entries }))
    }
    fn statfs(&self) -> io::Result<Statfs> {
        self.inner.statfs()
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::overlay::host_unix::UnixHost;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Tree(PathBuf);
    impl Tree {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-review-f6-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(std::fs::canonicalize(path).unwrap())
        }
        fn host(&self) -> VirtualHost {
            let inner: Arc<dyn Host> =
                Arc::new(UnixHost::new(std::slice::from_ref(&self.0), []).unwrap());
            VirtualHost::new(inner)
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn review_f6_linux_serves_a_real_appledouble_name() {
        let tree = Tree::new();
        std::fs::write(tree.0.join("._config"), b"real").unwrap();
        let host = tree.host();
        let root = host.root(0);
        let (node, attr) = host
            .lookup(root, OsStr::new("._config"))
            .expect("a real ._config must resolve on Linux");
        assert_eq!(attr.size, 4);
        let mut buffer = [0u8; 4];
        let (count, _) = host.read(node, 0, &mut buffer).unwrap();
        assert_eq!(&buffer[..count], b"real");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn review_f6_linux_persists_writes_to_an_appledouble_name() {
        let tree = Tree::new();
        let host = tree.host();
        let root = host.root(0);
        let (node, _) = host
            .create(
                root,
                OsStr::new("._new"),
                NewKind::File { mode: 0o644 },
                true,
            )
            .unwrap();
        host.write(node, 0, b"data").unwrap();
        assert_eq!(std::fs::read(tree.0.join("._new")).unwrap(), b"data");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn review_f6_macos_keeps_appledouble_names_virtual() {
        let tree = Tree::new();
        let host = tree.host();
        let root = host.root(0);
        let (node, _) = host
            .create(
                root,
                OsStr::new("._sidecar"),
                NewKind::File { mode: 0o644 },
                true,
            )
            .unwrap();
        host.write(node, 0, b"sidecar").unwrap();
        assert!(
            !tree.0.join("._sidecar").exists(),
            "a macOS sidecar write stays inside the view"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn review_f6_macos_serves_a_real_appledouble_name() {
        let tree = Tree::new();
        std::fs::write(tree.0.join("._config"), b"real").unwrap();
        let host = tree.host();
        let root = host.root(0);
        let (node, attr) = host
            .lookup(root, OsStr::new("._config"))
            .expect("a real ._config must resolve on macOS");
        assert_eq!(attr.size, 4);
        let mut buffer = [0u8; 4];
        let (count, _) = host.read(node, 0, &mut buffer).unwrap();
        assert_eq!(&buffer[..count], b"real");
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn successful_real_mutations_update_the_shared_clock() {
        use std::sync::atomic::Ordering;

        let tree = Tree::new();
        let inner: Arc<dyn Host> =
            Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let late = Arc::new(super::super::LateWrites::default());
        let host = VirtualHost::counting(inner, Arc::clone(&late));
        let root = host.root(0);
        macro_rules! changed {
            ($call:expr) => {{
                late.latest.store(0, Ordering::SeqCst);
                let result = $call.unwrap();
                assert!(late.latest() > 0, "successful mutation was not timed");
                result
            }};
        }
        let (file, _) = changed!(host.create(
            root,
            OsStr::new("file"),
            NewKind::File { mode: 0o644 },
            true
        ));
        changed!(host.write(file, 0, b"content"));
        changed!(host.setattr(
            file,
            &SetAttr {
                mode: Some(0o600),
                ..SetAttr::default()
            }
        ));
        changed!(host.link(file, root, OsStr::new("link")));
        changed!(host.rename(root, OsStr::new("link"), root, OsStr::new("moved")));
        let (dir, _) =
            changed!(host.create(root, OsStr::new("dir"), NewKind::Dir { mode: 0o755 }, true));
        changed!(host.create(
            dir,
            OsStr::new("symlink"),
            NewKind::Symlink {
                target: OsString::from("../file")
            },
            true
        ));
        changed!(host.remove(dir, OsStr::new("symlink"), false));
        changed!(host.remove(root, OsStr::new("dir"), true));
        changed!(host.remove(root, OsStr::new("moved"), false));

        late.latest.store(0, Ordering::SeqCst);
        host.setattr(file, &SetAttr::default()).unwrap();
        let mut bytes = [0; 8];
        host.read(file, 0, &mut bytes).unwrap();
        let (sidecar, _) = host
            .create(
                root,
                OsStr::new("._file"),
                NewKind::File { mode: 0o600 },
                true,
            )
            .unwrap();
        host.write(sidecar, 0, b"virtual").unwrap();
        assert_eq!(
            late.latest(),
            0,
            "reads, empty setattr and virtual writes are not checkout changes"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn failed_and_overlapping_mutations_update_the_shared_clock() {
        use std::sync::atomic::Ordering;
        use std::sync::Barrier;

        struct FailingHost {
            inner: super::super::test_host::TestHost,
            entered: Arc<Barrier>,
            resume: Arc<Barrier>,
        }
        impl Host for FailingHost {
            fn root(&self, export: u32) -> Node {
                self.inner.root(export)
            }
            fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
                self.inner.lookup(dir, name)
            }
            fn getattr(&self, node: Node) -> io::Result<Attr> {
                self.inner.getattr(node)
            }
            fn setattr(&self, _: Node, _: &SetAttr) -> io::Result<Attr> {
                Err(io::Error::other("setattr failed"))
            }
            fn readlink(&self, node: Node) -> io::Result<OsString> {
                self.inner.readlink(node)
            }
            fn read(&self, node: Node, offset: u64, bytes: &mut [u8]) -> io::Result<(usize, bool)> {
                self.inner.read(node, offset, bytes)
            }
            fn write(&self, _: Node, _: u64, _: &[u8]) -> io::Result<Attr> {
                self.entered.wait();
                self.resume.wait();
                Err(io::Error::other("write failed"))
            }
            fn create(
                &self,
                dir: Node,
                name: &OsStr,
                kind: NewKind,
                exclusive: bool,
            ) -> io::Result<(Node, Attr)> {
                self.inner.create(dir, name, kind, exclusive)
            }
            fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
                self.inner.remove(dir, name, rmdir)
            }
            fn rename(&self, from: Node, old: &OsStr, to: Node, new: &OsStr) -> io::Result<()> {
                self.inner.rename(from, old, to, new)
            }
            fn link(&self, node: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
                self.inner.link(node, dir, name)
            }
            fn list(&self, dir: Node, attrs: bool) -> io::Result<Arc<Listing>> {
                self.inner.list(dir, attrs)
            }
            fn statfs(&self) -> io::Result<Statfs> {
                self.inner.statfs()
            }
        }

        let tree = Tree::new();
        std::fs::write(tree.0.join("file"), b"data").unwrap();
        let entered = Arc::new(Barrier::new(2));
        let resume = Arc::new(Barrier::new(2));
        let inner: Arc<dyn Host> = Arc::new(FailingHost {
            inner: super::super::test_host::TestHost::new(tree.0.clone()),
            entered: Arc::clone(&entered),
            resume: Arc::clone(&resume),
        });
        let late = Arc::new(super::super::LateWrites::default());
        let host = Arc::new(VirtualHost::counting(inner, Arc::clone(&late)));
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("file")).unwrap();
        let ended = super::super::monotonic_nanos().unwrap();
        assert!(host
            .setattr(
                node,
                &SetAttr {
                    size: Some(1),
                    ..SetAttr::default()
                }
            )
            .is_err());
        assert!(
            late.latest() > ended,
            "a failed setattr after exit must refuse"
        );

        late.latest.store(0, Ordering::SeqCst);
        let writer = Arc::clone(&host);
        let handle = std::thread::spawn(move || writer.write(node, 0, b"data"));
        entered.wait();
        let ended = super::super::monotonic_nanos().unwrap();
        resume.wait();
        assert!(handle.join().unwrap().is_err());
        assert!(
            late.latest() > ended,
            "a failed write spanning exit must refuse"
        );
    }
}

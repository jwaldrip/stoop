use crate::overlay::{Host, Listing, Node};
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

struct Inodes {
    next: u64,
    by_node: HashMap<Node, u64>,
    by_id: HashMap<u64, Node>,
    parents: HashMap<u64, u64>,
}

impl Inodes {
    fn new(root: Node) -> Self {
        Self {
            next: 1,
            by_node: HashMap::from([(root, 1)]),
            by_id: HashMap::from([(1, root)]),
            parents: HashMap::from([(1, 1)]),
        }
    }

    fn insert(&mut self, node: Node, parent: u64) -> io::Result<u64> {
        if let Some(id) = self.by_node.get(&node) {
            return Ok(*id);
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOSPC))?;
        let id = self.next;
        self.by_node.insert(node, id);
        self.by_id.insert(id, node);
        self.parents.insert(id, parent);
        Ok(id)
    }
}

pub struct Directory {
    pub node: Node,
    pub parent: u64,
    snapshot: Mutex<DirectorySnapshot>,
}

struct DirectorySnapshot {
    listing: Arc<Listing>,
    started: bool,
}

impl Directory {
    pub fn listing(&self, host: &dyn Host, rewind: bool) -> io::Result<Arc<Listing>> {
        let mut snapshot = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        if rewind && snapshot.started {
            snapshot.listing = host.list(self.node, false)?;
        }
        snapshot.started = true;
        Ok(Arc::clone(&snapshot.listing))
    }
}

/// Probe only: how long the kernel may trust what the server told it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Validity {
    /// Everything for a day, absent names included (the branch default).
    Cached,
    /// Nothing.
    Zero,
    /// Names and attributes for one second, absent names never.
    Bounded,
    /// Directories for one second; other names, their attributes and absent names never.
    FilesFresh,
}

pub struct State {
    pub host: Arc<dyn Host>,
    inodes: Mutex<Inodes>,
    directories: Mutex<HashMap<u64, Arc<Directory>>>,
    next_handle: Mutex<u64>,
    flags: AtomicU32,
    validity: Validity,
}

impl State {
    pub fn new(host: Arc<dyn Host>, export: u32) -> Self {
        let root = host.root(export);
        #[cfg(feature = "fault-injection")]
        let validity = match std::env::var("STOOP_FUSE_VALIDITY").as_deref() {
            Ok("zero") => Validity::Zero,
            Ok("bounded") => Validity::Bounded,
            Ok("files-fresh") => Validity::FilesFresh,
            _ if std::env::var_os("STOOP_FUSE_ZERO_CACHE").is_some_and(|v| v == "1") => {
                Validity::Zero
            }
            _ => Validity::Cached,
        };
        #[cfg(not(feature = "fault-injection"))]
        let validity = Validity::Cached;
        if std::env::var_os("STOOP_DEBUG").is_some() {
            let mode = match validity {
                Validity::Cached => "cached",
                Validity::Zero => "zero",
                Validity::Bounded => "bounded",
                Validity::FilesFresh => "files-fresh",
            };
            eprintln!("stoop: fuse validity={mode}");
        }
        Self {
            host,
            inodes: Mutex::new(Inodes::new(root)),
            directories: Mutex::new(HashMap::new()),
            next_handle: Mutex::new(0),
            flags: AtomicU32::new(0),
            validity,
        }
    }

    /// Seconds the kernel may trust a name that exists.
    pub fn entry_validity(&self, directory: bool) -> u64 {
        match self.validity {
            Validity::Cached => 86_400,
            Validity::Zero => 0,
            Validity::Bounded => 1,
            Validity::FilesFresh => u64::from(directory),
        }
    }

    /// Seconds the kernel may trust attributes.
    pub fn attr_validity(&self, directory: bool) -> u64 {
        self.entry_validity(directory)
    }

    /// Seconds the kernel may trust that a name is absent.
    pub fn negative_validity(&self) -> u64 {
        match self.validity {
            Validity::Cached => 86_400,
            _ => 0,
        }
    }

    /// Whether the kernel drops cached file content when fresh attributes show a change.
    pub fn auto_invalidate(&self) -> bool {
        matches!(self.validity, Validity::Bounded | Validity::FilesFresh)
    }

    pub fn set_flags(&self, flags: u32) {
        self.flags.store(flags, Ordering::Release);
    }

    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    pub fn node(&self, id: u64) -> io::Result<Node> {
        self.inodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_id
            .get(&id)
            .copied()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }

    pub fn inode(&self, node: Node, parent: u64) -> io::Result<u64> {
        self.inodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node, parent)
    }

    pub fn parent(&self, id: u64) -> io::Result<u64> {
        self.inodes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .parents
            .get(&id)
            .copied()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ESTALE))
    }

    pub fn move_parent(&self, node: Node, parent: u64) {
        let mut table = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = table.by_node.get(&node).copied() {
            table.parents.insert(id, parent);
        }
    }

    pub fn open_directory(&self, id: u64) -> io::Result<u64> {
        let node = self.node(id)?;
        let parent = self.parent(id)?;
        let listing = self.host.list(node, false)?;
        let mut next = self.next_handle.lock().unwrap_or_else(|e| e.into_inner());
        *next = next
            .checked_add(1)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EMFILE))?;
        let handle = *next;
        self.directories
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                handle,
                Arc::new(Directory {
                    node,
                    parent,
                    snapshot: Mutex::new(DirectorySnapshot {
                        listing,
                        started: false,
                    }),
                }),
            );
        Ok(handle)
    }

    pub fn directory(&self, handle: u64, node: Node) -> io::Result<Arc<Directory>> {
        self.directories
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&handle)
            .filter(|directory| directory.node == node)
            .cloned()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
    }

    pub fn release_directory(&self, handle: u64, node: Node) -> io::Result<()> {
        let mut dirs = self.directories.lock().unwrap_or_else(|e| e.into_inner());
        if dirs
            .get(&handle)
            .is_some_and(|directory| directory.node == node)
        {
            dirs.remove(&handle);
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::EBADF))
        }
    }
}

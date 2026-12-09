use crate::overlay::{Host, Listing, Node};
use std::collections::HashMap;
use std::io;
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
    pub listing: Arc<Listing>,
    pub parent: u64,
}

pub struct State {
    pub host: Arc<dyn Host>,
    inodes: Mutex<Inodes>,
    directories: Mutex<HashMap<u64, Arc<Directory>>>,
    next_handle: Mutex<u64>,
}

impl State {
    pub fn new(host: Arc<dyn Host>, export: u32) -> Self {
        let root = host.root(export);
        Self {
            host,
            inodes: Mutex::new(Inodes::new(root)),
            directories: Mutex::new(HashMap::new()),
            next_handle: Mutex::new(0),
        }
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
        // READDIR exposes each child's kind, so record the attributes it reveals.
        let listing = self.host.list(node, true)?;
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
                    listing,
                    parent,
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

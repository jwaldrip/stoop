use crate::overlay::Node;
use std::collections::HashMap;
use std::ffi::OsString;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

#[derive(Clone)]
struct Lock {
    node: Node,
    owner: u64,
    offset: u64,
    length: u64,
    exclusive: bool,
}
#[derive(Clone, Copy)]
pub(super) struct Element {
    pub offset: u64,
    pub length: u64,
    pub exclusive: bool,
    pub unlock: bool,
}
#[derive(Clone)]
pub(super) struct Pending {
    pub parent: Node,
    pub name: OsString,
    pub directory: bool,
}
struct Open {
    node: Node,
    owner: u64,
    access: u32,
    share: u32,
}
#[derive(Default)]
struct Opens {
    entries: Vec<Open>,
    pending: HashMap<Node, Pending>,
}

pub(super) struct Locks {
    next: AtomicU64,
    generation: AtomicU64,
    held: Mutex<Vec<Lock>>,
    pub namespace: Mutex<()>,
    opens: Mutex<Opens>,
}
impl Locks {
    pub(super) fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            held: Mutex::new(Vec::new()),
            namespace: Mutex::new(()),
            opens: Mutex::new(Opens::default()),
        }
    }
    pub(super) fn allocate(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub(super) fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }
    pub(super) fn owns(&self, node: Node, owner: u64) -> bool {
        self.opens
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|o| o.node == node && o.owner == owner)
    }
    pub(super) fn can_rebind(&self, owner: u64, node: Node) -> bool {
        !self
            .opens
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|o| o.node == node && o.owner != owner)
    }
    pub(super) fn rebind(&self, owner: u64, node: Node) {
        let mut opens = self.opens.lock().unwrap();
        if let Some(open) = opens.entries.iter_mut().find(|o| o.owner == owner) {
            let old = open.node;
            open.node = node;
            if let Some(pending) = opens.pending.remove(&old) {
                opens.pending.insert(node, pending);
            }
        }
        drop(opens);
        for lock in self
            .held
            .lock()
            .unwrap()
            .iter_mut()
            .filter(|l| l.owner == owner)
        {
            lock.node = node;
        }
    }
    pub(super) fn release(&self, owner: u64) -> Option<Pending> {
        self.held.lock().unwrap().retain(|x| x.owner != owner);
        let mut opens = self.opens.lock().unwrap();
        let index = opens.entries.iter().position(|x| x.owner == owner)?;
        let node = opens.entries.remove(index).node;
        if opens.entries.iter().any(|x| x.node == node) {
            None
        } else {
            opens.pending.remove(&node)
        }
    }
    pub(super) fn reserve(
        &self,
        node: Node,
        owner: u64,
        access: u32,
        share: u32,
    ) -> Result<(), u32> {
        let mut opens = self.opens.lock().unwrap();
        if opens.pending.contains_key(&node) {
            return Err(0xc0000056);
        }
        fn mask(access: u32) -> u32 {
            let mut mask = 0;
            if access & (1 | 0x20) != 0 {
                mask |= 1;
            }
            if access & (2 | 4) != 0 {
                mask |= 2;
            }
            if access & 0x10000 != 0 {
                mask |= 4;
            }
            mask
        }
        let requested = mask(access);
        if opens
            .entries
            .iter()
            .any(|o| o.node == node && (requested & !o.share != 0 || mask(o.access) & !share != 0))
        {
            return Err(0xc0000043);
        }
        opens.entries.push(Open {
            node,
            owner,
            access,
            share,
        });
        Ok(())
    }
    pub(super) fn pending(&self, node: Node, value: Option<Pending>) {
        let mut opens = self.opens.lock().unwrap();
        if let Some(value) = value {
            opens.pending.insert(node, value);
        } else {
            opens.pending.remove(&node);
        }
    }
    pub(super) fn is_pending(&self, node: Node) -> bool {
        self.opens.lock().unwrap().pending.contains_key(&node)
    }
    pub(super) fn conflicts(
        &self,
        node: Node,
        owner: u64,
        offset: u64,
        length: u64,
        write: bool,
    ) -> bool {
        self.held.lock().unwrap().iter().any(|l| {
            l.node == node
                && l.owner != owner
                && (write || l.exclusive)
                && overlap(l.offset, l.length, offset, length)
        })
    }
    pub(super) fn apply(&self, node: Node, owner: u64, elements: &[Element]) -> Result<(), u32> {
        let mut held = self.held.lock().unwrap();
        let mut next = held.clone();
        for e in elements {
            if e.unlock {
                let Some(i) = next.iter().position(|l| {
                    l.owner == owner
                        && l.node == node
                        && l.offset == e.offset
                        && l.length == e.length
                }) else {
                    return Err(0xc000007e);
                };
                next.remove(i);
            } else {
                if next.iter().any(|l| {
                    l.node == node
                        && (l.exclusive || e.exclusive)
                        && overlap(l.offset, l.length, e.offset, e.length)
                }) {
                    return Err(0xc0000055);
                }
                next.push(Lock {
                    node,
                    owner,
                    offset: e.offset,
                    length: e.length,
                    exclusive: e.exclusive,
                });
            }
        }
        *held = next;
        Ok(())
    }
}
fn overlap(a: u64, al: u64, b: u64, bl: u64) -> bool {
    al != 0 && bl != 0 && if a <= b { b - a < al } else { a - b < bl }
}

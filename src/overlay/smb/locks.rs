use crate::overlay::Node;
use std::collections::HashMap;
use std::collections::VecDeque;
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
    pub export: u32,
    pub path: String,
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

/// The name a node has in the shared namespace. Every tree's handles on one node read this, so a
/// rename through one connection is seen by every other connection's handles.
#[derive(Clone)]
pub(super) struct Location {
    pub parent: Node,
    pub name: String,
    pub path: String,
}

pub(super) struct Locks {
    next: AtomicU64,
    generation: AtomicU64,
    held: Mutex<Vec<Lock>>,
    pub namespace: Mutex<()>,
    opens: Mutex<Opens>,
    events: Mutex<VecDeque<(u64, u32, String, u32)>>,
    locations: Mutex<HashMap<Node, Location>>,
}
impl Locks {
    pub(super) fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            held: Mutex::new(Vec::new()),
            namespace: Mutex::new(()),
            opens: Mutex::new(Opens::default()),
            events: Mutex::new(VecDeque::new()),
            locations: Mutex::new(HashMap::new()),
        }
    }
    pub(super) fn location(&self, node: Node) -> Option<Location> {
        self.locations.lock().unwrap().get(&node).cloned()
    }
    pub(super) fn set_location(&self, node: Node, location: Location) {
        self.locations.lock().unwrap().insert(node, location);
    }
    pub(super) fn allocate(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    pub(super) fn emit(&self, export: u32, path: &str, filter: u32) {
        let mut events = self.events.lock().unwrap();
        let sequence = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
        events.push_back((sequence, export, path.to_owned(), filter));
        if events.len() > 4096 {
            events.pop_front();
        }
    }
    pub(super) fn matches(
        &self,
        since: u64,
        export: u32,
        directory: &str,
        filter: u32,
        tree: bool,
    ) -> bool {
        let events = self.events.lock().unwrap();
        if events
            .front()
            .is_some_and(|e| since.saturating_add(1) < e.0)
        {
            return true;
        }
        events
            .iter()
            .any(|(sequence, event_export, path, event_filter)| {
                if *sequence <= since || *event_export != export || filter & event_filter == 0 {
                    return false;
                }
                let rest = if directory.is_empty() {
                    path.as_str()
                } else if let Some(rest) = path
                    .strip_prefix(directory)
                    .and_then(|s| s.strip_prefix('\\'))
                {
                    rest
                } else {
                    return false;
                };
                !rest.is_empty() && (tree || !rest.contains('\\'))
            })
    }
    pub(super) fn owns(&self, node: Node, owner: u64) -> bool {
        self.opens
            .lock()
            .unwrap()
            .entries
            .iter()
            .any(|o| o.node == node && o.owner == owner)
    }
    pub(super) fn can_replace(&self, node: Node) -> bool {
        let opens = self.opens.lock().unwrap();
        !opens.pending.contains_key(&node)
            && !opens
                .entries
                .iter()
                .any(|o| o.node == node && o.share & 4 == 0)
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
        if opens.entries.len() >= 4096 {
            return Err(0xc000009a);
        }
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
                && ((l.owner != owner && (write || l.exclusive))
                    || (l.owner == owner && write && !l.exclusive))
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
                if next.len() >= 4096 {
                    return Err(0xc000009a);
                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_filter_export_directory_depth_and_kind() {
        let events = Locks::new();
        let start = events.generation();
        events.emit(0, "a\\nested\\file", 0x18);
        assert!(!events.matches(start, 1, "a", 0x18, true));
        assert!(!events.matches(start, 0, "b", 0x18, true));
        assert!(!events.matches(start, 0, "a", 1, true));
        assert!(!events.matches(start, 0, "a", 0x18, false));
        assert!(events.matches(start, 0, "a", 0x18, true));
        assert!(events.matches(start, 0, "a\\nested", 0x18, false));
        let after = events.generation();
        assert!(!events.matches(after, 0, "a", 0x18, true));
        events.emit(0, "a\\sibling", 1);
        assert!(events.matches(after, 0, "a", 1, false));
        assert!(!events.matches(after, 0, "a\\nested", 1, true));
    }
}

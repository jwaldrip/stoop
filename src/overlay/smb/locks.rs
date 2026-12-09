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
    link: u64,
    disposition: bool,
    delete_on_close: bool,
}
struct Link {
    node: Node,
    location: Location,
    committed: bool,
}
#[derive(Default)]
struct Opens {
    entries: Vec<Open>,
    links: HashMap<u64, Link>,
}

#[derive(Clone)]
pub(super) struct Location {
    pub parent: Node,
    pub name: String,
    pub path: String,
    pub export: u32,
    pub directory: bool,
}

fn link_pending(opens: &Opens, link: u64) -> bool {
    opens.links.get(&link).is_some_and(|value| value.committed)
        || opens
            .entries
            .iter()
            .any(|open| open.link == link && (open.disposition || open.delete_on_close))
}

pub(super) struct Locks {
    next: AtomicU64,
    generation: AtomicU64,
    held: Mutex<Vec<Lock>>,
    pub namespace: Mutex<()>,
    opens: Mutex<Opens>,
    events: Mutex<VecDeque<(u64, u32, String, u32)>>,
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
        }
    }
    pub(super) fn location(&self, link: u64) -> Option<Location> {
        self.opens
            .lock()
            .unwrap()
            .links
            .get(&link)
            .map(|value| value.location.clone())
    }
    pub(super) fn set_location(&self, link: u64, location: Location) {
        if let Some(value) = self.opens.lock().unwrap().links.get_mut(&link) {
            value.location = location;
        }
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
    pub(super) fn can_replace(&self, node: Node, parent: Node, name: &str, export: u32) -> bool {
        let opens = self.opens.lock().unwrap();
        let pending = opens.links.iter().any(|(&id, link)| {
            link.node == node
                && link.location.parent == parent
                && link.location.name == name
                && link.location.export == export
                && link_pending(&opens, id)
        });
        !pending
            && !opens
                .entries
                .iter()
                .any(|open| open.node == node && open.share & 4 == 0)
    }
    pub(super) fn can_rebind(&self, owner: u64, node: Node) -> bool {
        let opens = self.opens.lock().unwrap();
        let Some(link) = opens
            .entries
            .iter()
            .find(|open| open.owner == owner)
            .map(|open| open.link)
        else {
            return false;
        };
        !opens
            .entries
            .iter()
            .any(|open| open.node == node && open.owner != owner)
            && !opens
                .links
                .iter()
                .any(|(&id, value)| value.node == node && id != link && link_pending(&opens, id))
    }
    pub(super) fn rebind(&self, owner: u64, node: Node) {
        let mut opens = self.opens.lock().unwrap();
        if let Some(open) = opens.entries.iter_mut().find(|open| open.owner == owner) {
            open.node = node;
            let link = open.link;
            if let Some(value) = opens.links.get_mut(&link) {
                value.node = node;
            }
        }
        drop(opens);
        for lock in self
            .held
            .lock()
            .unwrap()
            .iter_mut()
            .filter(|lock| lock.owner == owner)
        {
            lock.node = node;
        }
    }
    pub(super) fn release(&self, owner: u64) -> Vec<Pending> {
        self.held.lock().unwrap().retain(|lock| lock.owner != owner);
        let mut opens = self.opens.lock().unwrap();
        let Some(index) = opens.entries.iter().position(|open| open.owner == owner) else {
            return Vec::new();
        };
        let open = opens.entries.remove(index);
        if open.disposition || open.delete_on_close {
            if let Some(link) = opens.links.get_mut(&open.link) {
                link.committed = true;
            }
        }
        if opens.entries.iter().any(|other| other.node == open.node) {
            if !opens.entries.iter().any(|other| other.link == open.link)
                && !link_pending(&opens, open.link)
            {
                opens.links.remove(&open.link);
            }
            return Vec::new();
        }
        let mut pending = Vec::new();
        opens.links.retain(|_, link| {
            if link.node != open.node {
                return true;
            }
            if link.committed {
                pending.push(Pending {
                    parent: link.location.parent,
                    name: link.location.name.clone().into(),
                    directory: link.location.directory,
                    export: link.location.export,
                    path: link.location.path.clone(),
                });
            }
            false
        });
        pending
    }
    pub(super) fn reserve(
        &self,
        node: Node,
        owner: u64,
        access: u32,
        share: u32,
        location: Location,
    ) -> Result<u64, u32> {
        let mut opens = self.opens.lock().unwrap();
        if opens.entries.len() >= 4096 {
            return Err(0xc000009a);
        }
        let existing = opens.links.iter().find_map(|(&id, link)| {
            (link.node == node
                && link.location.parent == location.parent
                && link.location.name == location.name
                && link.location.export == location.export)
                .then_some(id)
        });
        if existing.is_some_and(|id| link_pending(&opens, id)) {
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
        let link = if let Some(link) = existing {
            link
        } else {
            let id = self.allocate();
            opens.links.insert(
                id,
                Link {
                    node,
                    location,
                    committed: false,
                },
            );
            id
        };
        opens.entries.push(Open {
            node,
            owner,
            access,
            share,
            link,
            disposition: false,
            delete_on_close: false,
        });
        Ok(link)
    }
    pub(super) fn mark_delete_on_close(&self, owner: u64) {
        if let Some(open) = self
            .opens
            .lock()
            .unwrap()
            .entries
            .iter_mut()
            .find(|open| open.owner == owner)
        {
            open.delete_on_close = true;
        }
    }
    pub(super) fn set_disposition(&self, owner: u64, value: bool) {
        if let Some(open) = self
            .opens
            .lock()
            .unwrap()
            .entries
            .iter_mut()
            .find(|open| open.owner == owner)
        {
            open.disposition = value;
        }
    }
    pub(super) fn clear_link(&self, link: u64) {
        let mut opens = self.opens.lock().unwrap();
        if let Some(value) = opens.links.get_mut(&link) {
            value.committed = false;
        }
        for open in &mut opens.entries {
            if open.link == link {
                open.disposition = false;
                open.delete_on_close = false;
            }
        }
    }
    pub(super) fn is_pending(&self, link: u64) -> bool {
        link_pending(&self.opens.lock().unwrap(), link)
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

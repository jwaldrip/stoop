use crate::overlay::Node;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Mutex,
};

struct Lock {
    node: Node,
    owner: u64,
    offset: u64,
    length: u64,
    exclusive: bool,
}
#[cfg(test)]
thread_local! {
    static LOCK_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Clone for Lock {
    fn clone(&self) -> Self {
        #[cfg(test)]
        LOCK_CLONES.with(|count| count.set(count.get() + 1));
        Self {
            node: self.node,
            owner: self.owner,
            offset: self.offset,
            length: self.length,
            exclusive: self.exclusive,
        }
    }
}
#[derive(Default)]
struct Held {
    by_node: HashMap<Node, Vec<Lock>>,
    count: usize,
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

#[cfg(windows)]
fn platform_name_eq(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        #[link_name = "CompareStringOrdinal"]
        fn compare_string_ordinal(
            left: *const u16,
            left_len: i32,
            right: *const u16,
            right_len: i32,
            ignore_case: i32,
        ) -> i32;
    }
    let left: Vec<u16> = left.encode_utf16().collect();
    let right: Vec<u16> = right.encode_utf16().collect();
    let (Ok(left_len), Ok(right_len)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // CompareStringOrdinal returns CSTR_EQUAL (2) for equal strings.
    unsafe { compare_string_ordinal(left.as_ptr(), left_len, right.as_ptr(), right_len, 1) == 2 }
}

#[cfg(not(windows))]
fn platform_name_eq(left: &str, right: &str) -> bool {
    left == right
}

pub(super) struct Locks {
    next: AtomicU64,
    generation: AtomicU64,
    held: Mutex<Held>,
    pub namespace: Mutex<()>,
    opens: Mutex<Opens>,
    events: Mutex<VecDeque<(u64, u32, String, u32)>>,
    name_eq: fn(&str, &str) -> bool,
}
impl Locks {
    pub(super) fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            generation: AtomicU64::new(0),
            held: Mutex::new(Held::default()),
            namespace: Mutex::new(()),
            opens: Mutex::new(Opens::default()),
            events: Mutex::new(VecDeque::new()),
            name_eq: platform_name_eq,
        }
    }
    #[cfg(windows)]
    pub(super) fn open_paths(&self, limit: usize) -> Vec<String> {
        let opens = self.opens.lock().unwrap();
        let mut paths = Vec::new();
        for open in &opens.entries {
            if let Some(link) = opens.links.get(&open.link) {
                let path = if link.location.path.is_empty() {
                    "."
                } else {
                    &link.location.path
                };
                if !paths.iter().any(|existing| existing == path) {
                    paths.push(path.to_owned());
                    if paths.len() == limit {
                        break;
                    }
                }
            }
        }
        paths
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
                && (self.name_eq)(&link.location.name, name)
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
        let mut old_node = None;
        if let Some(open) = opens.entries.iter_mut().find(|open| open.owner == owner) {
            old_node = Some(open.node);
            open.node = node;
            let link = open.link;
            if let Some(value) = opens.links.get_mut(&link) {
                value.node = node;
            }
        }
        drop(opens);
        let Some(old_node) = old_node.filter(|old| *old != node) else {
            return;
        };
        let mut held = self.held.lock().unwrap();
        let mut remaining = Vec::new();
        let mut moved = Vec::new();
        for mut lock in held.by_node.remove(&old_node).unwrap_or_default() {
            if lock.owner == owner {
                lock.node = node;
                moved.push(lock);
            } else {
                remaining.push(lock);
            }
        }
        if !remaining.is_empty() {
            held.by_node.insert(old_node, remaining);
        }
        if !moved.is_empty() {
            held.by_node.entry(node).or_default().extend(moved);
        }
    }
    pub(super) fn release(&self, owner: u64) -> Vec<Pending> {
        let mut opens = self.opens.lock().unwrap();
        let Some(index) = opens.entries.iter().position(|open| open.owner == owner) else {
            return Vec::new();
        };
        let open = opens.entries.remove(index);
        let mut held = self.held.lock().unwrap();
        if let Some(locks) = held.by_node.get_mut(&open.node) {
            let before = locks.len();
            locks.retain(|lock| lock.owner != owner);
            let removed = before - locks.len();
            let empty = locks.is_empty();
            held.count -= removed;
            if empty {
                held.by_node.remove(&open.node);
            }
        }
        drop(held);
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
    pub(super) fn has_open_capacity(&self) -> bool {
        self.opens.lock().unwrap().entries.len() < 4096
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
                && (self.name_eq)(&link.location.name, &location.name)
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
        // Windows excludes attribute-only and synchronize-only opens from share checks.
        if let Some(other) = opens.entries.iter().find(|o| {
            let existing = mask(o.access);
            o.node == node
                && requested != 0
                && existing != 0
                && (requested & !o.share != 0 || existing & !share != 0)
        }) {
            if std::env::var_os("STOOP_SMB_TRACE").is_some() {
                eprintln!(
                    "stoop: SMB share conflict node={node:?} path={:?} requested_access={access:#010x} requested_share={share:#x} requested_mask={requested:#x} existing_owner={} existing_access={:#010x} existing_share={:#x} existing_mask={:#x}",
                    location.path, other.owner, other.access, other.share, mask(other.access)
                );
            }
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
        self.held
            .lock()
            .unwrap()
            .by_node
            .get(&node)
            .is_some_and(|locks| {
                locks.iter().any(|lock| {
                    ((lock.owner != owner && (write || lock.exclusive))
                        || (lock.owner == owner && write && !lock.exclusive))
                        && overlap(lock.offset, lock.length, offset, length)
                })
            })
    }
    pub(super) fn apply(&self, node: Node, owner: u64, elements: &[Element]) -> Result<(), u32> {
        let mut held = self.held.lock().unwrap();
        let mut next = held.by_node.get(&node).cloned().unwrap_or_default();
        let others = held.count - next.len();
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
                if others + next.len() >= 4096 {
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
        held.count = others + next.len();
        if next.is_empty() {
            held.by_node.remove(&node);
        } else {
            held.by_node.insert(node, next);
        }
        Ok(())
    }
}
fn overlap(a: u64, al: u64, b: u64, bl: u64) -> bool {
    al != 0 && bl != 0 && if a <= b { b - a < al } else { a - b < bl }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn location(directory: bool) -> Location {
        Location {
            parent: Node(1),
            name: "entry".to_owned(),
            path: "entry".to_owned(),
            export: 0,
            directory,
        }
    }

    #[test]
    fn attribute_only_open_succeeds_after_data_or_delete_open() {
        for directory in [false, true] {
            for existing_access in [1, 2, 0x20, 0x10000] {
                for attribute_access in [0, 0x80, 0x0010_0000, 0x0010_0180] {
                    for share in 0..=7 {
                        let locks = Locks::new();
                        locks
                            .reserve(Node(2), 1, existing_access, 0, location(directory))
                            .unwrap();
                        let result =
                            locks.reserve(Node(2), 2, attribute_access, share, location(directory));
                        assert!(
                            result.is_ok(),
                            "attribute-only open after access {existing_access:#x}, share {share:#x}, directory={directory}: {result:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn attribute_only_open_does_not_block_later_data_or_delete_open() {
        for directory in [false, true] {
            for attribute_access in [0, 0x80, 0x0010_0000, 0x0010_0180] {
                for data_access in [1, 2, 0x20, 0x10000] {
                    let locks = Locks::new();
                    locks
                        .reserve(Node(2), 1, attribute_access, 0, location(directory))
                        .unwrap();
                    let result = locks.reserve(Node(2), 2, data_access, 0, location(directory));
                    assert!(
                        result.is_ok(),
                        "access {data_access:#x} after attribute-only open, directory={directory}: {result:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn conflicting_data_and_delete_opens_still_fail() {
        for directory in [false, true] {
            for access in [1, 2, 0x20, 0x10000] {
                for (first_share, second_share) in [(0, 7), (7, 0)] {
                    let locks = Locks::new();
                    locks
                        .reserve(Node(2), 1, access, first_share, location(directory))
                        .unwrap();
                    assert_eq!(
                        locks.reserve(Node(2), 2, access, second_share, location(directory)),
                        Err(0xc0000043)
                    );
                }
                let locks = Locks::new();
                locks
                    .reserve(Node(2), 1, access, 7, location(directory))
                    .unwrap();
                assert!(locks
                    .reserve(Node(2), 2, access, 7, location(directory))
                    .is_ok());
            }
        }
    }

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

    #[test]
    fn locking_one_node_does_not_copy_other_nodes_locks() {
        let locks = Locks::new();
        let element = Element {
            offset: 0,
            length: 1,
            exclusive: true,
            unlock: false,
        };
        for node in 0..256 {
            locks.apply(Node(node), node, &[element]).unwrap();
        }
        LOCK_CLONES.with(|count| count.set(0));
        locks.apply(Node(1000), 1000, &[element]).unwrap();
        assert_eq!(LOCK_CLONES.with(|count| count.get()), 0);
        assert!(locks.conflicts(Node(1000), 2000, 0, 1, true));
    }

    #[test]
    fn lock_budget_is_global_and_failed_batches_are_atomic() {
        let locks = Locks::new();
        let lock = Element {
            offset: 0,
            length: 1,
            exclusive: true,
            unlock: false,
        };
        for node in 0..4096 {
            locks.apply(Node(node), node, &[lock]).unwrap();
        }
        assert_eq!(locks.apply(Node(5000), 5000, &[lock]), Err(0xc000009a));
        let unlock = Element {
            unlock: true,
            ..lock
        };
        let missing = Element {
            offset: 2,
            ..unlock
        };
        assert_eq!(locks.apply(Node(0), 0, &[unlock, missing]), Err(0xc000007e));
        assert!(locks.conflicts(Node(0), 5000, 0, 1, true));
        locks.apply(Node(0), 0, &[unlock]).unwrap();
        locks.apply(Node(5000), 5000, &[lock]).unwrap();
        assert!(locks.conflicts(Node(5000), 0, 0, 1, true));
    }

    #[test]
    fn mixed_case_link_aliases_share_delete_and_rename_state() {
        let mut locks = Locks::new();
        locks.name_eq = |left, right| left.eq_ignore_ascii_case(right);
        let location = |name: &str| Location {
            parent: Node(1),
            name: name.to_owned(),
            path: name.to_owned(),
            export: 0,
            directory: false,
        };
        let first = locks
            .reserve(Node(2), 1, 0x10000, 7, location("File.txt"))
            .unwrap();
        let second = locks
            .reserve(Node(2), 2, 0x10000, 7, location("file.TXT"))
            .unwrap();
        assert_eq!(first, second);
        locks.set_disposition(1, true);
        assert!(matches!(
            locks.reserve(Node(2), 3, 0, 7, location("FILE.TXT")),
            Err(0xc0000056)
        ));
        assert!(!locks.can_replace(Node(2), Node(1), "FILE.txt", 0));
        locks.set_location(first, location("renamed.txt"));
        assert_eq!(locks.location(second).unwrap().name, "renamed.txt");
        let different = locks
            .reserve(Node(2), 4, 0, 7, location("other.txt"))
            .unwrap();
        assert_ne!(first, different);
        assert!(locks.release(1).is_empty());
        assert!(locks.release(2).is_empty());
        let pending = locks.release(4);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].name, std::ffi::OsStr::new("renamed.txt"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_link_names_use_ordinal_case_insensitive_comparison() {
        assert!(platform_name_eq("MixedÉ.txt", "mixedé.TXT"));
        assert!(!platform_name_eq("first.txt", "second.txt"));
    }
}

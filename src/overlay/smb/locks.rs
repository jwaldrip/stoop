use crate::overlay::Node;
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
pub(super) struct Locks {
    next: AtomicU64,
    held: Mutex<Vec<Lock>>,
}
impl Locks {
    pub(super) fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            held: Mutex::new(Vec::new()),
        }
    }
    pub(super) fn allocate(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }
    pub(super) fn release(&self, owner: u64) {
        self.held.lock().unwrap().retain(|x| x.owner != owner)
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

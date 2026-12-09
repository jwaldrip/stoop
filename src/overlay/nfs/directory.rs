//! Stable NFSv3 READDIR snapshots and cookies.

use crate::overlay::{Listing, Node};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

const MAX_SNAPSHOTS: usize = 256;

struct Snapshot {
    directory: Node,
    listing: Arc<Listing>,
}

#[derive(Default)]
struct Cache {
    next: u64,
    entries: HashMap<u64, Snapshot>,
    order: VecDeque<u64>,
}

/// A verifier selects one immutable listing even when the host changes between pages.
#[derive(Default)]
pub(super) struct Directories(Mutex<Cache>);

impl Directories {
    pub(super) fn insert(&self, directory: Node, listing: Arc<Listing>) -> u64 {
        let mut cache = self.0.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            cache.next = cache.next.wrapping_add(1);
            if cache.next != 0 && !cache.entries.contains_key(&cache.next) {
                break;
            }
        }
        let verifier = cache.next;
        cache
            .entries
            .insert(verifier, Snapshot { directory, listing });
        cache.order.push_back(verifier);
        if cache.order.len() > MAX_SNAPSHOTS {
            if let Some(old) = cache.order.pop_front() {
                cache.entries.remove(&old);
            }
        }
        verifier
    }

    pub(super) fn get(&self, directory: Node, verifier: u64) -> Option<Arc<Listing>> {
        let cache = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let entry = cache.entries.get(&verifier)?;
        (entry.directory == directory).then(|| Arc::clone(&entry.listing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifier_is_directory_scoped_and_evicted() {
        let cache = Directories::default();
        let a = Arc::new(Listing { entries: vec![] });
        let verifier = cache.insert(Node(1), Arc::clone(&a));
        assert!(Arc::ptr_eq(&a, &cache.get(Node(1), verifier).unwrap()));
        assert!(cache.get(Node(2), verifier).is_none());
        for _ in 0..MAX_SNAPSHOTS {
            cache.insert(Node(1), Arc::clone(&a));
        }
        assert!(cache.get(Node(1), verifier).is_none());
    }
}

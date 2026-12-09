//! Per-run observations shared by the filesystem frontends.

use crate::trace::identity::{self, ListSeen, Observation, Seen};
use crate::trace::Trace;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Bounds memory used by one observation. Exhaustion refuses the proof, not the operation.
pub(crate) const MAX_PATHS: usize = 1 << 20;

pub(crate) struct Recorder {
    trace: Mutex<Trace>,
    root: PathBuf,
}

impl Recorder {
    pub(crate) fn new(root: PathBuf) -> Self {
        let trace = Trace {
            seen: Some(Default::default()),
            ..Trace::default()
        };
        Self {
            trace: Mutex::new(trace),
            root,
        }
    }

    pub(crate) fn touch(&self, path: &Path, seen: Seen, content: bool) {
        let mut trace = self.trace.lock().unwrap();
        if !trace.touched.contains_key(path) && trace.touched.len() >= MAX_PATHS {
            if trace.unsound.is_empty() {
                trace
                    .unsound
                    .push("overlay recorder path limit exceeded".into());
            }
            return;
        }
        let touch = trace.touched.entry(path.to_path_buf()).or_default();
        touch.read = true;
        touch.content |= content;
        trace
            .seen
            .as_mut()
            .unwrap()
            .entry(path.to_path_buf())
            .or_insert(Observation {
                seen,
                route_physical: true,
                appeared: false,
            });
        if path
            .file_name()
            .is_some_and(|name| name == "env" || name == "printenv")
        {
            trace.reads_full_environment = true;
        }
    }

    /// `list` records its complete returned snapshot, even if the protocol only pages part of it.
    pub(crate) fn listing(&self, path: &Path, stat: identity::DirSeen, names: identity::Names) {
        let mut trace = self.trace.lock().unwrap();
        if names.len() > identity::MAX_LISTED_NAMES {
            trace
                .unsound
                .push("overlay directory listing limit exceeded".into());
            return;
        }
        trace.touched.entry(path.to_path_buf()).or_default().listed = true;
        trace
            .listings
            .entry(path.to_path_buf())
            .or_insert(ListSeen {
                stat,
                names: Some(names),
            });
    }

    /// Save a pre-change identity exactly once, before changing the host.
    pub(crate) fn change(
        &self,
        path: &Path,
        prior: Option<String>,
        inode: Option<(u64, u64)>,
        parent: Option<(u64, u64)>,
        created_dir: bool,
    ) {
        let mut trace = self.trace.lock().unwrap();
        trace.written.insert(path.to_path_buf());
        trace.file_command_writes.insert(path.to_path_buf());
        trace.footprint.entries.insert(path.to_path_buf());
        if let Some(inode) = inode {
            trace.footprint.inodes.insert(inode);
        }
        if let Some(parent) = parent {
            trace.footprint.parent_inodes.insert(parent);
        }
        if created_dir && !trace.created_dirs.iter().any(|p| p == path) {
            trace.created_dirs.push(path.to_path_buf());
        }
        if let (Ok(relative), Some(prior)) = (path.strip_prefix(&self.root), prior) {
            if let Some(key) = relative.to_str() {
                let key = key.replace(std::path::MAIN_SEPARATOR, "/");
                trace.keys.insert(path.to_path_buf(), key.clone());
                trace.priors.entry(key).or_insert(prior);
            } else {
                trace
                    .unsound
                    .push("overlay write path is not valid UTF-8".into());
            }
        }
    }

    pub(crate) fn veto(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let mut trace = self.trace.lock().unwrap();
        if !trace.unsound.contains(&reason) {
            trace.unsound.push(reason);
        }
    }

    pub(crate) fn unplannable(&self, reason: String) {
        let mut trace = self.trace.lock().unwrap();
        if trace.unplannable.len() < 16 && !trace.unplannable.contains(&reason) {
            trace.unplannable.push(reason);
        }
    }

    /// Detect a changed input before a write makes the ordinary post-run comparison ineligible.
    pub(crate) fn verify_before_change(&self, path: &Path, current: &Seen) {
        let mut trace = self.trace.lock().unwrap();
        if trace.written.contains(path) {
            return;
        }
        let changed = trace
            .seen
            .as_ref()
            .and_then(|seen| seen.get(path))
            .is_some_and(|first| &first.seen != current);
        if changed {
            let reason = format!("overlay input changed before write: {}", path.display());
            if !trace.unsound.contains(&reason) {
                trace.unsound.push(reason);
            }
        }
    }

    pub(crate) fn finish(self) -> Trace {
        self.trace.into_inner().unwrap()
    }

    pub(crate) fn was_written(&self, path: &Path) -> bool {
        self.trace.lock().unwrap().written.contains(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn first_change_keeps_the_original_prior() {
        let recorder = Recorder::new(PathBuf::from("/checkout"));
        let path = Path::new("/checkout/input");
        recorder.change(path, Some("f:original".into()), Some((1, 2)), None, false);
        recorder.change(path, Some("f:changed".into()), Some((1, 2)), None, false);
        let trace = recorder.finish();
        assert_eq!(trace.priors["input"], "f:original");
        assert!(trace.footprint.inodes.contains(&(1, 2)));
    }

    #[test]
    fn listing_records_the_complete_snapshot() {
        let recorder = Recorder::new(PathBuf::from("/checkout"));
        let path = Path::new("/checkout/dir");
        let stat = identity::DirSeen {
            dev: 1,
            ino: 2,
            mtime_ns: 3,
            ctime_ns: 4,
        };
        recorder.touch(path, Seen::Dir(stat), false);
        let names = [b"first".as_slice().into(), b"second".as_slice().into()]
            .into_iter()
            .collect();
        recorder.listing(path, stat, names);
        let trace = recorder.finish();
        assert!(trace.touched[path].listed);
        let names = trace.listings[path].names.as_ref().unwrap();
        assert!(names.contains(b"first".as_slice()));
        assert!(names.contains(b"second".as_slice()));
    }
}

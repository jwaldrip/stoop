//! Per-run observations shared by the filesystem frontends.

use crate::ignore::Ignore;
use crate::trace::identity::{self, ListSeen, Observation, Seen};
use crate::trace::Trace;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Bounds memory used by one observation. Exhaustion refuses the proof, not the operation.
pub(crate) const MAX_PATHS: usize = 1 << 20;

pub(crate) struct Recorder {
    trace: Mutex<Trace>,
    root: PathBuf,
    path_dirs: Vec<PathBuf>,
    ignore: Option<Ignore>,
    prior_bytes: Mutex<u64>,
    /// Folders the run renamed away from, in the order they moved.
    renamed: Mutex<Vec<PathBuf>>,
}

/// Whether a prior identity names an empty regular file, executable or not.
fn empty_file_id(prior: &str) -> bool {
    let empty = blake3::hash(b"").to_hex().to_string();
    prior
        .strip_prefix("f:")
        .or_else(|| prior.strip_prefix("x:"))
        .is_some_and(|hash| hash == empty)
}

impl Recorder {
    /// Canonicalizes PATH directories by path, so the host must be constructed before its mount exists.
    pub(crate) fn new(root: PathBuf) -> Self {
        let path_dirs = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
            .unwrap_or_default();
        Self::with_path_dirs(root, path_dirs)
    }

    pub(crate) fn with_path_dirs(
        root: PathBuf,
        path_dirs: impl IntoIterator<Item = PathBuf>,
    ) -> Self {
        let path_dirs = path_dirs
            .into_iter()
            .filter_map(|dir| {
                let dir = if dir.as_os_str().is_empty() {
                    PathBuf::from(".")
                } else {
                    dir
                };
                std::fs::canonicalize(dir).ok()
            })
            .collect();
        let trace = Trace {
            seen: Some(Default::default()),
            ..Trace::default()
        };
        Self {
            trace: Mutex::new(trace),
            root,
            path_dirs,
            ignore: None,
            prior_bytes: Mutex::new(0),
            renamed: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn set_ignore(&mut self, ignore: &Ignore) {
        self.ignore = Some(ignore.clone());
    }

    pub(crate) fn is_ignored(&self, path: &Path) -> bool {
        let Some(ignore) = &self.ignore else {
            return false;
        };
        let relative = path.strip_prefix(&self.root).unwrap_or(path);
        if cfg!(windows) || relative.to_str().is_some() {
            return ignore.is_ignored(&crate::pathutil::to_key(&self.root, path));
        }
        let inside = path.starts_with(&self.root);
        path.ancestors()
            .take_while(|ancestor| !inside || ancestor.starts_with(&self.root))
            .filter(|ancestor| {
                ancestor
                    .strip_prefix(&self.root)
                    .unwrap_or(ancestor)
                    .to_str()
                    .is_some()
            })
            .any(|ancestor| ignore.is_ignored(&crate::pathutil::to_key(&self.root, ancestor)))
    }

    #[cfg(test)]
    pub(crate) fn prior_bytes_used(&self) -> u64 {
        *self.prior_bytes.lock().unwrap()
    }

    pub(crate) fn touch(&self, path: &Path, seen: Seen, content: bool) {
        // Do not read the filesystem here because an observed root may already be mounted.
        let reads_environment = matches!(&seen, Seen::File(..) | Seen::Symlink(..))
            && path.file_name().is_some_and(is_environment_command)
            && (content
                || path
                    .parent()
                    .is_some_and(|parent| self.path_dirs.iter().any(|dir| dir == parent)));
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
            .and_modify(|first| {
                // A second lookup can succeed even if the file is gone again
                // by the time we check the first observation.
                if matches!(first.seen, Seen::Absent) && !matches!(seen, Seen::Absent) {
                    first.appeared = true;
                }
            })
            .or_insert(Observation {
                seen,
                route_physical: true,
                appeared: false,
            });
        trace.reads_full_environment |= reads_environment;
    }

    /// The preceding lookup recorded the path. A data-capable open adds
    /// uncertainty about EOF, not evidence of a content read.
    pub(crate) fn note_read_access(&self, path: &Path) {
        if let Some(touch) = self.trace.lock().unwrap().touched.get_mut(path) {
            touch.read_access = true;
        }
    }

    /// Whether the run tracks this name. An ignored or git name binds nothing.
    pub(crate) fn tracks(&self, path: &Path) -> bool {
        self.proof_key(path).is_some()
    }

    /// Whether a folder the run renamed away from sits above this name.
    pub(crate) fn under_renamed(&self, path: &Path) -> bool {
        self.renamed
            .lock()
            .unwrap()
            .iter()
            .any(|from| path.starts_with(from))
    }

    /// Records a folder the run renamed away from, so the names under it are not taken as unmoved.
    fn note_renamed(&self, from: &Path) {
        let mut renamed = self.renamed.lock().unwrap();
        if !renamed.iter().any(|known| known == from) {
            renamed.push(from.to_path_buf());
        }
    }

    /// Binds the prior the run stored for an original name whose inode the command read after the name moved. The stored
    /// prior is the one captured when the run changed the name, and it binds as it was captured. Returns whether the run
    /// stored one, so a caller knows whether the name is bound.
    pub(crate) fn bind_stored_prior(&self, path: &Path) -> bool {
        let Some(key) = self.proof_key(path) else {
            return false;
        };
        let mut trace = self.trace.lock().unwrap();
        if !trace.priors.contains_key(&key) {
            return false;
        }
        trace.keys.insert(path.to_path_buf(), key.clone());
        let touch = trace.touched.entry(path.to_path_buf()).or_default();
        touch.read = true;
        touch.content = true;
        trace.bound_priors.insert(key);
        true
    }

    /// The overlay read this link with readlink, which does not follow it.
    pub(crate) fn mark_readlinked(&self, path: &Path) {
        let mut trace = self.trace.lock().unwrap();
        trace
            .touched
            .entry(path.to_path_buf())
            .or_default()
            .readlinked = true;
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
        let first_change = !trace.written.contains(path);
        if first_change && trace.written.len() >= MAX_PATHS {
            if !trace
                .unsound
                .iter()
                .any(|reason| reason == "overlay recorder path limit exceeded")
            {
                trace
                    .unsound
                    .push("overlay recorder path limit exceeded".into());
            }
            return;
        }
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
        // A later mutation cannot supply the missing pre-command state.
        if first_change && prior.is_none() && !self.is_ignored(path) && trace.unsound.is_empty() {
            if let Some(relative) = path.strip_prefix(&self.root).ok().and_then(Path::to_str) {
                if crate::capture_guard::protected_input(
                    &relative.replace(std::path::MAIN_SEPARATOR, "/"),
                ) {
                    trace
                        .unsound
                        .push("could not observe a protected file before its first write".into());
                }
            }
        }
        if let (Ok(relative), Some(prior)) = (path.strip_prefix(&self.root), prior) {
            if let Some(key) = relative.to_str() {
                let key = key.replace(std::path::MAIN_SEPARATOR, "/");
                #[cfg(feature = "fault-injection")]
                let bind_enabled = std::env::var_os("STOOP_TEST_NO_BOUND_PRIORS").is_none();
                #[cfg(not(feature = "fault-injection"))]
                let bind_enabled = true;
                // A kernel can answer a read of an empty file as end of file from its attributes, so the
                // overlay sees no read to bind. An empty prior is bound whether or not a read was seen.
                let empty = empty_file_id(&prior);
                if bind_enabled
                    && first_change
                    && (empty || trace.touched.get(path).is_some_and(|touch| touch.content))
                {
                    trace.bound_priors.insert(key.clone());
                }
                trace.keys.insert(path.to_path_buf(), key.clone());
                trace.priors.entry(key).or_insert(prior);
            } else {
                trace
                    .unsound
                    .push("overlay write path is not valid UTF-8".into());
            }
        }
    }

    pub(crate) fn reserve_prior(&self, bytes: u64) -> bool {
        let mut used = self.prior_bytes.lock().unwrap();
        match used.checked_add(bytes) {
            Some(total) if total <= identity::READ_HASH_BUDGET => {
                *used = total;
                true
            }
            _ => {
                self.veto("overlay recorder prior hashing limit exceeded");
                false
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

    fn proof_key(&self, path: &Path) -> Option<String> {
        let relative = path.strip_prefix(&self.root).ok()?;
        if self.is_ignored(path)
            || relative
                .components()
                .any(|part| crate::pathutil::is_git_name(part.as_os_str()))
        {
            return None;
        }
        relative.to_str()?;
        Some(crate::pathutil::to_key(&self.root, path))
    }

    pub(crate) fn directory_rename(&self, from: &Path, to: &Path) {
        self.note_renamed(from);
        let from_key = self.proof_key(from);
        let to_key = self.proof_key(to);
        if from_key.is_none() && to_key.is_none() {
            return;
        }
        let from_key = from_key.unwrap_or_else(|| crate::pathutil::to_key(&self.root, from));
        let to_key = to_key.unwrap_or_else(|| crate::pathutil::to_key(&self.root, to));
        self.unplannable(format!("it renamed the directory {from_key} to {to_key}"));
    }

    pub(crate) fn nonempty_directory_removal(&self, path: &Path) {
        if let Some(key) = self.proof_key(path) {
            self.unplannable(format!("it removed the non-empty directory {key}"));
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
            .is_some_and(|first| {
                if let Seen::Dir(stat) = current {
                    let post = identity::Post::Dir {
                        stat: *stat,
                        names: None,
                    };
                    if matches!(
                        identity::skip(&trace.footprint, Some(first), path, true, &post),
                        Some(identity::Skip::OwnEntries)
                    ) {
                        return false;
                    }
                }
                &first.seen != current
            });
        if changed {
            let reason = format!("overlay input changed before write: {}", path.display());
            if !trace.unsound.contains(&reason) {
                trace.unsound.push(reason);
            }
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn needs_listing_verification(&self, path: &Path, current: &Seen) -> bool {
        listing_needs_verification(&self.trace.lock().unwrap(), path, current)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn verify_listing_before_change(
        &self,
        path: &Path,
        current: &Seen,
        names: &[std::ffi::OsString],
    ) {
        let mut trace = self.trace.lock().unwrap();
        if !listing_needs_verification(&trace, path, current) {
            return;
        }
        let expected = trace.listings[path].names.as_ref().unwrap();
        let changed = expected.len() != names.len()
            || names
                .iter()
                .any(|name| !expected.contains(name.as_encoded_bytes()));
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

#[cfg(any(windows, test))]
fn listing_needs_verification(trace: &Trace, path: &Path, current: &Seen) -> bool {
    let Seen::Dir(stat) = current else {
        return false;
    };
    if trace.written.contains(path)
        || !trace
            .listings
            .get(path)
            .is_some_and(|listing| listing.names.is_some())
    {
        return false;
    }
    let Some(first) = trace.seen.as_ref().and_then(|seen| seen.get(path)) else {
        return false;
    };
    let post = identity::Post::Dir {
        stat: *stat,
        names: None,
    };
    !matches!(
        identity::skip(&trace.footprint, Some(first), path, true, &post),
        Some(identity::Skip::OwnEntries)
    )
}

fn is_environment_command(name: &std::ffi::OsStr) -> bool {
    #[cfg(windows)]
    {
        name.to_str().is_some_and(|name| {
            ["env", "printenv", "env.exe", "printenv.exe"]
                .iter()
                .any(|candidate| name.eq_ignore_ascii_case(candidate))
        })
    }
    #[cfg(not(windows))]
    {
        name == "env" || name == "printenv"
    }
}

#[cfg(all(test, any(unix, windows)))]
#[path = "recorder_tests.rs"]
mod recorder_tests;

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
    fn missing_first_protected_prior_vetoes_a_later_absence() {
        let recorder = Recorder::new(PathBuf::from("/checkout"));
        let path = Path::new("/checkout/fixture.key");
        recorder.change(path, None, Some((1, 2)), None, false);
        recorder.change(path, Some("a".into()), None, None, false);
        let trace = recorder.finish();
        assert!(trace
            .unsound
            .iter()
            .any(|message| message.contains("protected file") && !message.contains("fixture.key")));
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
            mode: 0o755,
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

    #[test]
    fn prior_hash_budget_vetoes_without_allocating_the_input() {
        let recorder = Recorder::new(PathBuf::from("/checkout"));
        assert!(recorder.reserve_prior(identity::READ_HASH_BUDGET));
        assert!(!recorder.reserve_prior(1));
        assert!(recorder
            .finish()
            .unsound
            .iter()
            .any(|reason| reason.contains("hashing limit")));
    }
}

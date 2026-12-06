//! Add hook observations to a trace without weakening the tracer's proof boundary.

use super::events::{Collected, FileEvent, FilePath};
use crate::ignore::Ignore;
use crate::pathutil::{to_key, Physical};
use crate::trace::Trace;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Compose a completed collection. The caller verifies the install manifest after
/// the launch and supplies its result; no file event becomes an input directly.
pub(crate) fn apply(
    trace: &mut Trace,
    collection: Collected,
    ignore: &Ignore,
    root: &Path,
    real_root: &Path,
    install: Option<&Path>,
    install_intact: bool,
) {
    let Collected {
        evidence,
        files,
        problems,
    } = collection;
    trace.unsound.extend(problems.into_iter().map(reason));
    trace.reads_full_environment |= evidence.enumerated.is_some();

    let mut physical = Physical::new(root, real_root);
    let traced: HashSet<PathBuf> = trace
        .touched
        .keys()
        .chain(trace.written.iter())
        .chain(trace.listings.keys())
        .filter_map(|path| physical.locate(path).map(|loc| loc.path))
        .collect();
    let created: Vec<PathBuf> = trace
        .created_dirs
        .iter()
        .filter_map(|path| physical.locate(path).map(|loc| loc.path))
        .collect();
    #[cfg(unix)]
    let inodes: HashSet<(PathBuf, u64, u64)> = trace
        .touched
        .keys()
        .filter_map(|path| inode(path))
        .collect();

    for event in files {
        let FileEvent {
            runtime,
            op,
            path,
            ok,
        } = event;
        let path = match path {
            FilePath::Utf8(path) => path,
            FilePath::Raw(hex) => {
                trace.unsound.push(reason(format!(
                    "the {runtime} hook saw {op} a non-UTF-8 path ({hex})"
                )));
                continue;
            }
        };
        let physical_path = physical.locate(&path).map(|loc| loc.path);
        // Exemptions apply to the final referent, never to its spelling. A
        // missing leaf can be located only when its parent resolves and the
        // leaf is not itself a dangling symlink.
        let resolved = std::fs::canonicalize(&path).ok().or_else(|| {
            if std::fs::symlink_metadata(&path).is_ok() {
                return None;
            }
            let parent = std::fs::canonicalize(path.parent()?).ok()?;
            Some(parent.join(path.file_name()?))
        });
        if resolved.as_ref().is_some_and(|path| {
            ignore.is_ignored(&to_key(root, path))
                || ignore.is_ignored(&to_key(real_root, path))
                || ["/proc", "/sys", "/dev"]
                    .iter()
                    .any(|dir| path.starts_with(dir))
        }) {
            continue;
        }
        let outside = resolved
            .as_ref()
            .is_some_and(|path| !path.starts_with(root) && !path.starts_with(real_root));
        if !ok && outside {
            continue;
        }
        if trace.touched.contains_key(&path)
            || trace.written.contains(&path)
            || trace.listings.contains_key(&path)
            || trace.created_dirs.iter().any(|dir| path.starts_with(dir))
            || physical_path.as_ref().is_some_and(|path| {
                traced.contains(path) || created.iter().any(|dir| path.starts_with(dir))
            })
        {
            continue;
        }
        #[cfg(unix)]
        if inode(&path).is_some_and(|identity| inodes.contains(&identity)) {
            continue;
        }
        trace.unsound.push(reason(format!(
            "the {runtime} hook saw {op} {}, which the tracer did not see",
            path.display()
        )));
    }

    let install_written = install.is_some_and(|install| {
        let real_install = physical.locate(install).map(|loc| loc.path);
        trace
            .written
            .iter()
            .chain(trace.created_dirs.iter())
            .chain(trace.file_command_writes.iter())
            .chain(trace.footprint.entries.iter())
            .any(|path| {
                path.starts_with(install)
                    || real_install.as_ref().is_some_and(|install| {
                        physical
                            .locate(path)
                            .is_some_and(|loc| loc.path.starts_with(install))
                    })
                    || (trace.file_command_writes.contains(path)
                        && trace.touched.contains_key(path)
                        && real_install.as_ref().is_some_and(|install| {
                            std::fs::canonicalize(path)
                                .is_ok_and(|target| target.starts_with(install))
                        }))
            })
    });
    if !install_intact || install_written {
        trace
            .unsound
            .push(reason("a command changed stoop's runtime hooks"));
    }
    if evidence.hellos.is_empty() && trace.shim.is_none() {
        return;
    }

    let existing = trace.shim.get_or_insert_with(Default::default);
    for (name, why) in evidence.env {
        existing.env.entry(name).or_insert(why);
    }
    if existing.enumerated.is_none() {
        existing.enumerated = evidence.enumerated;
    }
    for (id, count) in evidence.hellos {
        let previous = existing.hellos.entry(id).or_insert(0);
        *previous = previous.saturating_add(count);
    }
    existing.file_events = existing.file_events.saturating_add(evidence.file_events);
    existing.capped |= evidence.capped;
}

fn reason(text: impl AsRef<str>) -> String {
    format!("runtime hook evidence: {}", text.as_ref())
}

#[cfg(unix)]
fn inode(path: &Path) -> Option<(PathBuf, u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let parent = std::fs::canonicalize(path.parent()?).ok()?;
    let metadata = std::fs::metadata(path).ok()?;
    Some((parent, metadata.dev(), metadata.ino()))
}

#[cfg(test)]
#[path = "compose_tests.rs"]
mod tests;

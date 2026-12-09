//! Add hook observations to a trace without weakening the tracer's proof boundary.

use super::events::{Collected, FileEvent, FilePath};
use crate::ignore::Ignore;
use crate::pathutil::{to_key, Physical};
use crate::trace::Trace;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Capture the identities before launch, so a write through a hard link remains
/// visible even if its name disappears before collection.
pub(crate) fn install_inodes(install: &Path) -> Result<HashSet<(u64, u64)>, String> {
    #[cfg(unix)]
    let mut inodes = HashSet::new();
    #[cfg(not(unix))]
    let inodes = HashSet::new();
    let mut pending = vec![install.to_path_buf()];
    while let Some(path) = pending.pop() {
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
        if metadata.file_type().is_symlink() {
            return Err("runtime hook install contains a symlink".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            inodes.insert((metadata.dev(), metadata.ino()));
        }
        if metadata.is_dir() {
            for entry in std::fs::read_dir(path).map_err(|error| error.to_string())? {
                pending.push(entry.map_err(|error| error.to_string())?.path());
            }
        } else if !metadata.is_file() {
            return Err("runtime hook install contains a special file".into());
        }
    }
    Ok(inodes)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Unleased {
    Failed,
    Unidentified,
    Filesystem(String),
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Leases {
    Trusted,
    Broken,
    Unproven(Unleased),
}

pub(crate) struct InstallCheck<'a> {
    pub path: Option<&'a Path>,
    pub intact: bool,
    pub inodes: Option<&'a HashSet<(u64, u64)>>,
    pub leases: Leases,
}

#[cfg(test)]
pub(crate) fn apply(
    trace: &mut Trace,
    collection: Collected,
    ignore: &Ignore,
    root: &Path,
    real_root: &Path,
    install: Option<&Path>,
    install_intact: bool,
) {
    let inodes = install.and_then(|path| install_inodes(path).ok());
    apply_pinned(
        trace,
        collection,
        ignore,
        root,
        real_root,
        InstallCheck {
            path: install,
            intact: install_intact,
            inodes: inodes.as_ref(),
            leases: Leases::Unproven(Unleased::Failed),
        },
        None,
    );
}

/// Compose completed observations against install identities captured before launch.
pub(crate) fn apply_pinned(
    trace: &mut Trace,
    collection: Collected,
    ignore: &Ignore,
    root: &Path,
    real_root: &Path,
    install: InstallCheck<'_>,
    verified_scratch: Option<&Path>,
) {
    let InstallCheck {
        path: install,
        intact: install_intact,
        inodes: install_inodes,
        leases,
    } = install;
    let Collected {
        evidence,
        files,
        problems,
    } = collection;
    trace.unsound.extend(problems.into_iter().map(reason));
    trace.shim_verified_root = verified_scratch.map(Path::to_path_buf);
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
                #[cfg(unix)]
                if trace.overlay_view.is_some() {
                    use std::os::unix::ffi::OsStringExt;
                    if let Some(bytes) = super::events::decode_hex(&hex) {
                        let raw = PathBuf::from(std::ffi::OsString::from_vec(bytes));
                        let resolved = std::fs::canonicalize(&raw).ok().or_else(|| {
                            let parent = std::fs::canonicalize(raw.parent()?).ok()?;
                            Some(parent.join(raw.file_name()?))
                        });
                        if resolved.as_ref().is_some_and(|path| {
                            !trace
                                .overlay_roots
                                .iter()
                                .any(|root| path.starts_with(root))
                        }) {
                            continue;
                        }
                    }
                }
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
        // The overlay only observes its exports. Runtime events elsewhere are
        // outside its contract and must not be promoted into proof evidence.
        if trace.overlay_view.is_some()
            && resolved
                .as_ref()
                .or(physical_path.as_ref())
                .is_some_and(|path| {
                    !trace
                        .overlay_roots
                        .iter()
                        .any(|root| path.starts_with(root))
                })
        {
            continue;
        }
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
    #[cfg(all(unix, not(target_os = "linux")))]
    let uncertain_written = install.is_some()
        && trace.file_command_writes.iter().any(|path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(path).map_or(true, |metadata| {
                install_inodes
                    .is_none_or(|inodes| inodes.contains(&(metadata.dev(), metadata.ino())))
            })
        });
    #[cfg(not(all(unix, not(target_os = "linux"))))]
    let uncertain_written = false;
    let inode_written = install.is_some()
        && (install_inodes.is_none_or(|inodes| !inodes.is_disjoint(&trace.footprint.inodes))
            || trace.footprint.unknown
            || uncertain_written);
    match &leases {
        Leases::Broken if install.is_some() => trace.unsound.push(reason(
            "a runtime hook file was opened for writing during the run",
        )),
        Leases::Unproven(problem) if install.is_some() && trace.footprint.received_descriptors => {
            let message = match problem {
                Unleased::Failed => "a command may have received file descriptors while stoop could not lease its runtime hook files".to_owned(),
                Unleased::Unidentified => "a command may have received file descriptors while stoop could not identify the filesystem holding its runtime hook files".to_owned(),
                Unleased::Filesystem(kind) => format!("a command may have received file descriptors while stoop's runtime hook files were on {kind}, and stoop trusts read leases only on ext4"),
            };
            trace.unsound.push(reason(message));
        }
        _ => {}
    }
    if !install_intact || install_written || inode_written {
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

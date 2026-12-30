//! What a command read, as comparable fingerprints.
//!
//! An input is a path plus an id describing its state:
//! - `f:<hash>`  regular file with no execute bit (hash of every byte)
//! - `x:<hash>`  regular file with an execute bit set (the same hash; the bit is part of the identity)
//! - `fp`/`xp`   nonempty regular file matching the current Git index, without/with execute permission
//! - `a`         absent, including paths projected to absence by Git
//! - `n`         witnessed missing protected input, compared against disk, not Git
//! - `pf:`/`px:` protected regular input, optionally keyed with the proof salt
//! - `d`         directory that was looked at, not listed
//! - `pd:<mode>` protected-named directory looked at, not listed: its type and permission bits, four octal digits
//! - `dl:<hash>` directory whose entries were listed
//! - `l:<text>`  symbolic link (its target is recorded as a separate input)

use crate::pathutil::from_key;
use crate::trace::identity::{self, Post};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct Input {
    pub path: String,
    pub id: String,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oid_basis: Option<crate::oid_attrs::OidBasis>,
}
pub(crate) fn protected_id(id: &str) -> bool {
    id == "n"
        || id
            .strip_prefix("pf:")
            .or_else(|| id.strip_prefix("px:"))
            .is_some_and(|digest| {
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
}

/// Use a separate namespace so older readers cannot mistake a failed lookup
/// for Git absence. A keyed proof never includes the unkeyed Git blob id.
pub(crate) fn protected_identity(path: &str, raw: &str) -> Option<String> {
    if raw == "a" {
        return Some("n".to_owned());
    }
    let (kind, hash) = raw.split_once(':')?;
    if !matches!(kind, "f" | "x") {
        return None;
    }
    let digest = protected_digest(path, hash);
    Some(format!("p{kind}:{digest}"))
}

pub(crate) fn protected_digest<'a>(path: &str, hash: &'a str) -> std::borrow::Cow<'a, str> {
    let Some(salt) = crate::run::env_salt() else {
        return hash.into();
    };
    let key = blake3::derive_key("stoop protected input v1", &salt);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(path.as_bytes())
        .update(&[0])
        .update(hash.as_bytes());
    h.finalize().to_hex().to_string().into()
}

pub(crate) fn presence_id(exec: bool) -> &'static str {
    if exec {
        "xp"
    } else {
        "fp"
    }
}

pub(crate) fn is_presence(id: &str) -> bool {
    matches!(id, "fp" | "xp")
}

/// The permission bits a `pd:<mode>` id binds. Its one spelling is `pd:` and the four octal digits of
/// `st_mode & 0o7777`, with leading zeros. A bare `pd`, a shorter or longer number and any other digit
/// are not this kind, so a recording cannot carry a spelling that the comparison reads another way.
pub(crate) fn protected_dir_mode(id: &str) -> Option<u32> {
    let digits = id.strip_prefix("pd:")?;
    if digits.len() != 4 || !digits.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
        return None;
    }
    u32::from_str_radix(digits, 8).ok()
}

/// The `pd:<mode>` id of a directory with these permission bits. The file type bits are dropped.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn protected_dir_id(mode: u32) -> String {
    format!("pd:{:04o}", mode & 0o7777)
}

/// Whether a path component names the Git directory in any ASCII case, which a case-insensitive volume
/// resolves to it.
fn names_git(part: &str) -> bool {
    part.eq_ignore_ascii_case(".git") || crate::pathutil::is_git_name(std::ffi::OsStr::new(part))
}

/// Whether a directory with this name may be witnessed by its name and permission bits alone, as
/// `pd:<mode>`. Its name matches a rule for protected files, and no rule that names a directory does
/// (`.aws`, `.ssh`, `.gnupg`, `.docker/config.json`), because what lies beneath those is the secret
/// itself. No component may name the Git directory, under any case.
///
/// `pd:<mode>` is a kind of its own and is not `d`. A client that does not know it refuses the pass,
/// where it would compare a plain `d` without looking for a link above the directory.
pub(crate) fn protected_dir_allowed(path: &str) -> bool {
    crate::capture_guard::protected_input(path)
        && crate::capture_guard::path_category(path, true).is_none()
        && !path.split('/').any(names_git)
}

/// Whether the protection of `path` agrees with the kind of `id`: a protected name holds a protected
/// id and any other name an ordinary one. `pd:<mode>` is the one exception, for a directory
/// `protected_dir_allowed` accepts, and only where the walk that compares it exists. A plain `d` or
/// `dl:` on a protected name still disagrees.
pub(crate) fn protection_matches(path: &str, id: &str) -> bool {
    if protected_dir_mode(id).is_some() {
        return cfg!(unix) && protected_dir_allowed(path);
    }
    crate::capture_guard::protected_input(path) == protected_id(id)
}

/// The names of a root-relative path when every one is plain: not empty, not `.` or `..`, no NUL, and
/// never the Git directory.
#[cfg(unix)]
fn plain_components(rel: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = rel.split('/').collect();
    parts
        .iter()
        .all(|part| !matches!(*part, "" | "." | "..") && !part.contains('\0') && !names_git(part))
        .then_some(parts)
}

/// What the walk down a root-relative directory path found.
#[cfg(unix)]
enum DirChain {
    /// Every level, the leaf included, is a real directory. The leaf's own descriptor says which.
    Real(DirIdentity),
    /// A level does not exist, or a plain file stands where a directory should.
    Missing,
    /// A link at any level, a level that cannot be opened, or a path that is not made of plain names.
    Other,
}

/// The leaf directory as its pinned descriptor reports it.
#[cfg(unix)]
struct DirIdentity {
    dev: u64,
    ino: u64,
    /// Permission bits: `st_mode & 0o7777`.
    mode: u32,
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn dir_identity(stat: &libc::stat) -> DirIdentity {
    DirIdentity {
        dev: stat.st_dev as u64,
        ino: stat.st_ino as u64,
        mode: (stat.st_mode as u32) & 0o7777,
    }
}

/// A refused open of one level, told apart by what the name is in `parent`. Opening a link with both
/// `O_DIRECTORY` and `O_NOFOLLOW` fails with `ENOTDIR` on Linux and `ELOOP` on macOS, so the error alone
/// cannot separate a link, which vouches for nothing, from a plain file standing where a directory
/// should.
#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn classify_refused_open(
    parent: std::os::fd::RawFd,
    name: &std::ffi::CStr,
    error: io::Error,
) -> DirChain {
    match error.raw_os_error() {
        Some(libc::ENOENT) => DirChain::Missing,
        Some(libc::ENOTDIR | libc::ELOOP) => {
            // SAFETY: a zeroed `stat` is a valid output buffer.
            let mut stat: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `parent` is an open directory descriptor, `name` is NUL-terminated and `stat`
            // is writable.
            let found = unsafe {
                libc::fstatat(parent, name.as_ptr(), &mut stat, libc::AT_SYMLINK_NOFOLLOW)
            };
            if found != 0 {
                return if io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                    DirChain::Missing
                } else {
                    DirChain::Other
                };
            }
            match (stat.st_mode as u32) & (libc::S_IFMT as u32) {
                kind if kind == libc::S_IFLNK as u32 || kind == libc::S_IFDIR as u32 => {
                    DirChain::Other
                }
                _ => DirChain::Missing,
            }
        }
        _ => DirChain::Other,
    }
}

/// What a test runs after each level of a walk is open: it is given the depth of that level.
#[cfg(all(unix, test))]
type LevelHook = Box<dyn FnMut(usize)>;

#[cfg(all(unix, test))]
thread_local! {
    static AFTER_LEVEL: std::cell::RefCell<Option<LevelHook>> =
        const { std::cell::RefCell::new(None) };
}

/// Runs after each level of a walk is open, so a test can change the tree between two levels.
#[cfg(all(unix, test))]
fn after_level(depth: usize) {
    AFTER_LEVEL.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(depth);
        }
    });
}

#[cfg(all(unix, not(test)))]
fn after_level(_depth: usize) {}

/// Walks `rel` below `root` one level at a time, each level opened relative to the descriptor of the
/// level above it and never through a link (`O_NOFOLLOW`). The walk stays inside the directories it
/// opened: a name swapped for a link after its directory was opened is never looked up again, so the
/// answer never comes from a path that no real chain of directories contained. The leaf is described by
/// its own descriptor. Nothing is listed or read.
#[cfg(unix)]
fn walk_dirs(root: &Path, rel: &str) -> DirChain {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let Some(parts) = plain_components(rel) else {
        return DirChain::Other;
    };
    let Ok(start) = CString::new(root.as_os_str().as_bytes()) else {
        return DirChain::Other;
    };
    // The checkout root is the folder the user named and may be reached through links. Nothing below
    // it is.
    // SAFETY: `start` is NUL-terminated, and a failed call opens nothing.
    let fd = unsafe {
        libc::open(
            start.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return DirChain::Other;
    }
    // SAFETY: `fd` was just opened and nothing else owns it.
    let mut dir = unsafe { OwnedFd::from_raw_fd(fd) };
    for (depth, part) in parts.into_iter().enumerate() {
        let Ok(name) = CString::new(part) else {
            return DirChain::Other;
        };
        // SAFETY: `dir` is an open directory descriptor and `name` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return classify_refused_open(dir.as_raw_fd(), &name, io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and nothing else owns it. The level above closes here.
        dir = unsafe { OwnedFd::from_raw_fd(fd) };
        after_level(depth);
    }
    // SAFETY: a zeroed `stat` is a valid output buffer.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` is an open descriptor and `stat` is writable.
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut stat) } != 0 {
        return DirChain::Other;
    }
    DirChain::Real(dir_identity(&stat))
}

/// The identity a `pd:<mode>` input has now, from the names on disk and the leaf's own descriptor. It
/// is `pd:<mode>` with the permission bits the directory has now while every level is a real
/// directory, and `n` once a level is missing. Any other state has no identity: a name the guard does
/// not allow, a link at any level, a level that cannot be opened, or no walk on this platform.
#[cfg(unix)]
pub(crate) fn protected_dir_now(root: &Path, rel: &str) -> Option<String> {
    if !protected_dir_allowed(rel) {
        return None;
    }
    match walk_dirs(root, rel) {
        DirChain::Real(leaf) => Some(protected_dir_id(leaf.mode)),
        DirChain::Missing => Some("n".to_owned()),
        DirChain::Other => None,
    }
}

#[cfg(not(unix))]
pub(crate) fn protected_dir_now(_root: &Path, _rel: &str) -> Option<String> {
    None
}

/// The `pd:<mode>` id to record for the directory `rel` that a run looked at and never listed, or
/// `None`, which leaves the input as it was and refused. `first` is what the run's own first look at
/// the path found. It is witnessed only when the directory on disk now, reached through real
/// directories alone and described by its own descriptor, is the directory that look found (same
/// device, inode and permission bits), so the bits recorded are the bits the run saw.
#[cfg(unix)]
pub(crate) fn witness_protected_dir(
    root: &Path,
    rel: &str,
    first: &identity::Seen,
) -> Option<String> {
    let identity::Seen::Dir(first) = first else {
        return None;
    };
    if !protected_dir_allowed(rel) {
        return None;
    }
    let DirChain::Real(leaf) = walk_dirs(root, rel) else {
        return None;
    };
    (leaf.dev == first.dev && leaf.ino == first.ino && leaf.mode == first.mode)
        .then(|| protected_dir_id(leaf.mode))
}

#[cfg(not(unix))]
pub(crate) fn witness_protected_dir(
    _root: &Path,
    _rel: &str,
    _first: &identity::Seen,
) -> Option<String> {
    None
}

pub(crate) fn known_id(id: &str) -> bool {
    matches!(id, "a" | "d" | "u")
        || (cfg!(unix) && protected_dir_mode(id).is_some())
        || is_presence(id)
        || protected_id(id)
        || ["f:", "x:", "dl:", "l:"]
            .iter()
            .any(|prefix| id.starts_with(prefix))
}

/// Identity of a regular file: a hash of its bytes, and whether any execute bit is set.
/// The bit is part of the identity, so `chmod +x` changes the id of a file a run read.
pub fn file_id(exec: bool, hex: &str) -> String {
    format!("{}:{hex}", if exec { "x" } else { "f" })
}

#[derive(Debug)]
pub struct Mismatch {
    pub path: String,
    pub why: &'static str,
}

/// Current id for `path`, or `None` when the path is not worth recording
/// (outside the root and absent, or a device, socket or pipe).
pub fn identify(path: &Path, inside: bool, listed: bool) -> Option<String> {
    identify_recorded(path, inside, listed, false).map(|(id, _)| id)
}

/// Record a Git blob id only for regular files inside a Git worktree.
pub fn identify_recorded(
    path: &Path,
    inside: bool,
    listed: bool,
    oids: bool,
) -> Option<(String, Option<String>)> {
    identify_post(path, inside, listed, oids, false).0
}

/// Return the unchanged proof id and the identity taken after hashing the opened file.
pub fn identify_post(
    path: &Path,
    inside: bool,
    listed: bool,
    oids: bool,
    need_names: bool,
) -> (Option<(String, Option<String>)>, Post) {
    let metadata = match crate::overlay::portable::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => {
            let (id, post) = match error.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => ("a", Post::Absent),
                _ => ("u", Post::Unreadable),
            };
            return (inside.then(|| (id.to_owned(), None)), post);
        }
    };
    if metadata.file_type().is_symlink() {
        return match fs::read_link(path) {
            Ok(target) => (
                Some((format!("l:{}", target.to_string_lossy()), None)),
                Post::Symlink(identity::link_stat(&metadata, target.into_os_string())),
            ),
            Err(_) => (None, Post::Unreadable),
        };
    }
    if metadata.is_dir() {
        let id = if listed {
            let Some(hash) = list_hash(path) else {
                return (None, Post::Unreadable);
            };
            format!("dl:{hash}")
        } else {
            "d".to_owned()
        };
        let names = need_names
            .then(|| identity::read_names_capped(path, identity::MAX_LISTED_NAMES))
            .flatten();
        return (
            Some((id, None)),
            Post::Dir {
                stat: identity::dir_stat(&metadata),
                names,
            },
        );
    }
    if !metadata.is_file() {
        return (None, Post::Special);
    }
    match hash_observed(path, inside && oids) {
        Ok((hash, oid, after)) => {
            let id = file_id(executable(&metadata), &hash);
            (
                Some((id, oid)),
                Post::File {
                    stat: identity::file_stat(&after),
                    hash,
                },
            )
        }
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            let post = match fs::symlink_metadata(path) {
                Ok(current) if current.is_file() => Post::FileStat(identity::file_stat(&current)),
                _ => Post::Unreadable,
            };
            (inside.then(|| ("u".to_owned(), None)), post)
        }
        Err(_) => (inside.then(|| ("u".to_owned(), None)), Post::Unreadable),
    }
}

/// Whether any execute bit is set. Windows files have none, so their ids are always `f:`.
fn executable(metadata: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        metadata.mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        let _ = metadata;
        false
    }
}

#[cfg(test)]
pub fn records_oids(root: &Path) -> bool {
    crate::oid_attrs::snapshot(root).is_some()
}

pub(crate) fn list_hash(dir: &Path) -> Option<String> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for e in fs::read_dir(dir).ok()? {
        names.push(e.ok()?.file_name().as_encoded_bytes().to_vec());
    }
    Some(list_hash_of_names(&mut names))
}

/// Hash the same encoded entry names as `list_hash`, irrespective of their source.
pub(crate) fn list_hash_of_names(names: &mut [Vec<u8>]) -> String {
    names.sort();
    let mut h = blake3::Hasher::new();
    for n in names {
        h.update(&(n.len() as u64).to_le_bytes());
        h.update(n);
    }
    h.finalize().to_hex().to_string()
}

/// Whether a listed directory's identity is its tracked names: it lies inside this checkout's own Git
/// repository (`root` holds a `.git`, and no nested repository sits between the directory and `root`).
/// Every other listed directory keeps every name on disk.
pub(crate) fn tracked_listing_applies(root: &Path, dir: &Path) -> bool {
    dir.strip_prefix(root).is_ok()
        && root.join(".git").exists()
        && dir
            .ancestors()
            .take_while(|ancestor| *ancestor != root)
            .all(|ancestor| !ancestor.join(".git").exists())
}

/// A stage-zero regular file. Keep the SHA-1 hex inline instead of allocating
/// a second path and digest string for every tracked entry.
pub(crate) struct IndexFile {
    oid: [u8; 40],
    exec: bool,
}

impl IndexFile {
    fn parse(header: &[u8]) -> Option<Self> {
        let mut fields = header.split(|b| *b == b' ');
        let exec = match fields.next()? {
            b"100644" => false,
            b"100755" => true,
            _ => return None,
        };
        let oid = fields.next()?.try_into().ok()?;
        (fields.next()? == b"0" && fields.next().is_none()).then_some(Self { oid, exec })
    }

    pub(crate) fn matches(&self, id: &str, oid: Option<&str>) -> bool {
        let prefix = if self.exec { "x:" } else { "f:" };
        id.starts_with(prefix)
            && oid.and_then(|s| s.strip_prefix("sha1:")).map(str::as_bytes)
                == Some(self.oid.as_slice())
    }
}

/// The project's files as Git lists them now: tracked, plus untracked files it does not ignore,
/// because an agent can change either. "Tracked" below means in this list. A listed directory is
/// identified by these names (see `listing_id`), and every decision whether a path counts comes
/// from this one reading.
pub(crate) struct TrackedNames {
    #[cfg(unix)]
    root: PathBuf,
    /// Each directory, with the names the index tracks directly under it.
    dirs: std::collections::BTreeMap<Vec<u8>, std::collections::BTreeSet<Vec<u8>>>,
    /// Every tracked path. A conflict, unsupported object format or non-file
    /// still counts as tracked, but cannot qualify for presence comparison.
    files: std::collections::BTreeMap<Vec<u8>, Option<IndexFile>>,
    /// Whether the volume folds names (APFS and NTFS by default). A tracked path can then be reached
    /// under another spelling, so an exact miss is decided by file identity.
    folds: bool,
    #[cfg(unix)]
    file_ids: std::sync::OnceLock<std::collections::HashSet<(u64, u64)>>,
    #[cfg(unix)]
    dir_ids: std::sync::OnceLock<std::collections::HashSet<(u64, u64)>>,
    #[cfg(not(unix))]
    lowered_files: std::sync::OnceLock<std::collections::HashSet<String>>,
    #[cfg(not(unix))]
    lowered_dirs: std::sync::OnceLock<std::collections::HashSet<String>>,
}

/// The largest `ls-files` listing one reading of the index may return.
const INDEX_LISTING_BYTES: usize = 512 << 20;

/// The device and inode of a path, without following a final link.
#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// A path from its bytes, as git records it.
#[cfg(unix)]
fn bytes_path(bytes: &[u8]) -> &Path {
    Path::new(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(bytes))
}

impl TrackedNames {
    /// Reads the index and the unignored untracked files once, through the bounded probe. An
    /// unreadable listing is an error, and the caller neither records nor reuses a decision made
    /// from it.
    pub(crate) fn read(root: &Path) -> Result<Self, String> {
        let list = |args: &[&str]| {
            crate::gitprobe::output_with_reason(root, args, &[], INDEX_LISTING_BYTES)
                .map_err(|reason| format!("cannot list the Git index: {reason}"))
        };
        let listing = list(&["ls-files", "--stage", "-z"])?;
        let untracked = list(&["ls-files", "--others", "--exclude-standard", "-z"])?;
        let mut dirs: std::collections::BTreeMap<Vec<u8>, std::collections::BTreeSet<Vec<u8>>> =
            std::collections::BTreeMap::new();
        let mut files = std::collections::BTreeMap::new();
        // Each index record is `<mode> <object> <stage>`, a tab, then the path. An untracked record
        // is a path alone, ending in `/` for a nested repository.
        let staged = listing.split(|byte| *byte == 0).filter_map(|record| {
            let tab = record.iter().position(|byte| *byte == b'\t')?;
            Some((&record[tab + 1..], Some(&record[..tab])))
        });
        let others = untracked
            .split(|byte| *byte == 0)
            .map(|path| path.strip_suffix(b"/").unwrap_or(path))
            .filter(|path| !path.is_empty())
            .map(|path| (path, None));
        for (path, header) in staged.chain(others) {
            files
                .entry(path.to_vec())
                .and_modify(|entry| *entry = None)
                .or_insert_with(|| header.and_then(IndexFile::parse));
            let mut parent: Vec<u8> = Vec::new();
            for component in path.split(|byte| *byte == b'/') {
                dirs.entry(parent.clone())
                    .or_default()
                    .insert(component.to_vec());
                if !parent.is_empty() {
                    parent.push(b'/');
                }
                parent.extend_from_slice(component);
            }
        }
        Ok(Self {
            #[cfg(unix)]
            root: root.to_path_buf(),
            dirs,
            files,
            // APFS and HFS+ compare names after Unicode normalisation, so a name absent under its exact
            // spelling can still be tracked. A macOS volume therefore always takes the identity check.
            // A portable recording answers names as a case-sensitive volume does.
            folds: !crate::overlay::portable::active()
                && (cfg!(target_os = "macos") || root.join(".GIT").symlink_metadata().is_ok()),
            #[cfg(unix)]
            file_ids: std::sync::OnceLock::new(),
            #[cfg(unix)]
            dir_ids: std::sync::OnceLock::new(),
            #[cfg(not(unix))]
            lowered_files: std::sync::OnceLock::new(),
            #[cfg(not(unix))]
            lowered_dirs: std::sync::OnceLock::new(),
        })
    }

    /// The index blob for an exact, unconflicted regular path.
    pub(crate) fn index_file(&self, rel: &str) -> Option<&IndexFile> {
        self.files.get(rel.as_bytes())?.as_ref()
    }

    /// The names directly under `rel` (empty for the root), in byte order.
    pub(crate) fn names(&self, rel: &str) -> impl Iterator<Item = &Vec<u8>> {
        self.dirs.get(rel.as_bytes()).into_iter().flatten()
    }

    /// Whether the index tracks the file at `rel`, which sits at `abs` on disk.
    pub(crate) fn tracks_file(&self, rel: &str, abs: &Path) -> bool {
        self.files.contains_key(rel.as_bytes()) || (self.folds && self.folded_file(rel, abs))
    }

    /// Whether the index tracks a file beneath the directory `rel`, which sits at `abs` on disk.
    pub(crate) fn tracks_dir(&self, rel: &str, abs: &Path) -> bool {
        self.dirs
            .get(rel.as_bytes())
            .is_some_and(|names| !names.is_empty())
            || (self.folds && self.folded_dir(rel, abs))
    }

    /// On a folding volume, a tracked file is the same file as a tracked name under another spelling.
    #[cfg(unix)]
    fn folded_file(&self, _rel: &str, abs: &Path) -> bool {
        let Some(id) = identity(abs) else {
            return false;
        };
        self.file_ids
            .get_or_init(|| {
                self.files
                    .keys()
                    .filter_map(|file| identity(&self.root.join(bytes_path(file))))
                    .collect()
            })
            .contains(&id)
    }

    /// On a folding volume, a tracked directory is the same directory as a tracked one's parent.
    #[cfg(unix)]
    fn folded_dir(&self, _rel: &str, abs: &Path) -> bool {
        let Some(id) = identity(abs) else {
            return false;
        };
        self.dir_ids
            .get_or_init(|| {
                self.dirs
                    .iter()
                    .filter(|(_, names)| !names.is_empty())
                    .filter_map(|(dir, _)| identity(&self.root.join(bytes_path(dir))))
                    .collect()
            })
            .contains(&id)
    }

    /// Without device and inode numbers, a folding volume is compared by lowercase names.
    #[cfg(not(unix))]
    fn folded_file(&self, rel: &str, _abs: &Path) -> bool {
        self.lowered_files
            .get_or_init(|| {
                self.files
                    .keys()
                    .map(|file| String::from_utf8_lossy(file).to_lowercase())
                    .collect()
            })
            .contains(&rel.to_lowercase())
    }

    #[cfg(not(unix))]
    fn folded_dir(&self, rel: &str, _abs: &Path) -> bool {
        self.lowered_dirs
            .get_or_init(|| {
                self.dirs
                    .iter()
                    .filter(|(_, names)| !names.is_empty())
                    .map(|(dir, _)| String::from_utf8_lossy(dir).to_lowercase())
                    .collect()
            })
            .contains(&rel.to_lowercase())
    }

    /// The `dl:` identity of a listed directory inside this checkout's repository.
    pub(crate) fn listing_id(
        &self,
        root: &Path,
        dir: &Path,
        ignore: &crate::ignore::Ignore,
    ) -> Result<String, String> {
        let rel = dir
            .strip_prefix(root)
            .map_err(|_| "a listed directory is outside the checkout".to_owned())?
            .to_str()
            .ok_or("a listed directory path is not valid UTF-8")?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut key = rel.as_bytes().to_vec();
        if !key.is_empty() {
            key.push(b'/');
        }
        let prefix_len = key.len();
        for name in self.names(&rel) {
            key.truncate(prefix_len);
            key.extend_from_slice(name);
            if ignore.is_ignored_bytes(&key) {
                continue;
            }
            #[cfg(unix)]
            let entry = dir.join(bytes_path(name));
            #[cfg(not(unix))]
            let entry = dir.join(
                std::str::from_utf8(name)
                    .map_err(|_| format!("a tracked name under {rel} cannot be represented"))?,
            );
            // A tracked name the working tree no longer holds is gone from the listing.
            if fs::symlink_metadata(entry).is_ok() {
                names.push(name.clone());
            }
        }
        Ok(format!("dl:{}", list_hash_of_names(&mut names)))
    }
}

/// A present path counts if Git knows it as either a file or a directory.
/// A checkout can replace one with the other without updating the index.
/// A name that is absent counts when its directory holds tracked
/// files, and is then compared with git (T3).
pub(crate) fn counts_as_tracked(names: &TrackedNames, rel: &str, abs: &Path, listed: bool) -> bool {
    match crate::overlay::portable::symlink_metadata(abs) {
        Ok(_) => tracks_path(names, rel, abs),
        Err(_) if listed => names.tracks_dir(rel, abs),
        Err(_) => {
            let parent = rel.rsplit_once('/').map_or("", |(parent, _)| parent);
            names.tracks_dir(parent, abs.parent().unwrap_or(abs))
        }
    }
}

/// Whether git tracks `rel`: as an indexed file, or as a directory with indexed names beneath it. The
/// same test applies to each prefix of a candidate when its marker is chosen (T7).
pub(crate) fn tracks_path(names: &TrackedNames, rel: &str, abs: &Path) -> bool {
    names.tracks_file(rel, abs) || names.tracks_dir(rel, abs)
}

/// Whether the tracked rule holds `rel` as absent from git: the rule applies at `rel`, and git tracks
/// neither the path nor anything beneath it. The prior of such a path binds no bytes (T8).
pub(crate) fn held_absent(names: &TrackedNames, root: &Path, rel: &str) -> bool {
    let abs = root.join(rel);
    tracked_listing_applies(root, &abs) && !tracks_path(names, rel, &abs)
}

/// The path a candidate the tracked rule drops is held under: its top-most prefix that git does not
/// track. Once the candidate is tracked, that prefix is too, so the proof's verdict changes (T7). A
/// candidate with no untracked prefix is its own marker.
pub(crate) fn untracked_marker(names: &TrackedNames, root: &Path, rel: &str) -> String {
    rel.match_indices('/')
        .map(|(end, _)| &rel[..end])
        .chain(std::iter::once(rel))
        .find(|prefix| !tracks_path(names, prefix, &root.join(prefix)))
        .unwrap_or(rel)
        .to_owned()
}

/// The identity an input recorded as absent has now. A name that exists but git does not track is
/// still absent for the proof (T1 and T3). A name git tracks is present. Outside the tracked rule
/// (T5) the identity is unchanged.
fn absent_adjust(
    root: &Path,
    rel: &str,
    now: Option<String>,
    index: &std::sync::OnceLock<Result<TrackedNames, String>>,
) -> Option<String> {
    let id = now.as_deref()?;
    if id == "a" {
        return now;
    }
    let path = from_key(root, rel);
    if !tracked_listing_applies(root, &path) {
        return now;
    }
    let Ok(names) = index.get_or_init(|| TrackedNames::read(root)).as_ref() else {
        return None;
    };
    if tracks_path(names, rel, &path) {
        now
    } else {
        Some("a".to_owned())
    }
}

/// Recheck a metadata-only tracked file against the current index, not a historic byte hash.
pub(crate) fn presence_now(
    root: &Path,
    rel: &str,
    path: &Path,
    names: &std::sync::OnceLock<Result<TrackedNames, String>>,
) -> Option<String> {
    if rel.is_empty()
        || crate::capture_guard::protected_input(rel)
        || Path::new(rel).components().any(|part| {
            !matches!(part, std::path::Component::Normal(_))
                || crate::pathutil::is_git_name(part.as_os_str())
        })
        || !tracked_listing_applies(root, path)
    {
        return None;
    }
    let mut prefix = root.to_path_buf();
    for component in Path::new(rel).components() {
        prefix.push(component);
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return if prefix == path {
                    identify(path, true, false)
                } else {
                    None
                };
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Some("a".into());
            }
            Err(_) => return None,
        }
    }
    let names = names
        .get_or_init(|| TrackedNames::read(root))
        .as_ref()
        .ok()?;
    let Some(index) = names.index_file(rel) else {
        return (!names.tracks_file(rel, path)).then(|| "a".into());
    };
    let (identified, post) = identify_post(path, true, false, true, false);
    let (id, oid) = identified?;
    if matches!(post, Post::File { stat, .. } if stat.size > 0)
        && index.matches(&id, oid.as_deref())
    {
        return Some(presence_id(index.exec).to_owned());
    }
    Some(id)
}

/// The identity a listed directory has now. A directory inside this checkout's own repository is
/// identified by the tracked names in `index`, which an operation reads at most once; any other
/// directory, and any path that is not a directory, by the identity `identify` reads.
fn listed_id_now(
    root: &Path,
    path: &Path,
    inside: bool,
    ignore: &crate::ignore::Ignore,
    index: &std::sync::OnceLock<Result<TrackedNames, String>>,
) -> Option<String> {
    if inside
        && tracked_listing_applies(root, path)
        && fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
    {
        let tracked = index.get_or_init(|| TrackedNames::read(root));
        return tracked.as_ref().ok()?.listing_id(root, path, ignore).ok();
    }
    identify(path, inside, true)
}

/// Every byte counts, whatever the file is: source, binary, archive, model weights.
#[cfg(any(test, target_os = "linux"))]
pub fn hash_file(path: &Path) -> io::Result<String> {
    let (mut f, _) = open_regular_file(path)?;
    let mut h = blake3::Hasher::new();
    h.update_reader(&mut f)?;
    Ok(h.finalize().to_hex().to_string())
}

// Do not block if a regular file is replaced with a FIFO between lstat and
// open, or follow a newly substituted symlink. Hash the opened regular file.
fn open_regular_file(path: &Path) -> io::Result<(fs::File, fs::Metadata)> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    // Open a reparse point itself rather than what it names.
    #[cfg(windows)]
    options.custom_flags(0x0020_0000);
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok((file, metadata))
}

fn digest_hex(prefix: &str, digest: ring::digest::Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(prefix.len() + digest.as_ref().len() * 2);
    text.push_str(prefix);
    for &byte in digest.as_ref() {
        text.push(HEX[(byte >> 4) as usize] as char);
        text.push(HEX[(byte & 15) as usize] as char);
    }
    text
}

fn blob_header(digest: &mut ring::digest::Context, mut len: u64) {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (len % 10) as u8;
        len /= 10;
        if len == 0 {
            break;
        }
    }
    digest.update(b"blob ");
    digest.update(&digits[start..]);
    digest.update(b"\0");
}

/// Return the Git object id of these bytes using the selected object format.
#[allow(dead_code)]
pub fn blob_oid(bytes: &[u8], sha256: bool) -> String {
    let algorithm = if sha256 {
        &ring::digest::SHA256
    } else {
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY
    };
    let mut digest = ring::digest::Context::new(algorithm);
    blob_header(&mut digest, bytes.len() as u64);
    digest.update(bytes);
    digest_hex("", digest.finish())
}

fn hash_reader_with_oid(mut reader: impl Read, len: u64) -> io::Result<(String, Option<String>)> {
    let mut blake = blake3::Hasher::new();
    let mut git = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    blob_header(&mut git, len);
    let mut buffer = [0u8; 64 * 1024];
    let mut read = 0u64;
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        read = read.saturating_add(n as u64);
        blake.update(&buffer[..n]);
        git.update(&buffer[..n]);
    }
    let oid = (read == len).then(|| digest_hex("sha1:", git.finish()));
    Ok((blake.finalize().to_hex().to_string(), oid))
}

#[cfg(any(test, target_os = "linux"))]
pub fn hash_file_with_oid(path: &Path) -> io::Result<(String, Option<String>)> {
    let (file, metadata) = open_regular_file(path)?;
    let len = metadata.len();
    hash_reader_with_oid(file, len)
}

/// Hash the ordinary prior stream while retaining the opened descriptor's identity and length.
#[cfg(target_os = "linux")]
pub fn hash_file_with_identity(
    path: &Path,
    oids: bool,
) -> io::Result<(String, Option<String>, Option<identity::BoundRead>)> {
    struct Counted<'a> {
        file: &'a mut fs::File,
        bytes: u64,
    }
    impl Read for Counted<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let n = self.file.read(buffer)?;
            self.bytes = self.bytes.saturating_add(n as u64);
            Ok(n)
        }
    }

    let (mut file, before) = open_regular_file(path)?;
    let mut counted = Counted {
        file: &mut file,
        bytes: 0,
    };
    let (hash, oid) = if oids {
        hash_reader_with_oid(&mut counted, before.len())?
    } else {
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut counted)?;
        (hash.finalize().to_hex().to_string(), None)
    };
    let bytes = counted.bytes;
    let bound = file
        .metadata()
        .ok()
        .filter(|m| m.is_file())
        .map(|after| identity::BoundRead {
            before: identity::file_stat(&before),
            after: identity::file_stat(&after),
            bytes,
        });
    Ok((hash, oid, bound))
}

/// Check each named component without following symlinks.
#[cfg(target_os = "linux")]
pub(crate) fn route_is_symlink_free(path: &Path) -> bool {
    if !path.is_absolute() || path.starts_with("/proc") {
        return false;
    }
    let mut prefix = PathBuf::new();
    for component in path.components() {
        if component == std::path::Component::ParentDir {
            prefix.pop();
        } else {
            prefix.push(component.as_os_str());
        }
        if prefix.starts_with("/proc") {
            return false;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(metadata) if metadata.file_type().is_symlink() => return false,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => return false,
        }
    }
    true
}

fn hash_observed(path: &Path, oids: bool) -> io::Result<(String, Option<String>, fs::Metadata)> {
    let (mut file, before) = open_regular_file(path)?;
    let (hash, oid) = if oids {
        hash_reader_with_oid(&mut file, before.len())?
    } else {
        let mut blake = blake3::Hasher::new();
        blake.update_reader(&mut file)?;
        (blake.finalize().to_hex().to_string(), None)
    };
    after_hash();
    Ok((hash, oid, file.metadata()?))
}

#[cfg(test)]
thread_local! {
    static AFTER_HASH: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_hash() {
    if let Some(hook) = AFTER_HASH.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

#[cfg(not(test))]
fn after_hash() {}

/// Run `f` over `items` on all cores, preserving order.
pub fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let n = items.len();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(16);
    if n < 256 || threads == 1 {
        return items.iter().map(&f).collect();
    }
    let next = AtomicUsize::new(0);
    let mut out: Vec<Option<R>> = (0..n).map(|_| None).collect();
    let slots = std::sync::Mutex::new(&mut out);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut local: Vec<(usize, R)> = Vec::new();
                loop {
                    let start = next.fetch_add(64, Ordering::Relaxed);
                    if start >= n {
                        break;
                    }
                    let end = (start + 64).min(n);
                    for (i, item) in items.iter().enumerate().take(end).skip(start) {
                        local.push((i, f(item)));
                    }
                }
                let mut g = slots.lock().unwrap();
                for (i, r) in local {
                    g[i] = Some(r);
                }
            });
        }
    });
    out.into_iter().map(|o| o.unwrap()).collect()
}

/// Compare recorded inputs under the default ignore rules. Production code passes a proof's own rules
/// to `verify_with`.
#[cfg(test)]
pub fn verify(root: &Path, inputs: &[Input], all: bool) -> Vec<Mismatch> {
    verify_with(
        root,
        inputs,
        all,
        &crate::ignore::Ignore::new(&[], None, &[]),
    )
}

/// Compare recorded inputs with the tree as it is now.
/// With `all == false` the scan stops at the first difference.
pub fn verify_with(
    root: &Path,
    inputs: &[Input],
    all: bool,
    ignore: &crate::ignore::Ignore,
) -> Vec<Mismatch> {
    let names = std::sync::OnceLock::new();
    let stop = AtomicBool::new(false);
    let results = par_map(inputs, |inp| {
        if !all && stop.load(Ordering::Relaxed) {
            return None;
        }
        if !known_id(&inp.id) {
            stop.store(true, Ordering::Relaxed);
            return Some(Mismatch {
                path: mismatch_path(inp),
                why: "changed",
            });
        }
        let now = current_id(root, inp, ignore, &names);
        let diff = mismatch(inp, now.as_deref());
        if diff.is_some() {
            stop.store(true, Ordering::Relaxed);
        }
        diff
    });
    results.into_iter().flatten().collect()
}

/// The Git index snapshot shared by path lists between downloads.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Observations {
    names: std::sync::OnceLock<Result<TrackedNames, String>>,
    /// Entry ids already read, by ignore rules and then entry, when the disk cannot
    /// change while this is held.
    seen: Option<std::collections::HashMap<String, std::collections::HashMap<EntryKey, EntryIds>>>,
}

/// A path list entry's path and its `listed` and `presence` flags.
#[cfg_attr(not(unix), allow(dead_code))]
type EntryKey = (String, bool, bool);

#[cfg_attr(not(unix), allow(dead_code))]
impl Observations {
    pub(crate) fn new() -> Self {
        Self {
            names: std::sync::OnceLock::new(),
            seen: None,
        }
    }

    /// For a planner: it reads each entry only once, since planning changes nothing
    /// on disk, and allows for what it never installs. Only a view reads this way.
    pub(crate) fn planning() -> Self {
        Self {
            seen: Some(Default::default()),
            ..Self::new()
        }
    }

    /// `entry_ids` under `rules`, the patterns of `ignore`.
    pub(crate) fn ids(
        &mut self,
        root: &Path,
        entry: &crate::pass::PathEntry,
        ignore: &crate::ignore::Ignore,
        rules: &str,
    ) -> EntryIds {
        let key = (entry.path.clone(), entry.listed, entry.presence);
        if let Some(seen) = &self.seen {
            if let Some(ids) = seen.get(rules).and_then(|seen| seen.get(&key)) {
                return ids.clone();
            }
        }
        let ids = entry_ids(root, entry, ignore, self);
        if let Some(seen) = &mut self.seen {
            seen.entry(rules.to_owned())
                .or_default()
                .insert(key, ids.clone());
        }
        ids
    }

    /// Whether an entry needed the Git index and it could not be read. Every entry that needed it then
    /// lacks an id, which says nothing about what the disk holds.
    pub(crate) fn index_unreadable(&self) -> bool {
        matches!(self.names.get(), Some(Err(_)))
    }
}

/// The ids one entry of a path list can have, as `entry_ids` answers.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Clone)]
pub(crate) enum EntryIds {
    /// Every id `pathset_matches` would accept for the entry now, in order and without repeats. Empty when
    /// it would refuse the entry whatever the recording held.
    Ids(Vec<String>),
    /// A protected name whose state is not decided here.
    Unknown,
}

/// The ids `pathset_matches` would accept for one entry of a path list on this disk. The path list does
/// not say how a recording held an entry, so an entry answers for every kind its path and flags admit:
/// a present name that Git does not track was recorded as `a` or by its bytes, and a protected name held
/// a file or a directory witnessed by name. Each kind reads the disk through the functions the same
/// branch of `current_id` uses, and an id `pathset_matches` refuses (an error, an unreadable path) is
/// left out.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn entry_ids(
    root: &Path,
    entry: &crate::pass::PathEntry,
    ignore: &crate::ignore::Ignore,
    obs: &mut Observations,
) -> EntryIds {
    let path = entry.path.as_str();
    if (entry.listed && entry.presence)
        || Path::new(path)
            .components()
            .any(|part| matches!(part, std::path::Component::ParentDir))
    {
        return EntryIds::Ids(Vec::new());
    }
    let abs = from_key(root, path);
    let inside = !path.starts_with('/');
    let names = &obs.names;
    let found = if entry.listed {
        vec![protection_matches(path, "dl:")
            .then(|| listed_id_now(root, &abs, inside, ignore, names))
            .flatten()]
    } else if entry.presence {
        vec![
            (!Path::new(path).is_absolute() && protection_matches(path, "fp"))
                .then(|| presence_now(root, path, &abs, names))
                .flatten(),
        ]
    } else if crate::capture_guard::protected_input(path) {
        return protected_entry_ids(root, path, &abs, obs.seen.is_some());
    } else {
        let now = identify(&abs, inside, false);
        vec![absent_adjust(root, path, now.clone(), names), now]
    };
    EntryIds::Ids(acceptable(found))
}

/// The ids a protected name can have: a file or an absent name as `n`, `pf:` and `px:` hold it, and a
/// directory witnessed by its name and permission bits. A link or any other kind of file at a
/// protected name is an observation this reading does not decide.
#[cfg_attr(not(unix), allow(dead_code))]
fn protected_entry_ids(root: &Path, path: &str, abs: &Path, planning: bool) -> EntryIds {
    match fs::symlink_metadata(abs) {
        Ok(metadata) if metadata.is_dir() => match protected_dir_now(root, path) {
            Some(id) if protected_dir_mode(&id).is_some() => EntryIds::Ids(vec![id]),
            _ => EntryIds::Unknown,
        },
        Ok(metadata) if metadata.is_file() => {
            let file = identify(abs, true, false).and_then(|raw| protected_identity(path, &raw));
            // A file at a formerly witnessed directory also gives the walk's missing ID.
            EntryIds::Ids(acceptable([file, protected_dir_now(root, path)]))
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            // A planner installs nothing, so what an install made is missing here. The
            // planner takes it on trust, so no pass is ruled out by it.
            if planning && crate::capture_guard::installed_key_material(path) {
                return EntryIds::Unknown;
            }
            let mut ids = vec!["n".to_owned()];
            if planning
                && path.split('/').any(|part| part == "node_modules")
                && protected_dir_allowed(path)
            {
                ids.extend([protected_dir_id(0o755), protected_dir_id(0o775)]);
            }
            EntryIds::Ids(ids)
        }
        _ => EntryIds::Unknown,
    }
}

/// What `pathset_matches` accepts of these answers: an id that exists and is not `u`, once each, in order.
#[cfg_attr(not(unix), allow(dead_code))]
fn acceptable(found: impl IntoIterator<Item = Option<String>>) -> Vec<String> {
    let mut ids: Vec<String> = found.into_iter().flatten().filter(|id| id != "u").collect();
    ids.sort();
    ids.dedup();
    ids
}

/// Use the observation the recorder made, including Git-relative absence
/// and directory listings. A raw stat of the same path can mean something else.
pub(crate) fn current_id(
    root: &Path,
    inp: &Input,
    ignore: &crate::ignore::Ignore,
    names: &std::sync::OnceLock<Result<TrackedNames, String>>,
) -> Option<String> {
    if protected_dir_mode(&inp.id).is_some() {
        return protected_dir_now(root, &inp.path);
    }
    let inside = !inp.path.starts_with('/');
    let path = from_key(root, &inp.path);
    if protected_id(&inp.id) {
        if !crate::capture_guard::protected_input(&inp.path) {
            return None;
        }
        identify(&path, true, false).and_then(|raw| protected_identity(&inp.path, &raw))
    } else if is_presence(&inp.id) {
        if inp.oid.is_some() || inp.oid_basis.is_some() {
            return None;
        }
        presence_now(root, &inp.path, &path, names)
    } else if inp.id.starts_with("dl:") {
        listed_id_now(root, &path, inside, ignore, names)
    } else if inp.id == "a" {
        absent_adjust(root, &inp.path, identify(&path, inside, false), names)
    } else {
        identify(&path, inside, false)
    }
}

fn mismatch(inp: &Input, now: Option<&str>) -> Option<Mismatch> {
    if now == Some(inp.id.as_str()) {
        return None;
    }
    let why = match now {
        None => "unreadable",
        Some("a" | "n") => "removed",
        Some(_) if matches!(inp.id.as_str(), "a" | "n") => "appeared",
        Some(_) => "changed",
    };
    Some(Mismatch {
        path: mismatch_path(inp),
        why,
    })
}

/// What a mismatch names in place of the path of a directory held as `pd:<mode>`. It is a fixed word
/// whatever the redaction setting, because the name is the one thing a protected directory's proof
/// never shows.
pub(crate) const PROTECTED_DIR_LABEL: &str = "[protected directory]";

fn mismatch_path(inp: &Input) -> String {
    if protected_dir_mode(&inp.id).is_some() {
        PROTECTED_DIR_LABEL.to_owned()
    } else {
        inp.path.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_oid_serializes_as_null_without_a_basis() {
        let input = Input {
            path: "file".into(),
            id: "f:hash".into(),
            oid: None,
            oid_basis: None,
        };
        let value = serde_json::to_value(&input).unwrap();
        assert_eq!(value.get("oid"), Some(&serde_json::Value::Null));
        assert!(value.get("oid_basis").is_none());
        let legacy: Input = serde_json::from_str(r#"{"path":"file","id":"f:hash"}"#).unwrap();
        assert_eq!(legacy, input);
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("stoop-input-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn unknown_input_id_is_changed() {
        let root = tmp("unknown-input-id");
        for id in ["future:kind", "socket:absent", "socket:root"] {
            let input = Input {
                path: "missing".into(),
                id: id.into(),
                oid: None,
                oid_basis: None,
            };
            let result = verify(&root, &[input], true);
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].why, "changed");
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// On macOS a tracked name answers under its decomposed spelling: APFS and HFS+ compare names after
    /// Unicode normalisation, so the identity check finds the tracked file (T3).
    #[cfg(target_os = "macos")]
    #[test]
    fn a_tracked_name_in_another_normal_form_is_tracked_on_macos() {
        let dir = std::env::temp_dir().join(format!("stoop-nfd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        git(&dir, &["init", "-q"]);
        let composed = "caf\u{e9}.txt";
        let decomposed = "cafe\u{301}.txt";
        fs::write(dir.join(composed), b"tracked").unwrap();
        git(&dir, &["add", "--", composed]);
        let names = TrackedNames::read(&dir).unwrap();
        assert!(names.folds, "a macOS volume takes the identity check");
        assert!(tracks_path(&names, decomposed, &dir.join(decomposed)));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new("git")
            .current_dir(dir)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_OBJECT_DIRECTORY")
            .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
            .env_remove("GIT_CONFIG_COUNT")
            .env_remove("GIT_TEMPLATE_DIR")
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    #[test]
    fn tracked_type_swaps_are_not_untracked_absence() {
        let root = tmp("tracked-type-swap");
        git(&root, &["init", "-q"]);
        fs::create_dir(root.join("tree")).unwrap();
        fs::write(root.join("tree/a"), b"tracked").unwrap();
        fs::write(root.join("file"), b"tracked").unwrap();
        git(&root, &["add", "--", "tree/a", "file"]);
        fs::remove_dir_all(root.join("tree")).unwrap();
        fs::write(root.join("tree"), b"replaced").unwrap();
        fs::remove_file(root.join("file")).unwrap();
        fs::create_dir(root.join("file")).unwrap();
        let names = TrackedNames::read(&root).unwrap();
        for path in ["tree", "file"] {
            assert!(counts_as_tracked(&names, path, &root.join(path), false));
            let marker = Input {
                path: path.into(),
                id: "a".into(),
                oid: None,
                oid_basis: None,
            };
            let mismatches = verify(&root, &[marker], true);
            assert_eq!(mismatches.len(), 1);
            assert_eq!(mismatches[0].why, "appeared");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tracked_listing_preserves_non_utf8_names_and_matches_byte_patterns() {
        use std::os::unix::ffi::OsStrExt;
        let root = tmp("tracked-listing-non-utf8");
        git(&root, &["init", "-q"]);
        let dir = root.join("dir");
        fs::create_dir(&dir).unwrap();
        for name in [b"keep\xff.txt".as_slice(), b"drop\xff.log".as_slice()] {
            fs::write(dir.join(std::ffi::OsStr::from_bytes(name)), b"x").unwrap();
        }
        git(&root, &["add", "--", "dir"]);
        let tracked = TrackedNames::read(&root).unwrap();
        let ignore = crate::ignore::Ignore::new(&["*.log".into()], None, &[]);
        let mut expected = vec![b"keep\xff.txt".to_vec()];
        assert_eq!(
            tracked.listing_id(&root, &dir, &ignore).unwrap(),
            format!("dl:{}", list_hash_of_names(&mut expected))
        );
        fs::remove_dir_all(root).unwrap();
    }

    fn pseudo_random_bytes(len: usize) -> Vec<u8> {
        let mut state = 0x1234_5678_9abc_def0u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    }

    #[test]
    fn blob_ids_match_git() {
        let d = tmp("blob-sha1");
        git(&d, &["init", "--object-format=sha1", "-q"]);
        let file = d.join("sample.bin");
        for size in [0, 1, 65_537, 9 * 1024 * 1024] {
            let bytes = pseudo_random_bytes(size);
            fs::write(&file, &bytes).unwrap();
            let expected = git(&d, &["hash-object", "--no-filters", "sample.bin"]);
            let (hash, oid) = hash_file_with_oid(&file).unwrap();
            assert_eq!(oid, Some(format!("sha1:{expected}")), "size {size}");
            assert_eq!(blob_oid(&bytes, false), expected, "size {size}");
            assert_eq!(hash, hash_file(&file).unwrap(), "size {size}");
            assert_eq!(
                hash,
                blake3::hash(&bytes).to_hex().to_string(),
                "size {size}"
            );
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn blob_id_dropped_when_length_differs() {
        let bytes = b"\x00\xffreader contents";
        let expected_hash = blake3::hash(bytes).to_hex().to_string();
        for len in [bytes.len() - 1, bytes.len() + 1] {
            let (hash, oid) = hash_reader_with_oid(bytes.as_slice(), len as u64).unwrap();
            assert_eq!(hash, expected_hash, "declared length {len}");
            assert_eq!(oid, None, "declared length {len}");
        }
        let (hash, oid) = hash_reader_with_oid(bytes.as_slice(), bytes.len() as u64).unwrap();
        assert_eq!(hash, expected_hash);
        assert_eq!(oid, Some(format!("sha1:{}", blob_oid(bytes, false))));
    }

    #[test]
    fn blob_oid_sha256_matches_git() {
        let d = tmp("blob-sha256");
        git(&d, &["init", "--object-format=sha256", "-q"]);
        let file = d.join("sample.bin");
        for size in [0, 1, 65_537, 9 * 1024 * 1024] {
            let bytes = pseudo_random_bytes(size);
            fs::write(&file, &bytes).unwrap();
            let expected = git(&d, &["hash-object", "--no-filters", "sample.bin"]);
            assert_eq!(blob_oid(&bytes, true), expected, "size {size}");
            let (hash, oid) = hash_file_with_oid(&file).unwrap();
            assert_eq!(hash, hash_file(&file).unwrap(), "size {size}");
            assert_eq!(oid, Some(format!("sha1:{}", blob_oid(&bytes, false))));
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn sha256_worktree_never_advertises_sha1_oids() {
        let d = tmp("sha256-ineligible");
        git(&d, &["init", "--object-format=sha256", "-q"]);
        assert!(!records_oids(&d));
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn records_oids_requires_a_safe_sha1_worktree() {
        let d = tmp("git-entry");
        assert!(!records_oids(&d));
        fs::write(d.join(".git"), "gitdir: elsewhere\n").unwrap();
        assert!(!records_oids(&d));
        fs::remove_file(d.join(".git")).unwrap();
        fs::create_dir(d.join(".git")).unwrap();
        assert!(!records_oids(&d));
        fs::remove_dir(d.join(".git")).unwrap();
        git(&d, &["init", "--object-format=sha1", "-q"]);
        assert!(records_oids(&d));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn records_oids_rejects_a_real_separate_gitdir() {
        let d = tmp("separate-gitdir");
        let admin = d.join("admin");
        git(
            &d,
            &["init", "--separate-git-dir", admin.to_str().unwrap(), "-q"],
        );
        assert!(d.join(".git").is_file());
        assert!(!records_oids(&d));
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn recorded_oids_only_cover_in_root_regular_files() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let d = tmp("recorded-oids");
        let file = d.join("data");
        fs::write(&file, b"file contents").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        let (plain, oid) = identify_recorded(&file, true, false, true).unwrap();
        assert_eq!(plain, file_id(false, &hash_file(&file).unwrap()));
        assert_eq!(
            oid,
            Some(format!("sha1:{}", blob_oid(b"file contents", false)))
        );
        assert_eq!(
            identify_recorded(&file, true, false, false),
            Some((plain.clone(), None))
        );
        assert_eq!(
            identify_recorded(&file, false, false, true),
            Some((plain.clone(), None))
        );

        let input = Input {
            path: "data".into(),
            id: plain,
            oid: Some("sha1:0000000000000000000000000000000000000000".into()),
            oid_basis: Some(crate::oid_attrs::OidBasis {
                text: "unspecified".into(),
                eol: "unspecified".into(),
                crlf: "unspecified".into(),
                filter: "unspecified".into(),
                ident: "unspecified".into(),
                working_tree_encoding: "unspecified".into(),
                export_subst: "unspecified".into(),
                autocrlf: "unset".into(),
            }),
        };
        assert!(verify(&d, &[input], true).is_empty());

        fs::set_permissions(&file, fs::Permissions::from_mode(0o755)).unwrap();
        let (executable, executable_oid) = identify_recorded(&file, true, false, true).unwrap();
        assert_eq!(executable, file_id(true, &hash_file(&file).unwrap()));
        assert_eq!(executable_oid, oid);

        let link = d.join("link");
        symlink("data", &link).unwrap();
        assert_eq!(
            identify_recorded(&link, true, false, true),
            Some(("l:data".into(), None))
        );
        assert_eq!(
            identify_recorded(&d, true, false, true),
            Some(("d".into(), None))
        );
        let (listing, listing_oid) = identify_recorded(&d, true, true, true).unwrap();
        assert!(listing.starts_with("dl:"));
        assert_eq!(listing_oid, None);
        assert_eq!(
            identify_recorded(&d.join("missing"), true, false, true),
            Some(("a".into(), None))
        );
        assert_eq!(
            identify_recorded(&d.join("missing"), false, false, true),
            None
        );
        let socket = d.join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert_eq!(identify_recorded(&socket, true, false, true), None);
        drop(listener);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn file_ids_follow_content_not_mtime() {
        let d = tmp("content");
        let f = d.join("a.txt");
        fs::write(&f, "one").unwrap();
        let a = identify(&f, true, false).unwrap();
        fs::write(&f, "one").unwrap();
        assert_eq!(a, identify(&f, true, false).unwrap());
        fs::write(&f, "two").unwrap();
        assert_ne!(a, identify(&f, true, false).unwrap());
    }

    #[test]
    fn absence_is_recorded_inside_but_not_outside() {
        let d = tmp("absent");
        let f = d.join("nope");
        assert_eq!(identify(&f, true, false).as_deref(), Some("a"));
        assert_eq!(identify(&f, false, false), None);
    }

    #[test]
    fn listing_changes_when_an_entry_appears() {
        let d = tmp("list");
        fs::write(d.join("a"), "").unwrap();
        let before = identify(&d, true, true).unwrap();
        fs::write(d.join("b"), "").unwrap();
        assert_ne!(before, identify(&d, true, true).unwrap());
    }

    #[test]
    fn listing_name_hash_matches_the_original_recorder_algorithm() {
        fn original(dir: &Path) -> String {
            let mut names: Vec<Vec<u8>> = Vec::new();
            for entry in fs::read_dir(dir).unwrap() {
                names.push(entry.unwrap().file_name().as_encoded_bytes().to_vec());
            }
            names.sort();
            let mut h = blake3::Hasher::new();
            for name in names {
                h.update(&(name.len() as u64).to_le_bytes());
                h.update(&name);
            }
            h.finalize().to_hex().to_string()
        }
        let root = tmp("list-hash-corpus");
        for directory in ["empty", "names", "large"] {
            fs::create_dir(root.join(directory)).unwrap();
        }
        for name in [".hidden", "normal", "café", "文"] {
            fs::write(root.join("names").join(name), b"").unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStringExt;
            let name = std::ffi::OsString::from_vec(vec![b'n', 0xff]);
            fs::write(root.join("names").join(name), b"").unwrap();
        }
        #[cfg(unix)]
        {
            let mut names = vec![vec![b'n', 0xff], b".hidden".to_vec()];
            let mut reference = names.clone();
            reference.sort();
            let mut h = blake3::Hasher::new();
            for name in reference {
                h.update(&(name.len() as u64).to_le_bytes());
                h.update(&name);
            }
            assert_eq!(
                list_hash_of_names(&mut names),
                h.finalize().to_hex().to_string()
            );
        }
        for i in 0..2048 {
            fs::write(root.join("large").join(format!("{i:04}")), b"").unwrap();
        }
        for directory in ["empty", "names", "large"] {
            let path = root.join(directory);
            let expected = original(&path);
            let mut names: Vec<Vec<u8>> = fs::read_dir(&path)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().as_encoded_bytes().to_vec())
                .collect();
            assert_eq!(list_hash(&path).unwrap(), expected);
            assert_eq!(list_hash_of_names(&mut names), expected);
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn verify_names_what_changed() {
        let d = tmp("verify");
        fs::write(d.join("a"), "1").unwrap();
        let inputs = vec![
            Input {
                path: "a".into(),
                id: identify(&d.join("a"), true, false).unwrap(),
                oid: None,
                oid_basis: None,
            },
            Input {
                path: "gone".into(),
                id: "a".into(),
                oid: None,
                oid_basis: None,
            },
        ];
        assert!(verify(&d, &inputs, true).is_empty());
        fs::write(d.join("a"), "2").unwrap();
        fs::write(d.join("gone"), "").unwrap();
        let m = verify(&d, &inputs, true);
        assert_eq!(m.len(), 2);
        assert!(m.iter().any(|m| m.path == "a" && m.why == "changed"));
        assert!(m.iter().any(|m| m.path == "gone" && m.why == "appeared"));
    }

    #[test]
    fn one_changed_byte_anywhere_in_a_large_binary_changes_its_id() {
        let d = tmp("bigbin");
        let f = d.join("model.bin");
        let mut bytes: Vec<u8> = (0..(8u32 << 20))
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        bytes.extend_from_slice(&[0, 0, 0, 0, 255, 0]); // NULs and high bytes
        fs::write(&f, &bytes).unwrap();
        for inside in [true, false] {
            let base = identify(&f, inside, false).unwrap();
            // Positions chosen away from the head, middle and tail of the file.
            for pos in [100_000usize, 3_000_001, 6_999_999] {
                let mut b = bytes.clone();
                b[pos] ^= 1;
                fs::write(&f, &b).unwrap();
                assert_ne!(
                    base,
                    identify(&f, inside, false).unwrap(),
                    "byte {pos} (inside={inside})"
                );
            }
            fs::write(&f, &bytes).unwrap();
            assert_eq!(base, identify(&f, inside, false).unwrap());
        }
    }

    #[test]
    fn par_map_preserves_order() {
        let v: Vec<usize> = (0..1000).collect();
        let r = par_map(&v, |x| x * 2);
        assert!(r.iter().enumerate().all(|(i, x)| *x == i * 2));
    }

    #[cfg(unix)]
    #[test]
    fn file_identity_includes_executable_mode_without_changing_hash() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("exec-mode");
        let path = d.join("script");
        fs::write(&path, "same bytes").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let plain = identify(&path, true, false).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o711)).unwrap();
        let executable = identify(&path, true, false).unwrap();
        assert!(plain.starts_with("f:"));
        assert!(executable.starts_with("x:"));
        assert_eq!(&plain[2..], &executable[2..]);
        assert_ne!(plain, executable);
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn fifo_never_gets_an_oid() {
        use std::os::unix::ffi::OsStrExt;
        let d = tmp("oid-fifo");
        let path = d.join("fifo");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert_eq!(identify_recorded(&path, true, false, true), None);
        assert!(hash_file_with_oid(&path).is_err());
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn socket_never_gets_an_oid() {
        let d = tmp("oid-socket");
        let path = d.join("socket");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert_eq!(identify_recorded(&path, true, false, true), None);
        drop(listener);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn device_never_gets_an_oid() {
        assert_eq!(
            identify_recorded(Path::new("/dev/null"), false, false, true),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_file_never_gets_an_oid() {
        let result = identify_recorded(Path::new("/proc/self/status"), false, false, true);
        assert!(matches!(result, Some((_, None))));
    }
}

#[cfg(test)]
mod post_hash_tests {
    use super::*;
    use crate::trace::identity::{Observation, Seen};

    #[test]
    fn a_write_between_the_hash_and_post_hash_stat_is_seen() {
        let dir =
            std::env::temp_dir().join(format!("stoop-post-hash-core3a-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bytes");
        fs::write(&path, b"abc").unwrap();
        let first = identity::file_stat(&fs::symlink_metadata(&path).unwrap());
        let writer = path.clone();
        AFTER_HASH.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                fs::write(&writer, b"abcdef").unwrap();
            }))
        });
        let (_, post) = identify_post(&path, true, false, false, false);
        let observation = Observation {
            seen: Seen::File(first, crate::trace::identity::ReadHash::NotNeeded),
            route_physical: true,
            appeared: false,
        };
        assert!(!identity::matches(&observation, &post, None));
        fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod tracked_names_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn presence_rejects_protected_and_escaped_paths() {
        let root = std::env::temp_dir().join(format!("stoop-presence-{}", std::process::id()));
        fs::create_dir_all(root.join(".git")).unwrap();
        let names = std::sync::OnceLock::new();
        assert!(presence_now(&root, ".env", &root.join(".env"), &names).is_none());
        assert!(presence_now(&root, "../outside", &root.join("../outside"), &names).is_none());
        assert!(!known_id("fk") && !known_id("xk"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unreadable_index_refuses_to_verify_a_tracked_listing() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "stoop-tracked-names-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir/a"), b"a").unwrap();
        let listing = format!("dl:{}", list_hash_of_names(&mut [b"a".to_vec()]));
        let input = Input {
            path: "dir".to_owned(),
            id: listing,
            oid: None,
            oid_basis: None,
        };

        assert!(TrackedNames::read(&root).is_err());
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let mismatches = verify_with(&root, std::slice::from_ref(&input), true, &ignore);
        assert_eq!(mismatches.len(), 1);
        assert_eq!(mismatches[0].why, "unreadable");
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod protected_directory_tests {
    use super::*;
    #[cfg(unix)]
    use std::path::PathBuf;

    /// A scratch folder at its canonical path, which is how the recorder names a root.
    #[cfg(unix)]
    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("stoop-pd-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::canonicalize(dir).unwrap()
    }

    /// A real directory with exactly these permission bits.
    #[cfg(unix)]
    fn dir(root: &Path, rel: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::create_dir_all(root.join(rel)).unwrap();
        fs::set_permissions(root.join(rel), fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn input(path: &str, id: &str) -> Input {
        Input {
            path: path.into(),
            id: id.into(),
            oid: None,
            oid_basis: None,
        }
    }

    #[cfg(unix)]
    fn git(root: &Path, args: &[&str]) {
        assert!(std::process::Command::new("git")
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(root)
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn pd_has_one_spelling_and_is_not_a_protected_id() {
        assert_eq!(protected_dir_mode("pd:0755"), Some(0o755));
        assert_eq!(protected_dir_mode("pd:2775"), Some(0o2775));
        assert_eq!(protected_dir_mode("pd:0000"), Some(0));
        assert_eq!(protected_dir_mode("pd:7777"), Some(0o7777));
        for id in [
            "pd",
            "pd:",
            "pd:755",
            "pd:07555",
            "pd:0758",
            "pd:075a",
            "pd:-755",
            "pd:+755",
            "pd: 755",
            "PD:0755",
            "pd:0755 ",
            "pf:0755",
            "p:0755",
            "pd0755",
            "dp:0755",
            "pd:0x75",
            "pd:0755\n",
        ] {
            assert_eq!(protected_dir_mode(id), None, "{id:?}");
            assert!(!known_id(id), "{id:?}");
        }
        // The file type bits are not part of it, and what is written reads back.
        assert_eq!(protected_dir_id(0o40755), "pd:0755");
        assert_eq!(protected_dir_id(0o1777), "pd:1777");
        assert_eq!(protected_dir_id(0), "pd:0000");
        for mode in [0, 0o700, 0o755, 0o1777, 0o2755, 0o4755, 0o7777] {
            assert_eq!(protected_dir_mode(&protected_dir_id(mode)), Some(mode));
        }
        assert!(!protected_id("pd:0755"));
        assert_eq!(known_id("pd:0755"), cfg!(unix));
    }

    #[test]
    fn a_name_is_witnessed_when_a_file_rule_protects_it_and_no_directory_rule_does() {
        for path in [
            "credentials-fixture",
            "fixtures/credentials-fixture",
            ".env.d",
            "certs/server.pem",
            "id_rsa.d",
            ".npmrc",
            "state/prod.tfstate.d",
        ] {
            assert!(protected_dir_allowed(path), "{path}");
        }
        for path in [
            // Not protected, or only the child of a protected name.
            "src",
            "src/lib",
            "credentials-fixture/child",
            // The rules that name a directory, at any depth and in any case.
            ".aws",
            "a/.aws/credentials-fixture",
            ".AWS",
            ".ssh",
            ".ssh/keys.pem",
            ".gnupg",
            ".docker/config.json",
            "x/.DOCKER/CONFIG.JSON",
            // Not a plain repository-relative name.
            "",
            "/credentials-fixture",
            "a//credentials-fixture",
            "./credentials-fixture",
            "../credentials-fixture",
            "a/../credentials-fixture",
            "a\\credentials-fixture",
            "c:credentials-fixture",
            "credentials\n",
            // The Git directory under any case: a case-insensitive volume resolves each to it.
            ".git/credentials-fixture",
            ".GIT/credentials-fixture",
            ".Git/credentials-fixture",
            "a/.gIt/credentials-fixture",
            "a/.GIT/b/credentials-fixture",
        ] {
            assert!(!protected_dir_allowed(path), "{path:?}");
        }
    }

    #[test]
    fn only_pd_crosses_the_protected_name_rule_and_only_for_an_allowed_directory() {
        let keyed = format!("pf:{}", "a".repeat(64));
        let listing = format!("dl:{}", "b".repeat(64));
        for (path, id, expected) in [
            ("credentials-fixture", "pd:0755", cfg!(unix)),
            ("credentials-fixture", "pd:0700", cfg!(unix)),
            ("credentials-fixture", "n", true),
            ("credentials-fixture", keyed.as_str(), true),
            // A bare or misspelled kind is no kind: it is a plain file kind, which a directory name
            // does not hold.
            ("credentials-fixture", "pd", false),
            ("credentials-fixture", "pd:755", false),
            ("credentials-fixture", "d", false),
            ("credentials-fixture", listing.as_str(), false),
            ("credentials-fixture", "a", false),
            ("credentials-fixture", "l:elsewhere", false),
            ("credentials-fixture", "f:1", false),
            ("src", "pd:0755", false),
            ("src", "d", true),
            ("src", "a", true),
            ("src", "f:1", true),
            ("src", "n", false),
            (".aws", "pd:0755", false),
            (".ssh/id_rsa", "pd:0755", false),
            (".docker/config.json", "pd:0755", false),
            (".GIT/credentials-fixture", "pd:0755", false),
            (".aws", "d", false),
            (".aws", "n", true),
        ] {
            assert_eq!(protection_matches(path, id), expected, "{path} {id}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_view_keeps_a_pass_with_an_installed_directory_that_is_not_installed_here() {
        let root = tmp("uninstalled");
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let mut obs = Observations::planning();
        let mut ids = |path: &str| {
            let entry = crate::pass::PathEntry {
                path: path.into(),
                listed: false,
                presence: false,
            };
            match entry_ids(&root, &entry, &ignore, &mut obs) {
                EntryIds::Ids(ids) => ids,
                EntryIds::Unknown => panic!("{path}"),
            }
        };
        assert_eq!(
            ids("node_modules/sdk/lib/credentials"),
            ["n", "pd:0755", "pd:0775"]
        );
        assert_eq!(ids("lib/credentials"), ["n"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_pd_input_holds_only_while_every_level_is_a_real_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tmp("levels");
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let names = std::sync::OnceLock::new();
        let now = |path: &str| current_id(&root, &input(path, "pd:0755"), &ignore, &names);
        let why = |path: &str| {
            verify(&root, &[input(path, "pd:0755")], true)
                .first()
                .map(|mismatch| mismatch.why)
        };

        dir(&root, "fixtures/credentials-dir", 0o755);
        dir(&root, "credentials-fixture", 0o755);
        for path in ["credentials-fixture", "fixtures/credentials-dir"] {
            assert_eq!(now(path).as_deref(), Some("pd:0755"), "{path}");
            assert_eq!(why(path), None, "{path}");
        }

        // A missing level is a witnessed absence.
        for path in [
            "credentials-gone",
            "fixtures/credentials-gone",
            "gone/credentials-dir",
            "gone/deeper/credentials-dir",
        ] {
            assert_eq!(now(path).as_deref(), Some("n"), "{path}");
            assert_eq!(why(path), Some("removed"), "{path}");
        }

        // A plain file where a directory should be is not that directory either.
        fs::write(root.join("credentials-file"), b"bytes").unwrap();
        fs::write(root.join("a-file"), b"bytes").unwrap();
        for path in ["credentials-file", "a-file/credentials-dir"] {
            assert_eq!(now(path).as_deref(), Some("n"), "{path}");
            assert_eq!(why(path), Some("removed"), "{path}");
        }

        // A link at any level has no identity, whatever it leads to: a link to a directory, a link that
        // leads nowhere, and a link above a leaf that is really there beyond it.
        symlink("fixtures/credentials-dir", root.join("credentials-link")).unwrap();
        symlink("nowhere", root.join("credentials-dangling")).unwrap();
        symlink("fixtures", root.join("linked")).unwrap();
        assert!(root.join("linked/credentials-dir").is_dir());
        for path in [
            "credentials-link",
            "credentials-dangling",
            "linked/credentials-dir",
        ] {
            assert_eq!(now(path), None, "{path}");
            assert_eq!(why(path), Some("unreadable"), "{path}");
        }

        // A name the guard does not allow never holds, whatever is on disk.
        for path in [
            ".aws",
            ".ssh/keys",
            ".docker/config.json",
            "credentials-fixture/child",
            "fixtures",
        ] {
            fs::create_dir_all(root.join(path)).unwrap();
            assert_eq!(now(path), None, "{path}");
            assert_eq!(why(path), Some("unreadable"), "{path}");
        }

        // A level that cannot be opened is not a missing one. The superuser can open it, and that is
        // the answer for a plain real directory.
        dir(&root, "locked/credentials-dir", 0o755);
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let expected = if unsafe { libc::geteuid() } == 0 {
            Some("pd:0755")
        } else {
            None
        };
        assert_eq!(now("locked/credentials-dir").as_deref(), expected);
        fs::set_permissions(root.join("locked"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_root_may_be_a_link_but_nothing_below_it_may() {
        use std::os::unix::fs::symlink;

        let base = tmp("root-link");
        dir(&base, "real/credentials-dir", 0o755);
        symlink(base.join("real"), base.join("root")).unwrap();
        // The folder the user named is followed. The directories below it are not.
        assert_eq!(
            protected_dir_now(&base.join("root"), "credentials-dir").as_deref(),
            Some("pd:0755")
        );
        symlink(base.join("real"), base.join("real/inner")).unwrap();
        assert_eq!(
            protected_dir_now(&base.join("root"), "inner/credentials-dir"),
            None
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_permission_bits_are_part_of_what_a_pd_input_holds() {
        use std::os::unix::fs::PermissionsExt;

        let root = tmp("mode");
        dir(&root, "credentials-fixture", 0o755);
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let names = std::sync::OnceLock::new();
        let held = input("credentials-fixture", "pd:0755");
        let now = || current_id(&root, &held, &ignore, &names);
        let chmod = |bits: u32| {
            fs::set_permissions(
                root.join("credentials-fixture"),
                fs::Permissions::from_mode(bits),
            )
            .unwrap()
        };
        assert_eq!(now().as_deref(), Some("pd:0755"));
        assert!(verify(&root, std::slice::from_ref(&held), true).is_empty());

        // Another mode is another identity, so the recorded one no longer holds. The sticky bit is the
        // fourth digit.
        for (bits, id) in [
            (0o700, "pd:0700"),
            (0o775, "pd:0775"),
            (0o555, "pd:0555"),
            (0o1755, "pd:1755"),
        ] {
            chmod(bits);
            assert_eq!(now().as_deref(), Some(id), "{bits:o}");
            let found = verify(&root, std::slice::from_ref(&held), true);
            assert_eq!(found.len(), 1, "{bits:o}");
            assert_eq!(found[0].why, "changed", "{bits:o}");
            assert_eq!(found[0].path, PROTECTED_DIR_LABEL, "{bits:o}");
        }

        // Back to the recorded bits, it holds again. A directory recorded with other bits holds for
        // those.
        chmod(0o755);
        assert!(verify(&root, std::slice::from_ref(&held), true).is_empty());
        chmod(0o700);
        assert!(verify(&root, &[input("credentials-fixture", "pd:0700")], true).is_empty());
        chmod(0o755);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_pd_input_is_decided_by_its_name_and_bits_never_by_what_is_beneath_it() {
        let root = tmp("name-only");
        dir(&root, "credentials-fixture", 0o755);
        let path = root.join("credentials-fixture");
        fs::write(path.join("secret.txt"), b"private bytes").unwrap();
        let ignore = crate::ignore::Ignore::new(&[], None, &[]);
        let names = std::sync::OnceLock::new();
        let held = input("credentials-fixture", "pd:0755");
        let now = || current_id(&root, &held, &ignore, &names);
        let listing = identify(&path, true, true).unwrap();
        assert_eq!(now().as_deref(), Some("pd:0755"));

        // Entries come and go. A listing would change with them and the name and bits do not.
        fs::write(path.join("another"), b"more").unwrap();
        fs::remove_file(path.join("secret.txt")).unwrap();
        assert_ne!(identify(&path, true, true).unwrap(), listing);
        assert_eq!(now().as_deref(), Some("pd:0755"));
        fs::remove_dir_all(root).unwrap();
    }

    /// The walk is pinned to the directories it opened. A level swapped for a link after its parent was
    /// opened is never looked up again: the answer is never taken from a path that no real chain of
    /// directories contained.
    #[cfg(unix)]
    #[test]
    fn a_level_swapped_for_a_link_after_it_was_opened_is_not_looked_up_again() {
        use std::os::unix::fs::symlink;

        let set_hook = |hook: Option<LevelHook>| {
            AFTER_LEVEL.with(|slot| *slot.borrow_mut() = hook);
        };

        // The parent is swapped for a link to a directory that does have the leaf. Looking the whole path
        // up again would find it. The walk is still inside the parent it opened, which does not.
        let root = tmp("swap-parent");
        dir(&root, "nest", 0o755);
        dir(&root, "other/credentials-dir", 0o755);
        let nest = root.join("nest");
        let other = root.join("other");
        set_hook(Some(Box::new(move |depth| {
            if depth == 0 {
                fs::remove_dir(&nest).unwrap();
                symlink(&other, &nest).unwrap();
            }
        })));
        let found = protected_dir_now(&root, "nest/credentials-dir");
        set_hook(None);
        assert_eq!(found.as_deref(), Some("n"));
        assert!(root.join("nest/credentials-dir").is_dir());
        // A fresh walk refuses the link.
        assert_eq!(protected_dir_now(&root, "nest/credentials-dir"), None);
        fs::remove_dir_all(root).unwrap();

        // The leaf is swapped for a link after its parent was opened. It is opened without following
        // links, so it has no identity.
        let root = tmp("swap-leaf");
        dir(&root, "nest/credentials-dir", 0o755);
        dir(&root, "other", 0o755);
        let leaf = root.join("nest/credentials-dir");
        let other = root.join("other");
        set_hook(Some(Box::new(move |depth| {
            if depth == 0 {
                fs::remove_dir(&leaf).unwrap();
                symlink(&other, &leaf).unwrap();
            }
        })));
        let found = protected_dir_now(&root, "nest/credentials-dir");
        set_hook(None);
        assert_eq!(found, None);
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_walk_takes_only_plain_names() {
        let root = tmp("plain");
        dir(&root, "credentials-dir", 0o755);
        dir(&root, ".git/credentials-dir", 0o755);
        for rel in [
            "",
            "/credentials-dir",
            "credentials-dir/",
            "a//b",
            "./credentials-dir",
            "../credentials-dir",
            "credentials-dir/..",
            "a/../credentials-dir",
            ".git/credentials-dir",
            ".GIT/credentials-dir",
            ".Git/credentials-dir",
            "a/.gIt/b",
            "a/\0/b",
            "credentials-dir\0",
        ] {
            assert!(matches!(walk_dirs(&root, rel), DirChain::Other), "{rel:?}");
            assert_eq!(protected_dir_now(&root, rel), None, "{rel:?}");
        }
        // Nothing decodes a name. A percent escape is the name it spells, which is not a separator or a
        // parent.
        dir(&root, "a%2Fb/credentials-dir", 0o755);
        assert_eq!(
            protected_dir_now(&root, "a%2Fb/credentials-dir").as_deref(),
            Some("pd:0755")
        );
        assert_eq!(
            protected_dir_now(&root, "%2E%2E/credentials-dir").as_deref(),
            Some("n")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_pd_mismatch_names_a_fixed_word_and_never_the_directory() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = tmp("label");
        dir(&root, "credentials-fixture", 0o755);
        let held = input("credentials-fixture", "pd:0755");
        let report = |root: &Path| verify(root, std::slice::from_ref(&held), true);
        assert!(report(&root).is_empty());

        fs::set_permissions(
            root.join("credentials-fixture"),
            fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let found = report(&root);
        assert_eq!(
            (found[0].path.as_str(), found[0].why),
            (PROTECTED_DIR_LABEL, "changed")
        );

        fs::remove_dir(root.join("credentials-fixture")).unwrap();
        let found = report(&root);
        assert_eq!(
            (found[0].path.as_str(), found[0].why),
            (PROTECTED_DIR_LABEL, "removed")
        );

        symlink("elsewhere", root.join("credentials-fixture")).unwrap();
        let found = report(&root);
        assert_eq!(
            (found[0].path.as_str(), found[0].why),
            (PROTECTED_DIR_LABEL, "unreadable")
        );

        // A misspelled kind is no kind: it is refused without a walk, and still without the name.
        for id in ["pd:755", "pd"] {
            let found = verify(&root, &[input("credentials-fixture", id)], true);
            assert_eq!(found[0].why, "changed", "{id}");
            assert_eq!(found[0].path, "credentials-fixture", "{id}");
        }
        // Another kind keeps showing its path.
        let found = verify(&root, &[input("plain-file", "f:abc")], true);
        assert_eq!(found[0].path, "plain-file");
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(not(unix))]
    #[test]
    fn a_protected_directory_is_not_witnessed_where_there_is_no_descriptor_walk() {
        let root = std::env::temp_dir();
        assert!(!known_id("pd:0755"));
        assert!(!protection_matches("credentials-fixture", "pd:0755"));
        assert_eq!(protected_dir_now(&root, "credentials-fixture"), None);
        let held = Input {
            path: "credentials-fixture".into(),
            id: "pd:0755".into(),
            oid: None,
            oid_basis: None,
        };
        let found = verify(&root, std::slice::from_ref(&held), true);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].why, "changed");
        assert_eq!(found[0].path, PROTECTED_DIR_LABEL);
    }

    /// The trace of a run that only looked at `touched` under `root` (each name and whether it listed
    /// it), with the run's first look at every directory it touched, taken now. A link has no look of its
    /// own: the directory it leads to has one, under its real name.
    #[cfg(unix)]
    fn trace_of(root: &Path, touched: &[(&str, bool)]) -> crate::trace::Trace {
        let mut trace = crate::trace::Trace::default();
        let mut looks = std::collections::HashMap::new();
        for (name, listed) in touched {
            let path = root.join(name);
            trace.touched.insert(
                path.clone(),
                crate::trace::Touch {
                    read: true,
                    listed: *listed,
                    ..Default::default()
                },
            );
            let real = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            for candidate in [path.clone(), real] {
                if let Ok(metadata) = fs::symlink_metadata(&candidate) {
                    if metadata.is_dir() {
                        looks.insert(
                            candidate,
                            identity::Observation {
                                seen: identity::Seen::Dir(identity::dir_stat(&metadata)),
                                route_physical: true,
                                appeared: false,
                            },
                        );
                    }
                }
            }
            // A directory the run listed has its listing recorded, which is what makes the first look
            // a verified one. Without it a listed directory is never compared at all.
            if *listed && fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.is_dir()) {
                trace.listings.insert(
                    path.clone(),
                    identity::ListSeen {
                        stat: identity::dir_stat(&fs::symlink_metadata(&path).unwrap()),
                        names: identity::read_names_capped(&path, identity::MAX_LISTED_NAMES),
                    },
                );
            }
        }
        trace.seen = Some(looks);
        trace
    }

    #[cfg(unix)]
    fn record(root: &Path, trace: &crate::trace::Trace) -> Vec<Input> {
        let mut phys = crate::pathutil::Physical::new(root, root);
        record_with(root, &mut phys, trace)
    }

    #[cfg(unix)]
    fn record_with(
        root: &Path,
        phys: &mut crate::pathutil::Physical,
        trace: &crate::trace::Trace,
    ) -> Vec<Input> {
        let (inputs, _) = crate::run::build_inputs(
            root,
            phys,
            trace,
            &crate::ignore::Ignore::new(&[], None, &[]),
            &std::collections::BTreeSet::new(),
        )
        .unwrap();
        inputs
    }

    #[cfg(unix)]
    fn ids(inputs: &[Input]) -> Vec<(&str, &str)> {
        inputs
            .iter()
            .map(|input| (input.path.as_str(), input.id.as_str()))
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn the_recorder_keeps_a_protected_directory_by_name_and_bits_under_every_condition() {
        use std::os::unix::fs::symlink;

        for git_repo in [false, true] {
            let root = tmp(if git_repo {
                "recorder-git"
            } else {
                "recorder-plain"
            });
            if git_repo {
                git(&root, &["init", "-q"]);
            }
            for rel in [
                "credentials-fixture",
                "src",
                ".aws",
                ".docker/config.json",
                "real/credentials-dir",
                "other/credentials-dir",
            ] {
                dir(&root, rel, 0o755);
            }
            dir(&root, "tight/credentials-dir", 0o700);

            // Looked at and not listed, by a name the file rules protect: kept by its name and the bits
            // the run saw, with no blob id or attribute evidence. An ordinary directory keeps the id it
            // had: `d`, or Git's absence marker where Git tracks nothing beneath it.
            let trace = trace_of(&root, &[("credentials-fixture", false), ("src", false)]);
            let seen = record(&root, &trace);
            let ordinary = if git_repo { "a" } else { "d" };
            assert_eq!(
                ids(&seen),
                [("credentials-fixture", "pd:0755"), ("src", ordinary)],
                "git={git_repo}"
            );
            assert!(seen
                .iter()
                .all(|i| i.oid.is_none() && i.oid_basis.is_none()));
            assert!(seen
                .iter()
                .all(|input| protection_matches(&input.path, &input.id)));
            let trace = trace_of(&root, &[("tight/credentials-dir", false)]);
            assert_eq!(
                ids(&record(&root, &trace)),
                [("tight/credentials-dir", "pd:0700")],
                "git={git_repo}"
            );

            // Listed: the listing stays raw and is refused when shared. It is never turned into a name,
            // though the run's look at it is a verified one (its listing is recorded).
            let trace = trace_of(&root, &[("credentials-fixture", true)]);
            assert!(trace
                .listings
                .contains_key(&root.join("credentials-fixture")));
            let listed = record(&root, &trace);
            assert_eq!(listed.len(), 1);
            assert!(listed[0].id.starts_with("dl:"), "{:?}", listed[0]);
            assert!(!protection_matches(&listed[0].path, &listed[0].id));

            // A name a directory rule protects is never witnessed by name.
            let trace = trace_of(&root, &[(".aws", false), (".docker/config.json", false)]);
            assert_eq!(
                ids(&record(&root, &trace)),
                [(".aws", "d"), (".docker/config.json", "d")],
                "git={git_repo}"
            );

            // Reached through a link above it, a name is an alias of the real one: the spelled name
            // stays raw and only the real name, reached through real directories, is witnessed.
            symlink("real", root.join("link")).unwrap();
            let trace = trace_of(&root, &[("link/credentials-dir", false)]);
            assert_eq!(
                ids(&record(&root, &trace)),
                [
                    ("link/credentials-dir", "d"),
                    ("real/credentials-dir", "pd:0755")
                ],
                "git={git_repo}"
            );

            // A link at the leaf stays a link. Where it leads is a separate input, held by name.
            symlink("real/credentials-dir", root.join("credentials-link")).unwrap();
            let trace = trace_of(&root, &[("credentials-link", false)]);
            assert_eq!(
                ids(&record(&root, &trace)),
                [
                    ("credentials-link", "l:real/credentials-dir"),
                    ("real/credentials-dir", "pd:0755")
                ],
                "git={git_repo}"
            );
            fs::remove_dir_all(root).unwrap();
        }
    }

    /// The bits recorded are the bits the run saw, never the bits of a later look. Anything the run did
    /// not see, or saw as another directory, stays raw and is refused when shared.
    #[cfg(unix)]
    #[test]
    fn the_recorder_does_not_keep_what_the_run_did_not_see() {
        use std::os::unix::fs::PermissionsExt;

        let root = tmp("recorder-unseen");
        dir(&root, "credentials-fixture", 0o755);
        let path = root.join("credentials-fixture");
        let touched = [("credentials-fixture", false)];
        let held = |trace: &crate::trace::Trace| {
            let inputs = record(&root, trace);
            assert_eq!(inputs.len(), 1);
            inputs[0].id.clone()
        };
        assert_eq!(held(&trace_of(&root, &touched)), "pd:0755");

        // No look at all.
        let mut trace = trace_of(&root, &touched);
        trace.seen = None;
        assert_eq!(held(&trace), "d");

        // The look is of another route than the physical one.
        let mut trace = trace_of(&root, &touched);
        trace
            .seen
            .as_mut()
            .unwrap()
            .get_mut(&path)
            .unwrap()
            .route_physical = false;
        assert_eq!(held(&trace), "d");

        // The run itself changed the directory or something above it.
        let mut trace = trace_of(&root, &touched);
        trace.footprint.entries.insert(path.clone());
        assert_eq!(held(&trace), "d");

        // The bits changed after the run looked: what it saw is not what is there.
        let trace = trace_of(&root, &touched);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(held(&trace), "d");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(held(&trace), "pd:0755");

        // The directory it looked at was replaced by another with the same name and bits. The old one
        // stays alive under another name, so the new one cannot reuse its inode.
        let trace = trace_of(&root, &touched);
        dir(&root, "replacement", 0o755);
        fs::rename(&path, root.join("old")).unwrap();
        fs::rename(root.join("replacement"), &path).unwrap();
        assert_eq!(held(&trace), "d");
        fs::remove_dir_all(root).unwrap();
    }

    /// An untracked child of an untracked protected-named directory is held as absent from Git at its
    /// topmost untracked prefix, which is the directory itself. Keeping the directory by name would take
    /// that key and drop the marker, so adding the child to Git would not change the proof. It stays raw
    /// and is refused, as before.
    #[cfg(unix)]
    #[test]
    fn an_ignored_child_keeps_its_git_marker_so_the_directory_stays_raw() {
        let root = tmp("recorder-marker");
        git(&root, &["init", "-q"]);
        fs::write(root.join(".git/info/exclude"), "credentials-fixture/\n").unwrap();
        dir(&root, "credentials-fixture", 0o755);
        fs::write(root.join("credentials-fixture/child"), b"untracked").unwrap();

        // The touched names live in a hash map, whose order differs from trace to trace.
        for round in 0..16 {
            let trace = trace_of(
                &root,
                &[
                    ("credentials-fixture", false),
                    ("credentials-fixture/child", false),
                ],
            );
            assert_eq!(
                ids(&record(&root, &trace)),
                [("credentials-fixture", "d")],
                "round {round}"
            );
        }
        // Without the child the directory is kept by name, so it is the marker that decides.
        let trace = trace_of(&root, &[("credentials-fixture", false)]);
        assert_eq!(
            ids(&record(&root, &trace)),
            [("credentials-fixture", "pd:0755")]
        );

        // A tracked child is its own input beneath the directory, and the proof is refused for it.
        git(&root, &["add", "-f", "--", "credentials-fixture/child"]);
        let trace = trace_of(
            &root,
            &[
                ("credentials-fixture", false),
                ("credentials-fixture/child", false),
            ],
        );
        let inputs = record(&root, &trace);
        assert_eq!(inputs.len(), 2, "{inputs:?}");
        assert_eq!(
            (inputs[0].path.as_str(), inputs[0].id.as_str()),
            ("credentials-fixture", "pd:0755")
        );
        assert_eq!(inputs[1].path, "credentials-fixture/child");
        fs::remove_dir_all(root).unwrap();

        // Outside Git there are no markers: the child is an input of its own beneath the directory.
        let root = tmp("recorder-no-marker");
        dir(&root, "credentials-fixture", 0o755);
        fs::write(root.join("credentials-fixture/child"), b"plain").unwrap();
        let trace = trace_of(
            &root,
            &[
                ("credentials-fixture", false),
                ("credentials-fixture/child", false),
            ],
        );
        let inputs = record(&root, &trace);
        assert_eq!(inputs.len(), 2, "{inputs:?}");
        assert_eq!(inputs[0].id, "pd:0755");
        assert_eq!(inputs[1].path, "credentials-fixture/child");
        fs::remove_dir_all(root).unwrap();
    }

    /// A protected-named directory inside an ignored tree is held by name, and the ignored names
    /// around it are held by the topmost untracked prefix. Nothing is recorded beneath the directory.
    #[cfg(unix)]
    #[test]
    fn a_protected_directory_in_an_ignored_tree_is_kept_beside_the_marker_of_the_tree() {
        let touched = [
            ("deps", false),
            ("deps/pkg", false),
            ("deps/pkg/index.js", false),
            ("deps/pkg/credentials-dir", false),
        ];
        let root = tmp("recorder-tree-git");
        git(&root, &["init", "-q"]);
        fs::write(root.join(".git/info/exclude"), "deps/\n").unwrap();
        dir(&root, "deps/pkg/credentials-dir", 0o755);
        fs::write(root.join("deps/pkg/index.js"), b"module.exports = 1").unwrap();
        let inputs = record(&root, &trace_of(&root, &touched));
        assert_eq!(
            ids(&inputs),
            [("deps", "a"), ("deps/pkg/credentials-dir", "pd:0755")]
        );
        fs::remove_dir_all(root).unwrap();

        let root = tmp("recorder-tree-plain");
        dir(&root, "deps/pkg/credentials-dir", 0o755);
        fs::write(root.join("deps/pkg/index.js"), b"module.exports = 1").unwrap();
        let inputs = record(&root, &trace_of(&root, &touched));
        let held = inputs
            .iter()
            .find(|input| input.path == "deps/pkg/credentials-dir")
            .unwrap();
        assert_eq!(held.id, "pd:0755");
        assert!(inputs
            .iter()
            .all(|input| !input.path.starts_with("deps/pkg/credentials-dir/")));
        fs::remove_dir_all(root).unwrap();
    }

    /// The recorder resolves parents once and keeps the answer. A parent that changes after that is not
    /// what the answer says, so the name must be its own physical name and the walk is made on disk when
    /// the input is recorded.
    #[cfg(unix)]
    #[test]
    fn the_recorder_checks_the_name_and_the_walk_when_a_cached_parent_has_changed() {
        use std::os::unix::fs::symlink;

        // A real parent that becomes a link after it was resolved still shows its leaf as a directory.
        let root = tmp("recorder-stale-parent");
        dir(&root, "nest/credentials-dir", 0o755);
        dir(&root, "other/credentials-dir", 0o755);
        let mut phys = crate::pathutil::Physical::new(&root, &root);
        let spelled = root.join("nest/credentials-dir");
        assert_eq!(phys.locate(&spelled).unwrap().path, spelled);
        let trace = trace_of(&root, &[("nest/credentials-dir", false)]);
        assert_eq!(
            ids(&record_with(&root, &mut phys, &trace)),
            [("nest/credentials-dir", "pd:0755")]
        );
        fs::remove_dir_all(root.join("nest")).unwrap();
        symlink("other", root.join("nest")).unwrap();
        assert_eq!(
            ids(&record_with(&root, &mut phys, &trace)),
            [("nest/credentials-dir", "d")]
        );
        fs::remove_dir_all(root).unwrap();

        // A link that was resolved and became a real parent again is not the place its name was
        // resolved to: the spelled name stays raw, and only the physical one is held.
        let root = tmp("recorder-restored-parent");
        dir(&root, "other/credentials-dir", 0o755);
        symlink("other", root.join("nest")).unwrap();
        let mut phys = crate::pathutil::Physical::new(&root, &root);
        let spelled = root.join("nest/credentials-dir");
        assert_eq!(
            phys.locate(&spelled).unwrap().path,
            root.join("other/credentials-dir")
        );
        fs::remove_file(root.join("nest")).unwrap();
        dir(&root, "nest/credentials-dir", 0o755);
        let trace = trace_of(
            &root,
            &[
                ("nest/credentials-dir", false),
                ("other/credentials-dir", false),
            ],
        );
        assert_eq!(
            ids(&record_with(&root, &mut phys, &trace)),
            [
                ("nest/credentials-dir", "d"),
                ("other/credentials-dir", "pd:0755")
            ]
        );
        fs::remove_dir_all(root).unwrap();
    }
}

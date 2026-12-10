//! Exclusion list. Patterns come from `.stoopignore`, `--ignore`, and defaults.
//!
//! - `name` (no slash): matches any path component called `name`, anywhere.
//! - `a/b` (slash): matches that path, or anything below it, from the root.
//! - `/abs/path`: the same for a path outside the root.
//! - `*` matches within a component, `**` across components, `?` one character.
//!
//! Transient patterns (a CI step's script file, which has a new name on every run)
//! exclude paths like any other, but are never stored with a proof: a proof must
//! describe the same repository state whichever temporary name the run used.

use std::path::Path;

#[derive(Clone)]
pub struct Ignore {
    rules: Vec<Rule>,
    /// Folders excluded by their literal text (`exclude_folder`). Never stored with a proof.
    folders: Vec<Vec<u8>>,
    /// The patterns a proof stores: defaults, file lines and flags, never transient ones.
    patterns: Vec<String>,
}

#[derive(Clone)]
struct Rule {
    pat: Vec<u8>,
    anchored: bool,
}
pub(crate) const FILE_LIMIT: u64 = 1024 * 1024;
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_child(dir: &std::fs::File, name: &mut Vec<u8>) -> Result<std::fs::File, String> {
    name.push(0);
    // Directory entry names cannot contain NUL.
    let result = open_child_cstr(dir, unsafe {
        std::ffi::CStr::from_bytes_with_nul_unchecked(name)
    });
    name.pop();
    result
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_child_cstr(dir: &std::fs::File, name: &std::ffi::CStr) -> Result<std::fs::File, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // The final component must be a directory and cannot be followed through a symlink.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "cannot open a directory without following links: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_root(root: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Component;
    let mut dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|error| format!("cannot open root directory: {error}"))?;
    for component in root.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(name) => {
                dir = open_child(&dir, &mut name.as_bytes().to_vec())?;
            }
            _ => return Err("invalid root directory".into()),
        }
    }
    Ok(dir)
}

/// Read the catalog's ignore file through the root descriptor without following links.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn catalog_ignore(
    root: &Path,
    extra: &[String],
    transient: &[String],
) -> Result<Ignore, String> {
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd};
    let root = root
        .canonicalize()
        .map_err(|error| format!("cannot read root: {error}"))?;
    let directory = open_root(&root)?;
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".stoopignore".as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(Ignore::from_text(None, extra, transient));
        }
        return Err(format!("cannot safely open .stoopignore: {error}"));
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect .stoopignore: {error}"))?;
    if !metadata.is_file() || metadata.len() > crate::ignore::FILE_LIMIT {
        return Err(".stoopignore is not a regular file within the size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(crate::ignore::FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read .stoopignore: {error}"))?;
    if bytes.len() as u64 > crate::ignore::FILE_LIMIT {
        return Err(".stoopignore exceeds the size limit".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ".stoopignore is not UTF-8")?;
    Ok(Ignore::from_text(Some(text), extra, transient))
}

/// Read the ignore file where descriptor-relative opens are unavailable. Links are refused,
/// never followed: the path is checked first and the open itself does not traverse a reparse point.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn catalog_ignore(
    root: &Path,
    extra: &[String],
    transient: &[String],
) -> Result<Ignore, String> {
    use std::io::Read;
    let path = root.join(".stoopignore");
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Ignore::from_text(None, extra, transient));
        }
        Err(error) => return Err(format!("cannot inspect .stoopignore: {error}")),
        Ok(metadata) if is_link(&metadata) => {
            return Err(".stoopignore is not a regular file within the size limit".into());
        }
        Ok(_) => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT: a link swapped in after the check opens as itself and is refused below.
        options.custom_flags(0x0020_0000);
    }
    let file = options
        .open(&path)
        .map_err(|error| format!("cannot safely open .stoopignore: {error}"))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("cannot inspect .stoopignore: {error}"))?;
    if !metadata.is_file() || metadata.len() > crate::ignore::FILE_LIMIT || is_link(&metadata) {
        return Err(".stoopignore is not a regular file within the size limit".into());
    }
    let mut bytes = Vec::new();
    file.take(crate::ignore::FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot read .stoopignore: {error}"))?;
    if bytes.len() as u64 > crate::ignore::FILE_LIMIT {
        return Err(".stoopignore exceeds the size limit".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| ".stoopignore is not UTF-8")?;
    Ok(Ignore::from_text(Some(text), extra, transient))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT: symlinks, junctions and other reparse points.
        metadata.file_attributes() & 0x0000_0400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

const DEFAULTS: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/tmp",
    "/var/tmp",
    "/var/run",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/mtab",
    ".stoop",
];

impl Ignore {
    pub(crate) fn from_text(text: Option<&str>, extra: &[String], transient: &[String]) -> Ignore {
        let mut patterns: Vec<String> = text
            .into_iter()
            .flat_map(str::lines)
            .map(str::to_owned)
            .collect();
        patterns.extend_from_slice(extra);
        Self::new(&patterns, None, transient)
    }

    pub fn new(extra: &[String], file: Option<&Path>, transient: &[String]) -> Ignore {
        let mut rules = Vec::new();
        let mut patterns = Vec::new();
        let mut add = |s: &str, stored: bool| {
            let s = s.trim().trim_end_matches('/');
            if s.is_empty() || s.starts_with('#') {
                return;
            }
            if stored {
                patterns.push(s.to_string());
            }
            rules.push(Rule {
                pat: s.as_bytes().to_vec(),
                anchored: s.contains('/'),
            });
        };
        for d in DEFAULTS {
            add(d, true);
        }
        if let Some(f) = file {
            if let Ok(text) = std::fs::read_to_string(f) {
                for line in text.lines() {
                    add(line, true);
                }
            }
        }
        for e in extra {
            add(e, true);
        }
        for t in transient {
            add(t, false);
        }
        Ignore {
            rules,
            folders: Vec::new(),
            patterns,
        }
    }

    /// `key` is the root-relative or absolute text from `pathutil::to_key`.
    pub fn is_ignored(&self, key: &str) -> bool {
        self.is_ignored_bytes(key.as_bytes())
    }

    /// Match path bytes without losing non-UTF-8 names from Git directory listings.
    pub(crate) fn is_ignored_bytes(&self, key: &[u8]) -> bool {
        self.rules.iter().any(|rule| rule.matches(key))
            || self.folders.iter().any(|folder| {
                key.starts_with(folder) && (key.len() == folder.len() || key[folder.len()] == b'/')
            })
    }

    /// An unrepresentable path is ignored only when a UTF-8 ancestor proves the exclusion.
    #[cfg(target_os = "linux")]
    pub(crate) fn ignores_utf8_ancestor(&self, root: &Path, path: &Path) -> bool {
        path.ancestors()
            .filter(|ancestor| ancestor.to_str().is_some())
            .any(|ancestor| self.is_ignored(&crate::pathutil::to_key(root, ancestor)))
    }

    /// Excludes a folder and everything below it, matched by its literal text: no trimming, comment or
    /// glob handling, so `#cache`, ` c?che ` and `c?che` are each matched under their own name. Like a
    /// transient pattern, it is never stored with a proof. An empty folder excludes nothing.
    pub fn exclude_folder(&mut self, folder: &str) {
        if !folder.is_empty() {
            self.folders.push(folder.as_bytes().to_vec());
        }
    }

    /// The patterns a proof records. Transient patterns are excluded.
    pub fn patterns(&self) -> Vec<String> {
        self.patterns.clone()
    }

    /// The rules a proof recorded. Transient rules are never stored; they match only the random
    /// per-run names Git does not track, so a listing of tracked names is the same with or without them.
    pub(crate) fn recorded(patterns: Option<&[String]>) -> Ignore {
        Self::new(patterns.unwrap_or(&[]), None, &[])
    }
}

impl Rule {
    fn matches(&self, k: &[u8]) -> bool {
        if self.anchored {
            // The pattern names a path; it also covers everything below it.
            for (i, &b) in k.iter().enumerate() {
                if b == b'/' && i > 0 && glob(&self.pat, &k[..i]) {
                    return true;
                }
            }
            glob(&self.pat, k)
        } else {
            k.split(|&b| b == b'/').any(|c| glob(&self.pat, c))
        }
    }
}

pub fn glob(p: &[u8], s: &[u8]) -> bool {
    // Iterative matcher with backtracking on the last `*` / `**`.
    let (mut pi, mut si) = (0usize, 0usize);
    // (pattern index after the star, string index to retry from, star crosses '/')
    let mut star: Option<(usize, usize, bool)> = None;
    while si < s.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    let cross = p.get(pi + 1) == Some(&b'*');
                    pi += if cross { 2 } else { 1 };
                    star = Some((pi, si, cross));
                    continue;
                }
                b'?' if s[si] != b'/' => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                c if c != b'?' && c == s[si] => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                _ => {}
            }
        }
        match star {
            Some((spi, ssi, cross)) if cross || s[ssi] != b'/' => {
                star = Some((spi, ssi + 1, cross));
                pi = spi;
                si = ssi + 1;
            }
            _ => return false,
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ig(rules: &[&str]) -> Ignore {
        Ignore::new(
            &rules.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            None,
            &[],
        )
    }

    #[test]
    fn byte_names_use_the_same_ignore_rules() {
        let mut ignore = ig(&["node_modules", "app/dist", "*.log", "docs/**/gen"]);
        ignore.exclude_folder("cache/units");
        assert!(!ignore.is_ignored_bytes(b"src/\xff.txt"));
        assert!(ignore.is_ignored_bytes(b"src/\xff.log"));
        assert!(ignore.is_ignored_bytes(b"app/dist/\xff"));
        assert!(ignore.is_ignored_bytes(b"cache/units/\xff"));
        for key in [
            "node_modules/x/y.js",
            "app/node_modules/x",
            "app/src/modules.js",
            "app/dist",
            "app/dist/a.js",
            "other/app/dist/a.js",
            "a/b/x.log",
            "a/b/x.txt",
            "docs/a/b/gen/file",
            "docs/a/b/other/file",
            "/proc/self/maps",
            "/etc/resolv.conf",
            ".stoop/proofs/x.json",
            "/etc/passwd",
            "src/main.rs",
            "cache/units/x",
            "cache/units2/x",
        ] {
            assert_eq!(
                ignore.is_ignored(key),
                ignore.is_ignored_bytes(key.as_bytes()),
                "{key}"
            );
        }
    }

    #[test]
    fn component_names_match_anywhere() {
        let i = ig(&["node_modules"]);
        assert!(i.is_ignored("node_modules/x/y.js"));
        assert!(i.is_ignored("app/node_modules/x"));
        assert!(!i.is_ignored("app/src/modules.js"));
    }

    #[test]
    fn slash_patterns_are_anchored_and_cover_children() {
        let i = ig(&["app/dist"]);
        assert!(i.is_ignored("app/dist"));
        assert!(i.is_ignored("app/dist/a.js"));
        assert!(!i.is_ignored("other/app/dist/a.js"));
    }

    #[test]
    fn globs() {
        let i = ig(&["*.log", "docs/**/gen"]);
        assert!(i.is_ignored("a/b/x.log"));
        assert!(!i.is_ignored("a/b/x.txt"));
        assert!(i.is_ignored("docs/a/b/gen/file"));
        assert!(!i.is_ignored("docs/a/b/other/file"));
    }

    #[test]
    fn defaults_cover_volatile_system_paths() {
        let i = ig(&[]);
        assert!(i.is_ignored("/proc/self/maps"));
        assert!(i.is_ignored("/etc/resolv.conf"));
        assert!(i.is_ignored(".stoop/proofs/x.json"));
        assert!(!i.is_ignored("/etc/passwd"));
        assert!(!i.is_ignored("src/main.rs"));
    }

    #[test]
    fn transient_patterns_exclude_but_are_never_stored() {
        let i = Ignore::new(&["target".to_string()], None, &["step-7f3.sh".to_string()]);
        assert!(i.is_ignored("step-7f3.sh"));
        assert!(i.is_ignored("target/debug/x"));
        let stored = i.patterns();
        assert!(stored.iter().any(|p| p == "target"));
        assert!(stored.iter().any(|p| p == "/tmp"));
        assert!(!stored.iter().any(|p| p.contains("step-7f3")));
    }

    #[test]
    fn an_excluded_folder_is_matched_by_its_literal_text() {
        let mut i = ig(&[]);
        i.exclude_folder("#cache/units/v1");
        i.exclude_folder(" c?che /units/v1");
        i.exclude_folder("c?che/units/v1");
        i.exclude_folder("/work/#store/units/v1");
        assert!(i.is_ignored("#cache/units/v1"));
        assert!(i.is_ignored("#cache/units/v1/.x.scratch/changed"));
        assert!(!i.is_ignored("#cache/units/v10/x"));
        assert!(i.is_ignored(" c?che /units/v1/x"));
        assert!(i.is_ignored("c?che/units/v1/x"));
        assert!(!i.is_ignored("cache/units/v1/x"));
        assert!(!i.is_ignored("c?che/units/v1x"));
        assert!(i.is_ignored("/work/#store/units/v1/x"));
        assert!(i.patterns().iter().all(|p| !p.contains("units/v1")));
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use crate::capture_guard::Guard;

// Bound both the number of filesystem operations and the in-memory index.
const MAX_ENTRIES: usize = 16_384;
const BLOCK: usize = 512;

struct Item<'a> {
    path: String,
    dir: bool,
    executable: bool,
    data: &'a [u8],
}

fn field(bytes: &[u8]) -> Result<&[u8], String> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if bytes[end..].iter().any(|b| *b != 0) {
        return Err("invalid tar string field".into());
    }
    Ok(&bytes[..end])
}

fn number(bytes: &[u8]) -> Result<u64, String> {
    let mut n = 0u64;
    let mut started = false;
    let mut ended = false;
    for &b in bytes {
        match b {
            b' ' | 0 if !started => {}
            b' ' | 0 => ended = true,
            b'0'..=b'7' if !ended => {
                started = true;
                n = n
                    .checked_mul(8)
                    .and_then(|n| n.checked_add(u64::from(b - b'0')))
                    .ok_or("tar number overflow")?;
            }
            _ => return Err("invalid tar number".into()),
        }
    }
    Ok(n)
}

pub(super) fn valid_path(path: &str) -> bool {
    crate::gha::actions::valid_path(path)
        && path.len() <= 4096
        && path.split('/').count() <= 64
        && path.split('/').all(|part| {
            part.len() <= 255
                && !part.starts_with('-')
                && !part.ends_with('.')
                && !part.eq_ignore_ascii_case(".git")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

fn parse<'a>(raw: &'a [u8], roots: &[String]) -> Result<Vec<Item<'a>>, String> {
    if raw.len() > super::MAX_OUTPUTS {
        return Err("output archive exceeds size limit".into());
    }
    if roots.is_empty() {
        return if raw.is_empty() {
            Ok(Vec::new())
        } else {
            Err("unexpected output archive".into())
        };
    }
    if !raw.len().is_multiple_of(BLOCK) {
        return Err("truncated output archive".into());
    }
    let mut result = Vec::new();
    let mut names = BTreeSet::new();
    let mut aliases = BTreeMap::<String, String>::new();
    let mut path_budget = super::MAX_OUTPUTS;
    let mut root_seen = BTreeSet::new();
    let mut offset = 0usize;
    let mut ended = false;
    let mut header_count = 0usize;
    let mut long_name: Option<String> = None;
    while offset + BLOCK <= raw.len() {
        let header = &raw[offset..offset + BLOCK];
        if header.iter().all(|b| *b == 0) {
            if offset + 2 * BLOCK > raw.len() || raw[offset..].iter().any(|b| *b != 0) {
                return Err("invalid tar terminator".into());
            }
            ended = true;
            break;
        }
        header_count += 1;
        if header_count > MAX_ENTRIES {
            return Err("too many output entries".into());
        }
        let sum: u64 = header
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u64::from(*b)
                }
            })
            .sum();
        if number(&header[148..156])? != sum {
            return Err("bad tar checksum".into());
        }
        let magic = &header[257..263];
        if magic != b"ustar\0" && magic != b"ustar " {
            return Err("unsupported tar format".into());
        }
        let mode = number(&header[100..108])?;
        if mode > 0o777
            || number(&header[108..116])? > u32::MAX as u64
            || number(&header[116..124])? > u32::MAX as u64
            || number(&header[136..148])? > u32::MAX as u64
        {
            return Err("unreasonable tar metadata".into());
        }
        let size = usize::try_from(number(&header[124..136])?).map_err(|_| "tar size overflow")?;
        if header[156] == b'L' {
            if long_name.is_some() || size == 0 || size > 4096 || magic != b"ustar " {
                return Err("invalid GNU long name".into());
            }
            let start = offset + BLOCK;
            let padded = size.checked_add(BLOCK - 1).ok_or("tar size overflow")? / BLOCK * BLOCK;
            let end = start.checked_add(padded).ok_or("tar size overflow")?;
            if end > raw.len() || raw[start + size - 1] != 0 {
                return Err("truncated GNU long name".into());
            }
            let name = std::str::from_utf8(field(&raw[start..start + size])?)
                .map_err(|_| "invalid GNU long name")?;
            long_name = Some(name.to_owned());
            offset = end;
            continue;
        }
        let dir = match header[156] {
            0 | b'0' => false,
            b'5' => true,
            _ => return Err("output is not a file or directory".into()),
        };
        if dir && size != 0 {
            return Err("directory has contents".into());
        }
        if !field(&header[157..257])?.is_empty() {
            return Err("tar link target is forbidden".into());
        }
        let name =
            std::str::from_utf8(field(&header[..100])?).map_err(|_| "non-ASCII output name")?;
        let prefix = if magic == b"ustar\0" {
            std::str::from_utf8(field(&header[345..500])?).map_err(|_| "non-ASCII output prefix")?
        } else {
            ""
        };
        let path = long_name.take().unwrap_or_else(|| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        });
        let path = if dir {
            path.strip_suffix('/').unwrap_or(&path).to_owned()
        } else {
            path
        };
        if !valid_path(&path) {
            return Err("unsafe output path".into());
        }
        if !roots.iter().any(|root| {
            path == *root || path.strip_prefix(root).is_some_and(|s| s.starts_with('/'))
        }) {
            return Err("output outside declared roots".into());
        }
        if roots.contains(&path) {
            root_seen.insert(path.clone());
        }
        if !names.insert(path.clone()) {
            return Err("duplicate output path".into());
        }
        // A case-insensitive filesystem must not merge distinct components or ancestor paths.
        for (index, _) in path
            .match_indices('/')
            .chain(std::iter::once((path.len(), "")))
        {
            let original = &path[..index];
            let folded = original.to_ascii_lowercase();
            if let Some(previous) = aliases.get(&folded) {
                if previous != original {
                    return Err("output paths alias on macOS".into());
                }
            } else {
                path_budget = path_budget
                    .checked_sub(2 * original.len())
                    .ok_or("output paths exceed metadata limit")?;
                aliases.insert(folded, original.to_owned());
            }
        }
        offset += BLOCK;
        let padded = size.checked_add(BLOCK - 1).ok_or("tar size overflow")? / BLOCK * BLOCK;
        let end = offset.checked_add(padded).ok_or("tar size overflow")?;
        if end > raw.len() || size > super::MAX_OUTPUTS {
            return Err("truncated output file".into());
        }
        result.push(Item {
            path,
            dir,
            executable: mode & 0o111 != 0,
            data: &raw[offset..offset + size],
        });
        offset = end;
    }
    if !ended || long_name.is_some() || root_seen.len() != roots.len() {
        return Err("missing declared output or tar terminator".into());
    }
    let files: BTreeSet<&str> = result
        .iter()
        .filter(|item| !item.dir)
        .map(|item| item.path.as_str())
        .collect();
    for item in &result {
        let mut parent = item.path.as_str();
        while let Some((prefix, _)) = parent.rsplit_once('/') {
            if files.contains(prefix) {
                return Err("file is an output ancestor".into());
            }
            parent = prefix;
        }
    }
    result.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(result)
}

pub(super) fn canonical(raw: &[u8], roots: &[String]) -> Result<Vec<u8>, String> {
    let entries = parse(raw, roots)?;
    if roots.is_empty() {
        return Ok(Vec::new());
    }
    let mut builder = tar::Builder::new(Vec::new());
    for entry in entries {
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(if entry.dir {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        header.set_size(entry.data.len() as u64);
        header.set_mode(if entry.dir || entry.executable {
            0o755
        } else {
            0o644
        });
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_cksum();
        builder
            .append_data(&mut header, &entry.path, Cursor::new(entry.data))
            .map_err(|e| e.to_string())?;
    }
    let bytes = builder.into_inner().map_err(|e| e.to_string())?;
    if bytes.len() > super::MAX_OUTPUTS {
        return Err("canonical outputs exceed size limit".into());
    }
    Ok(bytes)
}

pub(super) fn shareable(bytes: &[u8], roots: &[String], guard: &Arc<Guard>) -> Result<(), String> {
    for entry in parse(bytes, roots)? {
        for (index, _) in entry.path.match_indices('/') {
            let ancestor = &entry.path[..index];
            if let Some(reason) = guard.path_refusal(ancestor, true) {
                return Err(format!("output {ancestor} refused: {reason}"));
            }
        }
        if let Some(reason) = guard.path_refusal(&entry.path, entry.dir) {
            return Err(format!("output {} refused: {reason}", entry.path));
        }
        if !entry.dir {
            if let Some(mut scanner) = guard.scanner(&entry.path) {
                if let Some(reason) = scanner.feed(entry.data) {
                    return Err(format!("output {} refused: {reason}", entry.path));
                }
            }
        }
    }
    Ok(())
}

pub(super) fn restore(bytes: &[u8], roots: &[String], into: &Path) -> Result<(), String> {
    let entries = parse(bytes, roots)?;
    crate::outputs::with_new_directory(into, |stage| {
        for entry in &entries {
            let mut parent = stage.try_clone().map_err(|e| e.to_string())?;
            let mut parts = entry.path.split('/').peekable();
            while let Some(part) = parts.next() {
                if parts.peek().is_some() || entry.dir {
                    parent = crate::outputs::child_dir(&parent, OsStr::new(part))
                        .map_err(|e| e.to_string())?;
                } else {
                    let mut file = crate::outputs::new_file(&parent, OsStr::new(part))
                        .map_err(|e| e.to_string())?;
                    file.write_all(entry.data).map_err(|e| e.to_string())?;
                    file.set_permissions(std::fs::Permissions::from_mode(if entry.executable {
                        0o755
                    } else {
                        0o644
                    }))
                    .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    fn archive(entries: &[(&str, bool, u32, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (name, dir, mode, data) in entries {
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(if *dir {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            });
            h.set_mode(*mode);
            h.set_size(data.len() as u64);
            h.set_uid(0);
            h.set_gid(0);
            h.set_mtime(0);
            h.set_cksum();
            builder
                .append_data(&mut h, name, Cursor::new(*data))
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn temp() -> std::path::PathBuf {
        let base = fs::canonicalize(std::env::temp_dir()).unwrap();
        let path = base.join(format!(
            "stoop-check-outputs-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn canonical_restore_two_roots_and_executable() {
        let raw = archive(&[
            ("dist", true, 0o700, b""),
            ("dist/tool", false, 0o711, b"run"),
            ("report.txt", false, 0o600, b"report"),
        ]);
        let roots = vec!["dist".into(), "report.txt".into()];
        let canonical = canonical(&raw, &roots).unwrap();
        assert_eq!(canonical, self::canonical(&canonical, &roots).unwrap());
        let base = temp();
        let target = base.join("result");
        restore(&canonical, &roots, &target).unwrap();
        assert_eq!(fs::read(target.join("dist/tool")).unwrap(), b"run");
        assert_ne!(
            fs::metadata(target.join("dist/tool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o111,
            0
        );
        assert_eq!(fs::read(target.join("report.txt")).unwrap(), b"report");
        assert!(restore(&canonical, &roots, &target).is_err());
        assert_eq!(fs::read(target.join("report.txt")).unwrap(), b"report");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn refuses_missing_roots_traversal_aliases_and_links() {
        let roots = vec!["dist".to_string()];
        assert!(canonical(&archive(&[("other", false, 0o644, b"")]), &roots).is_err());
        let mut bad = archive(&[("dist/a", false, 0o644, b"")]);
        bad[..100].fill(0);
        bad[..9].copy_from_slice(b"../escape");
        let mut header = tar::Header::from_byte_slice(&bad[..512]).clone();
        header.set_cksum();
        bad[..512].copy_from_slice(header.as_bytes());
        assert_eq!(canonical(&bad, &roots).unwrap_err(), "unsafe output path");
        let aliases = archive(&[
            ("dist", true, 0o755, b""),
            ("dist/A", false, 0o644, b""),
            ("dist/a", false, 0o644, b""),
        ]);
        assert!(canonical(&aliases, &roots).is_err());
        assert!(canonical(
            &archive(&[
                ("dist", true, 0o755, b""),
                ("dist/name.", false, 0o644, b"")
            ]),
            &roots
        )
        .is_err());
        let mut link = archive(&[("dist", false, 0o644, b"")]);
        link[156] = b'2';
        let mut header = tar::Header::from_byte_slice(&link[..512]).clone();
        header.set_cksum();
        link[..512].copy_from_slice(header.as_bytes());
        assert_eq!(
            canonical(&link, &roots).unwrap_err(),
            "output is not a file or directory"
        );
        assert!(canonical(&[], &[]).unwrap().is_empty());
        assert!(canonical(&[0; 1024], &[]).is_err());
    }

    #[test]
    fn sharing_refusal_does_not_prevent_local_restore() {
        let roots = vec!["dist".to_string()];
        let guard = Arc::new(
            Guard::new(
                [("ACCESS_TOKEN".into(), b"example-secret-value".to_vec())],
                None,
                None,
            )
            .unwrap(),
        );
        let raw = archive(&[
            ("dist", true, 0o755, b""),
            ("dist/result", false, 0o644, b"example-secret-value"),
        ]);
        let bytes = canonical(&raw, &roots).unwrap();
        assert!(shareable(&bytes, &roots, &guard).is_err());
        let base = temp();
        restore(&bytes, &roots, &base.join("restored")).unwrap();
        assert_eq!(
            fs::read(base.join("restored/dist/result")).unwrap(),
            b"example-secret-value"
        );
        let named = archive(&[
            ("dist", true, 0o755, b""),
            ("dist/.env", false, 0o644, b"not secret"),
        ]);
        assert!(shareable(&named, &roots, &guard).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn accepts_long_gnu_names_without_weakening_validation() {
        let path = format!(
            "dist/{}/{}/{}",
            "a".repeat(90),
            "b".repeat(90),
            "c".repeat(90)
        );
        let raw = archive(&[("dist", true, 0o755, b""), (&path, false, 0o644, b"long")]);
        let roots = vec!["dist".to_string()];
        let bytes = canonical(&raw, &roots).unwrap();
        let base = temp();
        restore(&bytes, &roots, &base.join("result")).unwrap();
        assert_eq!(fs::read(base.join("result").join(path)).unwrap(), b"long");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn rejects_duplicates_and_untrusted_restore() {
        let roots = vec!["dist".to_string()];
        let raw = archive(&[
            ("dist", true, 0o755, b""),
            ("dist/a", false, 0o644, b"a"),
            ("dist/a", false, 0o644, b"b"),
        ]);
        assert!(canonical(&raw, &roots).is_err());
        let base = temp();
        assert!(restore(&raw, &roots, &base.join("result")).is_err());
        assert!(!base.join("result").exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn refuses_symlinked_destination_parent() {
        let base = temp();
        fs::create_dir(base.join("real")).unwrap();
        symlink(base.join("real"), base.join("link")).unwrap();
        let roots = vec!["file".to_string()];
        let bytes = archive(&[("file", false, 0o644, b"safe")]);
        assert!(restore(&bytes, &roots, &base.join("link/result")).is_err());
        assert!(!base.join("real/result").exists());
        fs::remove_dir_all(base).unwrap();
    }
}

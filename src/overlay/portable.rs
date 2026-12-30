//! Portable recording: a macOS run whose proof a Linux planner may trust.
//!
//! `STOOP_PORTABLE` names a UTF-8 file listing, one absolute path per line, the executables outside
//! the observed roots that the command may run. While it is set, every `stoop sh` and `stoop run`
//! command runs in full (no proof is replayed), and the run records only what behaves the same on
//! Linux:
//!
//! - a name looked up inside an observed root matches the on-disk name byte for byte, so another
//!   spelling is absent, as it is on a case-sensitive filesystem;
//! - creating or renaming onto a name that differs only by spelling refuses the proof;
//! - reading or writing a native binary inside a root refuses the proof;
//! - the command runs under `sandbox-exec`, with no network beyond loopback and no program outside
//!   the list and the observed roots.
//!
//! A pre-launch refusal does not run the command. Later refusals store no proof.
//! The sandbox reports nothing to stoop, so a command that survives a denial is still recorded.

use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const ENV: &str = "STOOP_PORTABLE";
/// Starts every refusal this mode makes, so it is reported under its own name.
pub(crate) const REFUSED: &str = "portable pass refused: ";
/// How much of a file says whether it is a native binary.
pub(crate) const HEAD: usize = 64;

/// The allowed executables, and what the command may read and write when the list confines it.
struct Config {
    allowed: Vec<PathBuf>,
    /// `name@version` of each package whose native binaries may be read.
    native: Vec<String>,
    /// Where each package let through is listed. With it, the families stoop knows may be read
    /// too: whoever reads the list checks them.
    report: Option<PathBuf>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    confine: Option<Confine>,
}

#[cfg(unix)]
type Confine = super::confine::Confine;
#[cfg(not(unix))]
#[derive(Default)]
#[allow(dead_code)]
struct Confine {
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
}

static CONFIG: OnceLock<Option<Result<Config, String>>> = OnceLock::new();

/// Reads `STOOP_PORTABLE` and removes it, so no command sees it and no proof takes it as an input.
/// Called before any thread or child exists.
pub(crate) fn capture_env() {
    let value = std::env::var_os(ENV);
    std::env::remove_var(ENV);
    let _ = CONFIG.set(value.map(|list| load(Path::new(&list))));
}

pub(crate) fn active() -> bool {
    CONFIG.get().is_some_and(Option::is_some)
}

/// Mark a completed sandbox launch in the report controlled by the observer.
#[cfg(target_os = "macos")]
pub(crate) fn report_started() -> io::Result<()> {
    let Some(Some(Ok(config))) = CONFIG.get() else {
        return Err(io::Error::other(
            "portable pass refused: invalid sandbox configuration",
        ));
    };
    let Some(report) = &config.report else {
        return Ok(());
    };
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(report)?;
    io::Write::write_all(&mut file, b"ran\n")
}

/// One absolute executable path per line. `read PATH` and `write PATH` lines also confine the
/// command's files to the system folders and those paths. `native NAME@VERSION` lines allow
/// reading that package's native binaries. A `report PATH` line also allows the native families
/// stoop knows and appends every package let through to that file.
fn load(list: &Path) -> Result<Config, String> {
    if !cfg!(target_os = "macos") {
        return Err("portable recording is only supported on macOS".into());
    }
    if !list.is_absolute() {
        return Err(format!(
            "{ENV} must be the absolute path of the allowed-executable list"
        ));
    }
    let text = std::fs::read_to_string(list)
        .map_err(|e| format!("cannot read the allowed list {}: {e}", list.display()))?;
    let mut allowed = Vec::new();
    let mut confine: Option<Confine> = None;
    let mut native = Vec::new();
    let mut report = None;
    for line in text.lines().filter(|line| !line.is_empty()) {
        if let Some(package) = line.strip_prefix("native ") {
            native.push(package.to_owned());
            continue;
        }
        if let Some(path) = line.strip_prefix("report ") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(format!("the allowed list has a relative path: {line}"));
            }
            report = Some(path);
            continue;
        }
        let (kind, text) = if let Some(path) = line.strip_prefix("read ") {
            (Some(false), path)
        } else if let Some(path) = line.strip_prefix("write ") {
            (Some(true), path)
        } else {
            (None, line)
        };
        let path = Path::new(text);
        if !path.is_absolute() {
            return Err(format!("the allowed list has a relative path: {line}"));
        }
        // The sandbox matches the file a link names. A path that does not exist allows nothing.
        let Ok(real) = std::fs::canonicalize(path) else {
            continue;
        };
        match kind {
            None => allowed.push(real),
            Some(false) => confine.get_or_insert_with(Default::default).read.push(real),
            Some(true) => confine
                .get_or_insert_with(Default::default)
                .write
                .push(real),
        }
    }
    Ok(Config {
        allowed,
        native,
        report,
        confine,
    })
}

/// The installed package a file belongs to: the folder after the last `node_modules` in its
/// path (two for a scope), and how many folders lie between that folder and the file.
pub(crate) fn package_of(path: &Path) -> Option<(String, usize)> {
    let parts: Vec<&str> = path
        .components()
        .map(|part| part.as_os_str().to_str())
        .collect::<Option<_>>()?;
    let first = parts.iter().rposition(|part| *part == "node_modules")? + 1;
    let length = if parts.get(first)?.starts_with('@') {
        2
    } else {
        1
    };
    // The file itself follows the package folder.
    let below = parts.len().checked_sub(first + length + 1)?;
    Some((parts[first..first + length].join("/"), below))
}

/// `name@version` from a package's `package.json`, when the folder is that package.
pub(crate) fn package_version(folder: &str, manifest: &[u8]) -> Option<String> {
    let manifest: serde_json::Value = serde_json::from_slice(manifest).ok()?;
    let name = manifest["name"].as_str()?;
    let version = manifest["version"].as_str()?;
    (name == folder).then(|| format!("{name}@{version}"))
}

/// Whether the list allows reading the native binaries of this `name@version`. One that is let
/// through is reported first, when a report is wanted.
#[cfg(unix)]
pub(crate) fn allow_native(package: &str, path: &Path, file: &std::fs::File) -> bool {
    let Some(Some(Ok(config))) = CONFIG.get() else {
        return false;
    };
    let listed = config.native.iter().any(|p| p == package);
    let Some(report) = &config.report else {
        return listed;
    };
    let family = || {
        package
            .rsplit_once('@')
            .is_some_and(|(name, _)| crate::ci::portable::sibling(name, "linux/x86_64").is_some())
    };
    if !(listed || family()) || package.contains(char::is_control) {
        return false;
    }
    let Some(path) = path
        .to_str()
        .filter(|path| !path.contains(char::is_control))
    else {
        return false;
    };
    let Ok(hash) = native_hash(file) else {
        return false;
    };
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(report)
        .and_then(|mut file| {
            io::Write::write_all(
                &mut file,
                format!("native\t{hash}\t{package}\t{path}\n").as_bytes(),
            )
        })
        .is_ok()
}

/// Hash the observed descriptor without changing the command's file position.
#[cfg(unix)]
fn native_hash(file: &std::fs::File) -> io::Result<blake3::Hash> {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let before = file.metadata()?;
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0; 64 * 1024];
    let mut offset = 0_u64;
    loop {
        let count = file.read_at(&mut buffer, offset)?;
        if count == 0 {
            let after = file.metadata()?;
            if before.dev() != after.dev()
                || before.ino() != after.ino()
                || before.len() != after.len()
                || before.mtime() != after.mtime()
                || before.mtime_nsec() != after.mtime_nsec()
                || before.ctime() != after.ctime()
                || before.ctime_nsec() != after.ctime_nsec()
            {
                return Err(io::Error::other("native file changed while hashing"));
            }
            return Ok(hasher.finalize());
        }
        hasher.update(&buffer[..count]);
        offset = offset
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::other("native file is too large"))?;
    }
}

/// What a file that starts with `head` is, when it only runs on one platform.
fn native_format(head: &[u8]) -> Option<&'static str> {
    let magic: [u8; 4] = head.get(..4)?.try_into().ok()?;
    let count = |big: bool| {
        let bytes: [u8; 4] = head.get(4..8)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    };
    // A Java class starts like a fat Mach-O; its version there is 45 or more.
    let fat = |big| count(big).is_some_and(|n| n < 43);
    match magic {
        [0x7f, b'E', b'L', b'F'] => Some("ELF"),
        [0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe] => Some("Mach-O"),
        [0xca, 0xfe, 0xba, 0xbe | 0xbf] if fat(true) => Some("Mach-O"),
        [0xbe | 0xbf, 0xba, 0xfe, 0xca] if fat(false) => Some("Mach-O"),
        // Text may start with these two letters; a PE header holds zero bytes.
        [b'M', b'Z', ..] if head.iter().take(HEAD).any(|&byte| byte == 0) => Some("PE"),
        _ => None,
    }
}

/// Why a file the command used refuses the proof. `head` is its first bytes, `package` the
/// installed package it belongs to.
pub(crate) fn native_reason(
    used: &str,
    path: &Path,
    head: &[u8],
    package: Option<&str>,
) -> Option<String> {
    let what = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("node"))
    {
        "native Node addon"
    } else {
        match native_format(head)? {
            "ELF" => "ELF binary",
            "PE" => "PE binary",
            _ => "Mach-O binary",
        }
    };
    let of = package.map_or_else(String::new, |package| format!(" of {package}"));
    Some(format!("it {used} a {what}{of}: {}", path.display()))
}

/// Whether the file system stores `path`, resolved from `dir`, under exactly `name`. A false answer
/// is confirmed by the caller against the directory: a mount point reports its volume's name.
#[cfg(target_os = "macos")]
pub(crate) fn stored_as(
    dir: std::os::fd::RawFd,
    path: &std::ffi::CStr,
    name: &[u8],
) -> io::Result<bool> {
    // A length, one attribute reference, then the name with its terminator.
    #[repr(C, align(4))]
    struct Reply([u8; 12 + 1024]);
    let mut reply = Reply([0; 12 + 1024]);
    let mut wanted: libc::attrlist = unsafe { std::mem::zeroed() };
    wanted.bitmapcount = libc::ATTR_BIT_MAP_COUNT;
    wanted.commonattr = libc::ATTR_CMN_NAME;
    if unsafe {
        libc::getattrlistat(
            dir,
            path.as_ptr(),
            std::ptr::addr_of_mut!(wanted).cast(),
            reply.0.as_mut_ptr().cast(),
            reply.0.len(),
            libc::FSOPT_NOFOLLOW as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let word = |at: usize| {
        let mut bytes = [0; 4];
        bytes.copy_from_slice(&reply.0[at..at + 4]);
        u32::from_ne_bytes(bytes)
    };
    // The reference's offset counts from the reference itself, which follows the length.
    let start = 4 + word(4) as usize;
    let length = (word(8) as usize).saturating_sub(1);
    let stored = reply
        .0
        .get(start..start + length)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    Ok(stored == name)
}

/// `symlink_metadata` as a case-sensitive filesystem answers it, while this mode is on. For the
/// checks made after the run, on real paths: only the last name can be spelled another way, since
/// the command reached every folder above it by its stored name.
pub(crate) fn symlink_metadata(path: &Path) -> io::Result<Metadata> {
    let metadata = std::fs::symlink_metadata(path)?;
    #[cfg(target_os = "macos")]
    if active() {
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            use std::os::unix::ffi::OsStrExt;
            let full = std::ffi::CString::new(path.as_os_str().as_bytes())?;
            if !stored_as(libc::AT_FDCWD, &full, name.as_bytes())? {
                let mut listed = false;
                for entry in std::fs::read_dir(parent)? {
                    listed |= entry?.file_name() == name;
                }
                if !listed {
                    return Err(io::ErrorKind::NotFound.into());
                }
            }
        }
    }
    Ok(metadata)
}

/// `argv` wrapped so that it runs under the sandbox, or why it cannot: the command then runs as it
/// would without this mode, and nothing is recorded. Only the command is wrapped, never stoop.
#[cfg(target_os = "macos")]
pub(crate) fn sandbox(
    argv: &[std::ffi::OsString],
    cwd: &Path,
    roots: &[PathBuf],
) -> Result<Vec<std::ffi::OsString>, String> {
    const SANDBOX: &str = "/usr/bin/sandbox-exec";
    let config = match CONFIG.get() {
        Some(Some(Ok(config))) => config,
        Some(Some(Err(reason))) => return Err(reason.clone()),
        _ => return Err(format!("{ENV} was not read")),
    };
    let roots = roots
        .iter()
        .map(std::fs::canonicalize)
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("cannot resolve an observed root: {e}"))?;
    let program = argv.first().ok_or("no command")?;
    let resolved = resolve(program, cwd)
        .ok_or_else(|| format!("cannot find {}", Path::new(program).display()))?;
    // `sandbox-exec` fails the command when its program is not allowed, so look first.
    if !config.allowed.contains(&resolved) && !roots.iter().any(|root| resolved.starts_with(root)) {
        return Err(format!("{} is not in the allowed list", resolved.display()));
    }
    let profile = profile(config, &roots)?;
    // Inside another sandbox this cannot be applied, and the command would fail in its place.
    let applies = std::process::Command::new(SANDBOX)
        .arg("-p")
        .arg(format!(
            "{profile}(allow process-exec* (literal \"/usr/bin/true\"))"
        ))
        .arg("/usr/bin/true")
        .output()
        .is_ok_and(|out| out.status.success());
    if !applies {
        return Err("sandbox-exec cannot apply the profile here".into());
    }
    let mut wrapped = vec![SANDBOX.into(), "-p".into(), profile.into()];
    wrapped.extend_from_slice(argv);
    Ok(wrapped)
}

/// The file `execvp` would run for `program`.
#[cfg(target_os = "macos")]
fn resolve(program: &std::ffi::OsStr, cwd: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |path: PathBuf| {
        std::fs::metadata(&path)
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .then(|| std::fs::canonicalize(path).ok())
            .flatten()
    };
    if program.as_encoded_bytes().contains(&b'/') {
        return runnable(cwd.join(program));
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .find_map(|dir| runnable(cwd.join(dir).join(program)))
}

/// Loopback TCP and UDP, local sockets under the roots and the temporary folders (tools talk to
/// their own workers there), and no other network. Name lookups go through a local socket that
/// stays closed; `localhost` resolves without it.
#[cfg(target_os = "macos")]
fn profile(config: &Config, roots: &[PathBuf]) -> Result<String, String> {
    fn quoted(path: &Path) -> Result<String, String> {
        let text = path
            .to_str()
            .ok_or_else(|| format!("a path is not valid UTF-8: {}", path.display()))?;
        Ok(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }
    let mut programs = String::new();
    let mut local = String::new();
    let mut remote = String::new();
    for root in roots {
        programs.push_str(&format!(" (subpath {})", quoted(root)?));
    }
    for program in &config.allowed {
        programs.push_str(&format!(" (literal {})", quoted(program)?));
    }
    let mut files = String::new();
    // A confined command talks to sockets only where it may write. The rest of the temporary
    // folders holds agent sockets that sign with the developer's keys.
    let temporary = match &config.confine {
        None => vec![std::env::temp_dir(), PathBuf::from("/private/tmp")],
        Some(confine) => {
            let mut confine = super::confine::Confine {
                read: confine.read.clone(),
                write: confine.write.clone(),
            };
            confine.write.extend_from_slice(roots);
            files = confine.file_rules()?;
            confine.write
        }
    };
    for folder in roots.iter().cloned().chain(
        temporary
            .iter()
            .filter_map(|t| std::fs::canonicalize(t).ok()),
    ) {
        let folder = quoted(&folder)?;
        local.push_str(&format!(" (local unix-socket (subpath {folder}))"));
        remote.push_str(&format!(" (remote unix-socket (subpath {folder}))"));
    }
    Ok(format!(
        "(version 1)(allow default)(deny network*)\
         (allow network-bind network-inbound (local ip \"localhost:*\"){local})\
         (allow network-outbound (remote ip \"localhost:*\"){remote})\
         (deny process-exec*)(allow process-exec*{programs}){files}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn native_hash_uses_all_bytes_without_changing_position() {
        use std::io::{Seek, SeekFrom, Write};
        let path = std::env::temp_dir().join(format!("stoop-native-hash-{}", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        file.write_all(&vec![7; 100_000]).unwrap();
        drop(file);
        let mut file = std::fs::File::open(&path).unwrap();
        file.seek(SeekFrom::Start(5)).unwrap();
        assert_eq!(native_hash(&file).unwrap(), blake3::hash(&vec![7; 100_000]));
        assert_eq!(file.stream_position().unwrap(), 5);
        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn native_binaries_are_told_from_files_that_only_look_like_them() {
        let fat = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        let class = [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65];
        for head in [
            &[0xcf, 0xfa, 0xed, 0xfe][..],
            b"\x7fELF\x02",
            b"MZ\x90\0",
            &fat,
        ] {
            assert!(native_format(head).is_some(), "{head:x?}");
        }
        for head in [
            &class[..],
            b"MZ is the start of this note",
            b"#!/bin/sh\n",
            b"MZ",
        ] {
            assert!(native_format(head).is_none(), "{head:x?}");
        }
    }
}

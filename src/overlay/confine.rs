//! Keeps code from a checked out branch away from the files of the developer who
//! runs `stoop pass record`: it reads the system, the installed toolchains and
//! the recording's scratch folders, and writes only the scratch folders.
//!
//! macOS applies this with `sandbox-exec`, Linux with Landlock.

use std::path::{Path, PathBuf};
use std::process::Command;

/// What a confined command may touch besides the system folders.
#[derive(Debug, Default)]
pub(crate) struct Confine {
    pub read: Vec<PathBuf>,
    /// Readable too.
    pub write: Vec<PathBuf>,
}

/// The folders `program`, found in a `PATH` folder, needs to run. An install
/// prefix holds `bin` and its libraries, but `~/.cargo` or `~/.local` also hold
/// credentials and state, so those only open `bin`.
fn toolchain(folder: &Path, home: &[PathBuf]) -> Option<PathBuf> {
    // A folder that contains the home folder would open all of it.
    if home.iter().any(|home| home.starts_with(folder)) {
        return None;
    }
    let prefix = (folder.file_name().is_some_and(|name| name == "bin"))
        .then(|| folder.parent())
        .flatten()
        .filter(|prefix| {
            !home
                .iter()
                .any(|home| home.starts_with(prefix) || prefix.parent() == Some(home.as_path()))
        });
    Some(prefix.unwrap_or(folder).to_path_buf())
}

/// The account's home folder, whatever `HOME` says.
fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buffer = vec![0_u8; 16 * 1024];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, and `pw_dir` points into `buffer`.
    let status = unsafe {
        libc::getpwuid_r(
            libc::getuid(),
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() || entry.pw_dir.is_null() {
        return None;
    }
    // SAFETY: a successful lookup leaves a NUL-terminated string.
    let dir = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
    Some(std::ffi::OsString::from_vec(dir.to_bytes().to_vec()).into())
}

/// The toolchain folders behind every `PATH` entry and behind each of `programs`,
/// where those are links into another folder.
pub(crate) fn toolchains(programs: &[PathBuf]) -> Vec<PathBuf> {
    let home: Vec<PathBuf> = [account_home(), std::env::var_os("HOME").map(PathBuf::from)]
        .into_iter()
        .flatten()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .collect();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut folders: Vec<PathBuf> = std::env::split_paths(&path)
        .filter(|folder| folder.is_absolute())
        .filter_map(|folder| std::fs::canonicalize(folder).ok())
        .chain(programs.iter().filter_map(|program| {
            Some(std::fs::canonicalize(program).ok()?.parent()?.to_path_buf())
        }))
        .filter_map(|folder| toolchain(&folder, &home))
        .collect();
    folders.sort();
    folders.dedup();
    folders
}

#[cfg(target_os = "macos")]
const SANDBOX: &str = "/usr/bin/sandbox-exec";

#[cfg(target_os = "macos")]
impl Confine {
    fn quoted(path: &Path) -> Result<String, String> {
        let text = std::fs::canonicalize(path)
            .map_err(|e| format!("cannot resolve {}: {e}", path.display()))?;
        let text = text
            .to_str()
            .ok_or_else(|| format!("a path is not valid UTF-8: {}", path.display()))?;
        Ok(format!(
            "\"{}\"",
            text.replace('\\', "\\\\").replace('"', "\\\"")
        ))
    }

    /// The file rules of a sandbox profile. Later rules win over earlier ones.
    pub(crate) fn file_rules(&self) -> Result<String, String> {
        // `xcrun`, behind `/usr/bin/git`, keeps one cache file in the temporary folder.
        const XCRUN: &str = r##"(regex #"^/private/var/folders/[^/]+/[^/]+/[CT]/xcrun_db")"##;
        let mut read = String::new();
        let mut write = String::new();
        for folder in &self.read {
            read.push_str(&format!(" (subpath {})", Self::quoted(folder)?));
        }
        for folder in &self.write {
            let folder = Self::quoted(folder)?;
            read.push_str(&format!(" (subpath {folder})"));
            write.push_str(&format!(" (subpath {folder})"));
        }
        Ok(format!(
            "(deny file-read-data file-read-xattr)\
             (allow file-read-data file-read-xattr (literal \"/\") (subpath \"/usr\") \
             (subpath \"/bin\") (subpath \"/sbin\") (subpath \"/opt\") (subpath \"/System\") \
             (subpath \"/Library\") (subpath \"/Applications\") (subpath \"/private/etc\") \
             (subpath \"/private/var/db\") (subpath \"/private/var/select\") (subpath \"/dev\") \
             {XCRUN}{read})\
             (deny file-write*)\
             (allow file-write* (literal \"/dev/null\") (literal \"/dev/zero\") \
             (literal \"/dev/dtracehelper\") (subpath \"/dev/fd\") (regex #\"^/dev/tty\") \
             {XCRUN}{write})\
             (deny mach-lookup (global-name \"com.apple.SecurityServer\") \
             (global-name \"com.apple.securityd.xpc\"))"
        ))
    }

    /// `program` confined. The caller sets arguments and environment on the result.
    pub(crate) fn command(&self, program: &str) -> Result<Command, String> {
        let mut unix = String::new();
        for folder in &self.write {
            unix.push_str(&format!(
                " (remote unix-socket (subpath {}))",
                Self::quoted(folder)?
            ));
        }
        // An agent socket signs with the developer's keys without reading them.
        let profile = format!(
            "(version 1)(allow default){}(deny network-outbound (remote unix-socket))\
             (allow network-outbound (remote unix-socket (path-literal \
             \"/private/var/run/mDNSResponder\")){unix})",
            self.file_rules()?
        );
        let applies = Command::new(SANDBOX)
            .args(["-p", &profile, "/usr/bin/true"])
            .output()
            .is_ok_and(|out| out.status.success());
        if !applies {
            return Err(
                "cannot isolate preparation: sandbox-exec cannot apply a profile here".into(),
            );
        }
        let mut command = Command::new(SANDBOX);
        command.args(["-p", &profile, program]);
        Ok(command)
    }
}

#[cfg(target_os = "linux")]
mod landlock {
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;

    const EXECUTE: u64 = 1;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    const READ_DIR: u64 = 1 << 3;
    /// Removing and creating entries of every kind, bits 4 to 12.
    const CHANGE_DIR: u64 = 0x1ff0;
    const REFER: u64 = 1 << 13;
    const TRUNCATE: u64 = 1 << 14;
    pub(super) const READ: u64 = EXECUTE | READ_FILE | READ_DIR;
    pub(super) const WRITE: u64 = READ | WRITE_FILE | CHANGE_DIR | REFER | TRUNCATE;

    #[repr(C, packed)]
    struct Beneath {
        allowed: u64,
        parent: i32,
    }

    pub(super) fn ruleset(rules: &[(&Path, u64)]) -> io::Result<OwnedFd> {
        // SAFETY: the version query takes a null attribute and size zero.
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<u64>(),
                0_usize,
                1_u32,
            )
        };
        if abi < 1 {
            return Err(io::Error::last_os_error());
        }
        let mut handled = EXECUTE | WRITE_FILE | READ_FILE | READ_DIR | CHANGE_DIR;
        if abi >= 2 {
            handled |= REFER;
        }
        if abi >= 3 {
            handled |= TRUNCATE;
        }
        // SAFETY: the attribute is the one `u64` of the first ruleset ABI.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                &handled as *const u64,
                std::mem::size_of::<u64>(),
                0_u32,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor owned by nothing else.
        let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        for &(path, access) in rules {
            let file: File = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_PATH)
                .open(path)
            {
                Ok(file) => file,
                // A system folder this distribution lacks allows nothing.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let mut allowed = access & handled;
            if !file.metadata()?.is_dir() {
                allowed &= EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE;
            }
            let rule = Beneath {
                allowed,
                parent: file.as_raw_fd(),
            };
            // SAFETY: a path-beneath rule over an open descriptor.
            if unsafe {
                libc::syscall(
                    libc::SYS_landlock_add_rule,
                    ruleset.as_raw_fd(),
                    1_u32,
                    &rule as *const Beneath,
                    0_u32,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(ruleset)
    }
}

#[cfg(target_os = "linux")]
impl Confine {
    /// `program` confined. The caller sets arguments and environment on the result.
    pub(crate) fn command(&self, program: &str) -> Result<Command, String> {
        use std::io;
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        const SYSTEM: &[&str] = &[
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib32",
            "/lib64",
            "/etc",
            "/opt",
            "/nix",
            "/proc",
            "/sys",
            "/run/systemd/resolve",
        ];
        let mut rules: Vec<(&Path, u64)> = SYSTEM
            .iter()
            .map(|path| (Path::new(*path), landlock::READ))
            .collect();
        rules.extend(
            self.read
                .iter()
                .map(|path| (path.as_path(), landlock::READ)),
        );
        rules.extend(
            self.write
                .iter()
                .map(|path| (path.as_path(), landlock::WRITE)),
        );
        rules.push((Path::new("/dev"), landlock::WRITE));
        let ruleset = landlock::ruleset(&rules)
            .map_err(|e| format!("cannot isolate preparation: Landlock is unavailable: {e}"))?;
        let mut command = Command::new(program);
        // SAFETY: only `prctl` and one system call run between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0_u32)
                        != 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Ok(command)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl Confine {
    pub(crate) fn command(&self, _program: &str) -> Result<Command, String> {
        Err("cannot isolate preparation on this platform".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_toolchain_never_opens_a_folder_that_holds_more_than_tools() {
        let home = vec![PathBuf::from("/home/dev")];
        let open = |folder: &str| toolchain(Path::new(folder), &home);
        assert_eq!(
            open("/home/dev/.local/share/mise/installs/node/22.0.0/bin"),
            Some(PathBuf::from(
                "/home/dev/.local/share/mise/installs/node/22.0.0"
            ))
        );
        for bin in [
            "/home/dev/.cargo/bin",
            "/home/dev/.local/bin",
            "/home/dev/bin",
        ] {
            assert_eq!(open(bin), Some(PathBuf::from(bin)));
        }
        assert_eq!(open("/home/dev"), None);
        assert_eq!(open("/home"), None);
    }
}

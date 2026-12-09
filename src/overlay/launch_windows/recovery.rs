//! Persistent recovery markers for per-run drive mappings.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use super::mapping;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn marker(root: &Path) -> io::Result<PathBuf> {
    let name = root
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "root has no name"))?;
    let mut filename = OsString::from(".");
    filename.push(name);
    filename.push(".stoop-overlay-marker");
    Ok(root.with_file_name(filename))
}

/// Create the marker before mapping so a crash cannot leave an unknown drive.
pub(super) fn mark(root: &Path, drive: &str, remote: &str) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker(root)?)?;
    write!(file, "{}\n{}\n{}\n", std::process::id(), drive, remote)?;
    file.sync_all()
}

fn process_alive(pid: u32) -> io::Result<bool> {
    let handle = unsafe { OpenProcess(0x0010_0000, 0, pid) };
    if handle.is_null() {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(87) {
            Ok(false)
        } else {
            Err(err)
        };
    }
    let state = unsafe { WaitForSingleObject(handle, 0) };
    unsafe { CloseHandle(handle) };
    match state {
        0 => Ok(false),
        258 => Ok(true),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Disconnect only the mapping recorded in this root's marker.
pub(super) fn restore(root: &Path, owner_is_dead: bool) -> io::Result<()> {
    let marker = marker(root)?;
    let mut data = String::new();
    match fs::File::open(&marker) {
        Ok(mut file) => {
            file.read_to_string(&mut data)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let mut lines = data.lines();
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid overlay recovery marker",
        )
    };
    let pid: u32 = lines
        .next()
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let drive = lines.next().ok_or_else(invalid)?;
    let remote = lines.next().ok_or_else(invalid)?;
    if lines.next().is_some()
        || drive.len() != 2
        || !drive.as_bytes()[0].is_ascii_alphabetic()
        || !drive.ends_with(':')
        || !remote.starts_with("\\\\127.")
    {
        return Err(invalid());
    }
    if !owner_is_dead && process_alive(pid)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "observed root is in use by another launcher",
        ));
    }
    super::runner::guard_debug(format_args!("disconnecting {drive} from {remote}"));
    mapping::disconnect(OsStr::new(drive), OsStr::new(remote))?;
    super::runner::guard_debug(format_args!("disconnected {drive}"));
    fs::remove_file(marker)
}

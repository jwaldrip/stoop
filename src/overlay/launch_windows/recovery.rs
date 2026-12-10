//! Persistent recovery markers for per-run drive mappings.

use std::ffi::{c_void, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::mapping;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn marker(root: &Path) -> io::Result<PathBuf> {
    let name = root.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkout is a drive or share root, which the overlay cannot map yet",
        )
    })?;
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
        || !(remote.starts_with("\\\\127.")
            || (std::env::var_os("STOOP_PROBE_ALLOW_ALIAS").is_some()
                && (remote.starts_with("\\\\localhost\\")
                    || remote.starts_with("\\\\--1.ipv6-literal.net\\"))))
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
    let drive = OsString::from(drive);
    let remote = OsString::from(remote);
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = send.send(mapping::disconnect(&drive, &remote));
    });
    match receive.recv_timeout(Duration::from_secs(5)) {
        Ok(result) => result?,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            super::runner::guard_debug(format_args!("disconnect timed out; marker retained"));
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "SMB drive disconnect timed out",
            ));
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            return Err(io::Error::other("SMB drive disconnect worker exited"));
        }
    }
    super::runner::guard_debug(format_args!("disconnected"));
    fs::remove_file(marker)
}

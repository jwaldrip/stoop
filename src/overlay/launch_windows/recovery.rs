//! Persistent recovery markers for roots moved aside by the launcher.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::null;

use super::mapping;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
    fn WaitForSingleObject(handle: *mut c_void, millis: u32) -> u32;
    fn CloseHandle(handle: *mut c_void) -> i32;
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn sibling(root: &Path, suffix: &str) -> io::Result<PathBuf> {
    let name = root
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "root has no name"))?;
    let mut filename = OsString::from(".");
    filename.push(name);
    filename.push(suffix);
    Ok(root.with_file_name(filename))
}

fn backup(root: &Path) -> io::Result<PathBuf> {
    sibling(root, ".stoop-overlay-backup")
}

fn marker(root: &Path) -> io::Result<PathBuf> {
    sibling(root, ".stoop-overlay-marker")
}

/// Create the marker before any mapping or rename so every crash point is recoverable.
pub(super) fn mark(root: &Path, drive: &str, remote: &str, bind: bool) -> io::Result<()> {
    let path = marker(root)?;
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    write!(
        file,
        "{}\n{}\n{}\n{}\n",
        std::process::id(),
        drive,
        remote,
        u8::from(bind)
    )?;
    file.sync_all()
}

pub(super) fn move_aside(root: &Path) -> io::Result<()> {
    let backup = backup(root)?;
    if backup.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "overlay backup already exists",
        ));
    }
    fs::rename(root, backup)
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

fn bind_api<T: Copy>(symbol: &'static [u8], call: impl FnOnce(T) -> i32) -> io::Result<()> {
    let module = unsafe { LoadLibraryW(wide(OsStr::new("bindlink.dll")).as_ptr()) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    let address = unsafe { GetProcAddress(module, symbol.as_ptr()) };
    if address.is_null() {
        let error = io::Error::last_os_error();
        unsafe { FreeLibrary(module) };
        return Err(error);
    }
    let function = unsafe { std::mem::transmute_copy::<*mut c_void, T>(&address) };
    let status = call(function);
    unsafe { FreeLibrary(module) };
    if status < 0 {
        Err(io::Error::from_raw_os_error(status))
    } else {
        Ok(())
    }
}

pub(super) fn link(root: &Path, target: &OsStr, bind: bool) -> io::Result<()> {
    if bind {
        let root = wide(root.as_os_str());
        let target = wide(target);
        type Create =
            unsafe extern "system" fn(*const u16, *const u16, u32, u32, *const *const u16) -> i32;
        bind_api(b"CreateBindLink\0", |create: Create| unsafe {
            create(root.as_ptr(), target.as_ptr(), 0, 0, null())
        })
    } else {
        std::os::windows::fs::symlink_dir(target, root)
    }
}

fn unlink(root: &Path, bind: bool) -> io::Result<()> {
    if bind {
        let root = wide(root.as_os_str());
        type Remove = unsafe extern "system" fn(*const u16) -> i32;
        bind_api(b"RemoveBindLink\0", |remove: Remove| unsafe {
            remove(root.as_ptr())
        })
    } else {
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "overlay path is not a symlink",
            ));
        }
        fs::remove_dir(root)
    }
}

/// Restore one root, refusing to interfere with a live owner or an unknown path.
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
    let bind = match lines.next().ok_or_else(invalid)? {
        "0" => false,
        "1" => true,
        _ => return Err(invalid()),
    };
    if lines.next().is_some()
        || drive.len() != 2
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
    let backup = backup(root)?;
    if backup.exists() {
        match fs::symlink_metadata(root) {
            Ok(_) => unlink(root, bind)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        fs::rename(backup, root)?;
    }
    mapping::disconnect(OsStr::new(drive), OsStr::new(remote))?;
    fs::remove_file(marker)
}

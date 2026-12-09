//! Windows host operations rooted at handles opened before the observed mount.

use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::ptr::{null, null_mut};

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: *mut c_void,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: *mut c_void,
    security_quality_of_service: *mut c_void,
}

#[repr(C)]
struct IoStatusBlock {
    status: isize,
    information: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FileIdInfo {
    volume_serial_number: u64,
    file_id: [u8; 16],
}

impl FileIdInfo {
    /// Fold the 128-bit identifier only for interfaces that cannot carry the full value.
    fn footprint(self) -> (u64, u64) {
        let low = u64::from_le_bytes(self.file_id[..8].try_into().unwrap());
        let high = u64::from_le_bytes(self.file_id[8..].try_into().unwrap());
        (
            self.volume_serial_number,
            low ^ high.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        )
    }
}

#[repr(C)]
struct FileBasicInfo {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    attributes: u32,
}

/// The shared Windows `identity::file_stat` has no file ID. The host must compare these
/// handle-based identities before writes and at finish, and veto changed inputs itself.
#[derive(Debug, Eq, PartialEq)]
struct ObservedIdentity {
    id: FileIdInfo,
    size: u64,
    write_time: i64,
    change_time: i64,
}

#[link(name = "ntdll")]
extern "system" {
    fn NtCreateFile(
        handle: *mut *mut c_void,
        access: u32,
        attributes: *const ObjectAttributes,
        status: *mut IoStatusBlock,
        allocation_size: *const i64,
        file_attributes: u32,
        share_access: u32,
        disposition: u32,
        options: u32,
        ea_buffer: *const c_void,
        ea_length: u32,
    ) -> i32;
    fn RtlNtStatusToDosError(status: i32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetFileInformationByHandleEx(
        handle: *mut c_void,
        class: i32,
        info: *mut c_void,
        size: u32,
    ) -> i32;
}

/// Open one name relative to an already opened directory, without following a reparse point.
fn open_relative(
    parent: &File,
    name: &OsStr,
    access: u32,
    disposition: u32,
    options: u32,
) -> io::Result<File> {
    let name: Vec<u16> = name.encode_wide().collect();
    if name.is_empty()
        || name
            .iter()
            .any(|&c| c == 0 || c == b'/' as u16 || c == b'\\' as u16)
        || name == [b'.' as u16]
        || name == [b'.' as u16, b'.' as u16]
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a single path component",
        ));
    }
    let length = u16::try_from(
        name.len()
            .checked_mul(2)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
    )
    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = UnicodeString {
        length,
        maximum_length: length,
        buffer: name.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: parent.as_raw_handle(),
        object_name: &name,
        attributes: 0x40 | 0x1000,
        security_descriptor: null_mut(),
        security_quality_of_service: null_mut(),
    };
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let mut handle = null_mut();
    let result = unsafe {
        NtCreateFile(
            &mut handle,
            access,
            &attributes,
            &mut status,
            null(),
            0,
            7,
            disposition,
            options | 0x0020_0000 | 0x0000_4000,
            null(),
            0,
        )
    };
    if result < 0 {
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ));
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// FileIdInfo keeps the full 128-bit ReFS identifier, not the legacy file index.
fn file_id(file: &File) -> io::Result<FileIdInfo> {
    let mut info = FileIdInfo {
        volume_serial_number: 0,
        file_id: [0; 16],
    };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            18,
            (&mut info as *mut FileIdInfo).cast(),
            size_of::<FileIdInfo>() as u32,
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

fn observe_identity(file: &File) -> io::Result<ObservedIdentity> {
    let mut basic = FileBasicInfo {
        creation_time: 0,
        last_access_time: 0,
        last_write_time: 0,
        change_time: 0,
        attributes: 0,
    };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            0,
            (&mut basic as *mut FileBasicInfo).cast(),
            size_of::<FileBasicInfo>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ObservedIdentity {
        id: file_id(file)?,
        size: file.metadata()?.len(),
        write_time: basic.last_write_time,
        change_time: basic.change_time,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn relative_open_retains_file_identity_after_rename() {
        let root = std::env::temp_dir().join(format!(
            "stoop-win-host-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a"), b"content").unwrap();
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(0x0200_0000)
            .open(&root)
            .unwrap();
        let opened = open_relative(&directory, OsStr::new("a"), 0x0010_0080, 1, 0).unwrap();
        let before = file_id(&opened).unwrap();
        let first = observe_identity(&opened).unwrap();
        assert_eq!(observe_identity(&opened).unwrap(), first);
        fs::rename(root.join("a"), root.join("b")).unwrap();
        assert_eq!(file_id(&opened).unwrap(), before);
        fs::write(root.join("a"), b"content").unwrap();
        let replacement = open_relative(&directory, OsStr::new("a"), 0x0010_0080, 1, 0).unwrap();
        let after = observe_identity(&replacement).unwrap();
        assert_ne!(first.id, after.id);
        assert_ne!(first.id.footprint(), after.id.footprint());
        assert!(open_relative(&directory, OsStr::new("../b"), 0x0010_0080, 1, 0).is_err());
        drop(replacement);
        drop(opened);
        drop(directory);
        fs::remove_dir_all(root).unwrap();
    }
}

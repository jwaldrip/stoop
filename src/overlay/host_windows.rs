//! Windows host operations rooted at handles opened before the observed mount.

use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::fs::OpenOptions;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use super::recorder::Recorder;
use super::{Attr, DirEntry, Host, Kind, Listing, NewKind, Node, SetAttr, Statfs};
use crate::trace::identity::{self, Seen};

const NAMESPACE_SOURCE_ACCESS: u32 = 0x0001_0000 | 0x0010_0000 | 0x0000_0080 | 0x0000_0001;
const RENAME_PARENT_ACCESS: u32 =
    0x0010_0000 | 0x0000_0080 | 0x0000_0020 | 0x0000_0004 | 0x0000_0002;
const RENAME_REPLACE_IF_EXISTS: u32 = 0x0000_0001;
const RENAME_POSIX_SEMANTICS: u32 = 0x0000_0002;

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

#[repr(C)]
#[derive(Default)]
struct FileStandardInfo {
    allocation_size: i64,
    end_of_file: i64,
    links: u32,
    delete_pending: u8,
    directory: u8,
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
    fn NtSetInformationFile(
        handle: *mut c_void,
        status: *mut IoStatusBlock,
        info: *const c_void,
        length: u32,
        class: i32,
    ) -> i32;
    fn NtQueryVolumeInformationFile(
        handle: *mut c_void,
        status: *mut IoStatusBlock,
        info: *mut c_void,
        length: u32,
        class: i32,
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
    fn SetFileInformationByHandle(
        handle: *mut c_void,
        class: i32,
        info: *const c_void,
        size: u32,
    ) -> i32;
    fn DeviceIoControl(
        handle: *mut c_void,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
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
            7, // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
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

fn basic_info(file: &File) -> io::Result<FileBasicInfo> {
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
    Ok(basic)
}

fn observe_identity(file: &File) -> io::Result<ObservedIdentity> {
    let basic = basic_info(file)?;
    Ok(ObservedIdentity {
        id: file_id(file)?,
        size: file.metadata()?.len(),
        write_time: basic.last_write_time,
        change_time: basic.change_time,
    })
}

fn read_reparse(file: &File) -> io::Result<OsString> {
    let mut buffer = vec![0u8; 16 * 1024];
    let mut returned = 0;
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            0x0009_00a8,
            null(),
            0,
            buffer.as_mut_ptr().cast(),
            buffer.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let data = &buffer[..returned as usize];
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid reparse point");
    let word = |offset: usize| -> io::Result<u16> {
        let bytes = data.get(offset..offset + 2).ok_or_else(invalid)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    };
    let tag = u32::from_le_bytes(data.get(..4).ok_or_else(invalid)?.try_into().unwrap());
    let base = match tag {
        0xa000_000c => 20,
        0xa000_0003 => 16,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "unsupported reparse tag",
            ))
        }
    };
    let mut offset = word(12)? as usize;
    let mut length = word(14)? as usize;
    if length == 0 {
        offset = word(8)? as usize;
        length = word(10)? as usize;
    }
    if !offset.is_multiple_of(2) || !length.is_multiple_of(2) {
        return Err(invalid());
    }
    let bytes = data
        .get(base + offset..base + offset + length)
        .ok_or_else(invalid)?;
    let utf16: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Ok(OsString::from_wide(&utf16))
}

fn set_symlink(file: &File, target: &OsStr) -> io::Result<()> {
    let absolute = Path::new(target).is_absolute();
    let print = target.encode_wide().collect::<Vec<_>>();
    let mut substitute = Vec::new();
    if absolute {
        if print.starts_with(&[b'\\' as u16, b'\\' as u16]) {
            substitute.extend(OsStr::new(r"\??\UNC\").encode_wide());
            substitute.extend(print[2..].iter().copied());
        } else {
            substitute.extend(OsStr::new(r"\??\").encode_wide());
            substitute.extend(print.iter().copied());
        }
    } else {
        substitute.extend(print.iter().copied());
    }
    let substitute_bytes = substitute
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let print_bytes = print
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let payload_len = 12usize
        .checked_add(substitute_bytes)
        .and_then(|n| n.checked_add(print_bytes))
        .filter(|&n| n <= u16::MAX as usize && n + 8 <= 16 * 1024)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut bytes = vec![0u8; payload_len + 8];
    bytes[0..4].copy_from_slice(&0xa000_000cu32.to_le_bytes());
    bytes[4..6].copy_from_slice(&(payload_len as u16).to_le_bytes());
    bytes[10..12].copy_from_slice(&(substitute_bytes as u16).to_le_bytes());
    bytes[12..14].copy_from_slice(&(substitute_bytes as u16).to_le_bytes());
    bytes[14..16].copy_from_slice(&(print_bytes as u16).to_le_bytes());
    bytes[16..20].copy_from_slice(&u32::from(!absolute).to_le_bytes());
    for (index, ch) in substitute.iter().chain(print.iter()).enumerate() {
        bytes[20 + index * 2..22 + index * 2].copy_from_slice(&ch.to_le_bytes());
    }
    let mut returned = 0;
    let result = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            0x0009_00a4,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_info(file: &File, class: i32, bytes: &[u8]) -> io::Result<()> {
    let result = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            class,
            bytes.as_ptr().cast(),
            bytes.len() as u32,
        )
    };
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn directory_names(dir: &File) -> io::Result<Vec<OsString>> {
    let mut buffer = vec![0u64; 8192];
    let mut result = Vec::new();
    let mut class = 11;
    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * size_of::<u64>()) as u32,
            )
        };
        if ok == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(18) {
                return Ok(result);
            }
            return Err(error);
        }
        class = 10;
        let bytes =
            unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), buffer.len() * 8) };
        let mut offset = 0usize;
        loop {
            let bad = || io::Error::new(io::ErrorKind::InvalidData, "invalid directory entry");
            let next = u32::from_le_bytes(
                bytes
                    .get(offset..offset + 4)
                    .ok_or_else(bad)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            let len = u32::from_le_bytes(
                bytes
                    .get(offset + 60..offset + 64)
                    .ok_or_else(bad)?
                    .try_into()
                    .unwrap(),
            ) as usize;
            if !len.is_multiple_of(2) {
                return Err(bad());
            }
            let name = bytes
                .get(offset + 104..offset + 104 + len)
                .ok_or_else(bad)?;
            let wide = name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect::<Vec<_>>();
            let name = OsString::from_wide(&wide);
            if name != "." && name != ".." {
                result.push(name);
            }
            if next == 0 {
                break;
            }
            if next < 104 || offset.checked_add(next).is_none_or(|n| n >= bytes.len()) {
                return Err(bad());
            }
            offset += next;
        }
    }
}

fn named_info(file: &File, dir: &File, name: &OsStr, class: i32, flags: u32) -> io::Result<()> {
    let name = name.encode_wide().collect::<Vec<_>>();
    let len = name
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut bytes = vec![0u64; (20 + len).div_ceil(8)];
    let data =
        unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<u8>(), bytes.len() * 8) };
    data[..4].copy_from_slice(&flags.to_ne_bytes());
    data[8..16].copy_from_slice(&(dir.as_raw_handle() as usize as u64).to_ne_bytes());
    data[16..20].copy_from_slice(&(len as u32).to_ne_bytes());
    for (index, ch) in name.iter().enumerate() {
        data[20 + index * 2..22 + index * 2].copy_from_slice(&ch.to_le_bytes());
    }
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let result = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status,
            data.as_ptr().cast(),
            (20 + len) as u32,
            class,
        )
    };
    if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
        eprintln!(
            "S3PROBE native info class={class} name_utf16_bytes={len} buffer_length={} ntstatus={:#010x}",
            20 + len, result as u32
        );
    }
    if result < 0 {
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ))
    } else {
        Ok(())
    }
}

fn rename_native(
    file: &File,
    parent: &File,
    source: &Path,
    target: &Path,
    name: &OsStr,
) -> io::Result<()> {
    let flags = RENAME_POSIX_SEMANTICS | RENAME_REPLACE_IF_EXISTS;
    if let Err(error) = named_info(file, parent, name, 65, flags) {
        if std::env::var_os("STOOP_SMB_TRACE").is_some() {
            eprintln!(
                "stoop: Windows Host rename class=65 {} -> {} failed: {error}",
                source.display(),
                target.display()
            );
        }
        if matches!(error.raw_os_error(), Some(1 | 50 | 87)) {
            return named_info(file, parent, name, 10, RENAME_REPLACE_IF_EXISTS);
        }
        return Err(error);
    }
    Ok(())
}

fn native_link(file: &File, dir: &File, name: &OsStr) -> io::Result<()> {
    let name = name.encode_wide().collect::<Vec<_>>();
    let len = name
        .len()
        .checked_mul(2)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut bytes = vec![0u64; (20 + len).div_ceil(8)];
    let data =
        unsafe { std::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<u8>(), bytes.len() * 8) };
    data[8..16].copy_from_slice(&(dir.as_raw_handle() as usize as u64).to_ne_bytes());
    data[16..20].copy_from_slice(&(len as u32).to_ne_bytes());
    for (index, ch) in name.iter().enumerate() {
        data[20 + index * 2..22 + index * 2].copy_from_slice(&ch.to_le_bytes());
    }
    let mut status = IoStatusBlock {
        status: 0,
        information: 0,
    };
    let result = unsafe {
        NtSetInformationFile(
            file.as_raw_handle(),
            &mut status,
            data.as_ptr().cast(),
            data.len() as u32,
            11,
        )
    };
    if result < 0 {
        Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(result) } as i32,
        ))
    } else {
        Ok(())
    }
}

#[derive(Clone)]
struct Alias {
    parent: Arc<File>,
    name: OsString,
    path: PathBuf,
}

struct Entry {
    handle: Arc<File>,
    id: FileIdInfo,
    aliases: Vec<Alias>,
    kind: Kind,
    export: u32,
}

#[derive(Default)]
struct Table {
    roots: Vec<Node>,
    entries: HashMap<Node, Entry>,
    identities: HashMap<(u32, FileIdInfo), Node>,
    next: u64,
}

struct FirstAccess {
    alias: Alias,
    identity: ObservedIdentity,
    own_entries_changed: bool,
}

struct PendingChange {
    path: PathBuf,
    prior: Option<String>,
    inode: Option<(u64, u64)>,
    parent: Option<(u64, u64)>,
    created_dir: bool,
}

type DirectoryInfo = (Arc<File>, PathBuf, u32, (u64, u64));

pub(crate) struct WindowsHost {
    table: Mutex<Table>,
    recorder: Recorder,
    hidden: HashSet<PathBuf>,
    first: Mutex<HashMap<PathBuf, FirstAccess>>,
}

fn metadata_kind(meta: &std::fs::Metadata) -> Kind {
    if meta.file_attributes() & 0x400 != 0 {
        Kind::Symlink
    } else if meta.is_dir() {
        Kind::Dir
    } else {
        Kind::File
    }
}

fn attributes(file: &File) -> io::Result<Attr> {
    let meta = file.metadata()?;
    let id = file_id(file)?.footprint().1;
    let kind = metadata_kind(&meta);
    let basic = basic_info(file)?;
    let mut standard = FileStandardInfo::default();
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            1,
            (&mut standard as *mut FileStandardInfo).cast(),
            size_of::<FileStandardInfo>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mode = if kind == Kind::File {
        if meta.permissions().readonly() {
            0o444
        } else {
            0o666
        }
    } else if meta.permissions().readonly() {
        0o555
    } else {
        0o777
    };
    let from_windows = |ticks: i64| {
        let nanos = (i128::from(ticks) - 116_444_736_000_000_000) * 100;
        let duration = std::time::Duration::new(
            (nanos.unsigned_abs() / 1_000_000_000) as u64,
            (nanos.unsigned_abs() % 1_000_000_000) as u32,
        );
        if nanos < 0 {
            UNIX_EPOCH.checked_sub(duration)
        } else {
            UNIX_EPOCH.checked_add(duration)
        }
        .unwrap_or(UNIX_EPOCH)
    };
    Ok(Attr {
        kind,
        mode,
        nlink: standard.links,
        uid: 0,
        gid: 0,
        size: meta.len(),
        used: standard.allocation_size.max(0) as u64,
        rdev: (0, 0),
        atime: from_windows(basic.last_access_time),
        mtime: from_windows(basic.last_write_time),
        ctime: from_windows(basic.change_time),
        birthtime: Some(from_windows(basic.creation_time)),
        fileid: id,
    })
}

impl Table {
    fn intern(&mut self, export: u32, alias: Alias, handle: Arc<File>) -> io::Result<Node> {
        let id = file_id(&handle)?;
        if let Some(node) = self.identities.get(&(export, id)).copied() {
            let entry = self.entries.get_mut(&node).unwrap();
            if !entry.aliases.iter().any(|item| item.path == alias.path) {
                entry.aliases.push(alias);
            }
            return Ok(node);
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or_else(|| io::Error::other("node limit"))?;
        let node = Node(self.next);
        let kind = metadata_kind(&handle.metadata()?);
        self.entries.insert(
            node,
            Entry {
                handle,
                id,
                aliases: vec![alias],
                kind,
                export,
            },
        );
        self.identities.insert((export, id), node);
        Ok(node)
    }

    fn get(&self, node: Node) -> io::Result<&Entry> {
        self.entries
            .get(&node)
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
    }
}

impl WindowsHost {
    pub(crate) fn new(
        roots: &[PathBuf],
        hidden: impl IntoIterator<Item = PathBuf>,
    ) -> io::Result<Self> {
        if roots.is_empty() || roots.len() > u32::MAX as usize {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let roots = roots
            .iter()
            .map(std::fs::canonicalize)
            .collect::<io::Result<Vec<_>>>()?;
        let mut table = Table::default();
        for (export, path) in roots.iter().enumerate() {
            let handle = Arc::new(
                OpenOptions::new()
                    .read(true)
                    .custom_flags(0x0200_0000)
                    .open(path)?,
            );
            if !handle.metadata()?.is_dir() {
                return Err(io::Error::from(io::ErrorKind::NotADirectory));
            }
            let alias = Alias {
                parent: Arc::clone(&handle),
                name: OsString::from("."),
                path: path.clone(),
            };
            let node = table.intern(export as u32, alias, handle)?;
            table.roots.push(node);
        }
        let mut hidden_paths = HashSet::new();
        for path in hidden {
            if path.is_absolute() {
                hidden_paths.insert(path);
            } else {
                hidden_paths.extend(roots.iter().map(|root| root.join(&path)));
            }
        }
        Ok(Self {
            table: Mutex::new(table),
            recorder: Recorder::new(roots[0].clone()),
            hidden: hidden_paths,
            first: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn with_ignore(mut self, ignore: &crate::ignore::Ignore) -> Self {
        self.recorder.set_ignore(ignore);
        self
    }

    #[cfg(test)]
    pub(crate) fn prior_bytes_used(&self) -> u64 {
        self.recorder.prior_bytes_used()
    }

    pub(crate) fn hidden(&self) -> &HashSet<PathBuf> {
        &self.hidden
    }

    /// Returns the full volume and file identity captured when each export was opened.
    pub(crate) fn root_identities(&self) -> Vec<(u64, [u8; 16])> {
        let table = self.table.lock().unwrap();
        table
            .roots
            .iter()
            .map(|node| {
                let id = table.entries[node].id;
                (id.volume_serial_number, id.file_id)
            })
            .collect()
    }

    fn is_hidden(&self, path: &Path) -> bool {
        self.hidden.iter().any(|hidden| path.starts_with(hidden))
    }

    fn record(&self, entry: &Entry, content: bool) -> io::Result<()> {
        let metadata = entry.handle.metadata()?;
        let current = observe_identity(&entry.handle)?;
        for alias in &entry.aliases {
            let seen = match entry.kind {
                Kind::File => Seen::File(
                    identity::file_stat(&metadata),
                    identity::ReadHash::NotNeeded,
                ),
                Kind::Dir => Seen::Dir(identity::dir_stat(&metadata)),
                Kind::Symlink => {
                    Seen::Symlink(identity::link_stat(&metadata, read_reparse(&entry.handle)?))
                }
                _ => Seen::Special,
            };
            self.recorder.touch(&alias.path, seen, content);
            self.first
                .lock()
                .unwrap()
                .entry(alias.path.clone())
                .or_insert_with(|| FirstAccess {
                    alias: alias.clone(),
                    identity: ObservedIdentity {
                        id: current.id,
                        size: current.size,
                        write_time: current.write_time,
                        change_time: current.change_time,
                    },
                    own_entries_changed: false,
                });
        }
        Ok(())
    }

    /// NTFS refuses to rename a directory while any descendant has an open handle,
    /// including handles retained by this host after the client closes a file.
    fn rename_directory(
        &self,
        source: &Alias,
        target: &Alias,
        file: &File,
        target_directory: &File,
    ) -> io::Result<()> {
        let mut table = self.table.lock().unwrap();
        let mut first = self.first.lock().unwrap();
        if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
            eprintln!(
                "S3PROBE host rename {} -> {}",
                source.path.display(),
                target.path.display()
            );
            for (node, entry) in &table.entries {
                for alias in &entry.aliases {
                    if alias.path.starts_with(&source.path) {
                        eprintln!(
                            "S3PROBE host entry node={node:?} kind={:?} path={} handle={:?} refs={} parent_handle={:?} parent_refs={}",
                            entry.kind, alias.path.display(), entry.handle.as_raw_handle(),
                            Arc::strong_count(&entry.handle), alias.parent.as_raw_handle(), Arc::strong_count(&alias.parent)
                        );
                    }
                }
            }
            for (path, observed) in &*first {
                if path.starts_with(&source.path) {
                    eprintln!(
                        "S3PROBE host first path={} parent_handle={:?} refs={}",
                        path.display(),
                        observed.alias.parent.as_raw_handle(),
                        Arc::strong_count(&observed.alias.parent)
                    );
                }
            }
        }
        let mut detached = table
            .entries
            .iter()
            .filter_map(|(&node, entry)| {
                let depth = entry
                    .aliases
                    .iter()
                    .filter(|alias| {
                        alias.path != source.path && alias.path.starts_with(&source.path)
                    })
                    .map(|alias| alias.path.components().count())
                    .min()?;
                Some((node, Arc::as_ptr(&entry.handle) as usize, entry.kind, depth))
            })
            .collect::<Vec<_>>();
        detached.sort_by_key(|entry| entry.3);
        let directories = detached
            .iter()
            .filter_map(|entry| (entry.2 == Kind::Dir).then_some(entry.1))
            .collect::<HashSet<_>>();
        let mut alias_parents = HashMap::new();
        for (&node, entry) in &mut table.entries {
            for (index, alias) in entry.aliases.iter_mut().enumerate() {
                let parent = Arc::as_ptr(&alias.parent) as usize;
                if directories.contains(&parent) {
                    alias_parents.insert((node, index), parent);
                    alias.parent = Arc::clone(&source.parent);
                }
            }
        }
        let mut first_parents = HashMap::new();
        for (path, observed) in &mut *first {
            let parent = Arc::as_ptr(&observed.alias.parent) as usize;
            if directories.contains(&parent) {
                first_parents.insert(path.clone(), parent);
                observed.alias.parent = Arc::clone(&source.parent);
            }
        }
        for (node, _, _, _) in &detached {
            table.entries.get_mut(node).unwrap().handle = Arc::clone(&source.parent);
        }
        if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
            eprintln!(
                "S3PROBE host detached count={} entries={detached:?}",
                detached.len()
            );
            for (node, entry) in &table.entries {
                for alias in &entry.aliases {
                    if alias.path.starts_with(&source.path) {
                        eprintln!(
                            "S3PROBE host retained node={node:?} kind={:?} path={} handle={:?} refs={} parent_handle={:?} parent_refs={}",
                            entry.kind, alias.path.display(), entry.handle.as_raw_handle(),
                            Arc::strong_count(&entry.handle), alias.parent.as_raw_handle(), Arc::strong_count(&alias.parent)
                        );
                    }
                }
            }
        }

        let result = rename_native(
            file,
            target_directory,
            &source.path,
            &target.path,
            &target.name,
        );
        if std::env::var_os("STOOP_PROBE_DIAG").is_some() {
            eprintln!("S3PROBE host NtSetInformationFile class=65 result={result:?}");
        }
        let moved = result.is_ok();
        let mut reopened_directories = HashMap::<usize, Arc<File>>::new();
        let mut lost = Vec::new();
        for (node, original, kind, _) in detached {
            let entry = table.entries.get_mut(&node).unwrap();
            let reopened = entry.aliases.iter().enumerate().find_map(|(index, alias)| {
                let parent = match alias_parents.get(&(node, index)) {
                    Some(original) => reopened_directories.get(original)?,
                    None => &alias.parent,
                };
                let handle = open_relative(parent, &alias.name, 0x0010_0081, 1, 0).ok()?;
                (file_id(&handle).ok()? == entry.id).then(|| Arc::new(handle))
            });
            match reopened {
                Some(handle) => {
                    if kind == Kind::Dir {
                        reopened_directories.insert(original, Arc::clone(&handle));
                    }
                    entry.handle = handle;
                }
                None => lost.push(node),
            }
        }
        let mut recovery_failed = !lost.is_empty();
        for (&node, entry) in &mut table.entries {
            let mut index = 0;
            entry.aliases.retain_mut(|alias| {
                let parent = alias_parents.get(&(node, index));
                index += 1;
                if let Some(original) = parent {
                    let Some(handle) = reopened_directories.get(original) else {
                        recovery_failed = true;
                        return false;
                    };
                    alias.parent = Arc::clone(handle);
                }
                if moved {
                    if alias.path == source.path {
                        *alias = target.clone();
                    } else if let Ok(suffix) = alias.path.strip_prefix(&source.path) {
                        alias.path = target.path.join(suffix);
                    }
                }
                true
            });
        }
        first.retain(|path, observed| {
            if let Some(original) = first_parents.get(path) {
                let Some(handle) = reopened_directories.get(original) else {
                    recovery_failed = true;
                    return false;
                };
                observed.alias.parent = Arc::clone(handle);
            }
            if moved {
                if observed.alias.path == source.path {
                    observed.alias = target.clone();
                } else if let Ok(suffix) = observed.alias.path.strip_prefix(&source.path) {
                    observed.alias.path = target.path.join(suffix);
                }
            }
            true
        });
        for node in lost {
            if let Some(entry) = table.entries.remove(&node) {
                if table.identities.get(&(entry.export, entry.id)) == Some(&node) {
                    table.identities.remove(&(entry.export, entry.id));
                }
            }
        }
        if recovery_failed {
            self.recorder
                .veto("overlay could not reopen a renamed directory's descendants");
            return Err(io::Error::other("could not reopen directory descendants"));
        }
        result
    }

    fn prior(&self, path: &Path, file: Option<&File>) -> Option<String> {
        let Some(file) = file else {
            return Some("a".to_owned());
        };
        let meta = file.metadata().ok()?;
        match metadata_kind(&meta) {
            Kind::File => {
                if !self.recorder.reserve_prior(meta.len()) {
                    return None;
                }
                let before = observe_identity(file).ok()?;
                let mut hasher = blake3::Hasher::new();
                let mut buffer = [0; 65536];
                let mut offset = 0;
                loop {
                    let count = match file.seek_read(&mut buffer, offset) {
                        Ok(count) => count,
                        Err(_) => {
                            self.recorder
                                .veto(format!("cannot capture prior: {}", path.display()));
                            return None;
                        }
                    };
                    if count == 0 {
                        break;
                    }
                    hasher.update(&buffer[..count]);
                    offset += count as u64;
                    if offset > meta.len() {
                        self.recorder.veto("overlay prior grew while hashing");
                        return None;
                    }
                }
                if offset != meta.len() || observe_identity(file).ok().as_ref() != Some(&before) {
                    self.recorder.veto("overlay prior changed while hashing");
                    return None;
                }
                Some(crate::input::file_id(
                    false,
                    hasher.finalize().to_hex().as_ref(),
                ))
            }
            Kind::Dir => Some("d".to_owned()),
            Kind::Symlink => read_reparse(file)
                .ok()?
                .into_string()
                .ok()
                .map(|target| format!("l:{target}")),
            _ => None,
        }
    }

    fn before_change(
        &self,
        alias: &Alias,
        file: Option<&File>,
        parent: Option<(u64, u64)>,
        created_dir: bool,
    ) -> PendingChange {
        let capture_prior =
            !self.recorder.is_ignored(&alias.path) && !self.recorder.was_written(&alias.path);
        if capture_prior {
            let current_seen = match file {
                None => Ok(Seen::Absent),
                Some(file) => file.metadata().and_then(|meta| {
                    Ok(match metadata_kind(&meta) {
                        Kind::File => {
                            Seen::File(identity::file_stat(&meta), identity::ReadHash::NotNeeded)
                        }
                        Kind::Dir => Seen::Dir(identity::dir_stat(&meta)),
                        Kind::Symlink => {
                            Seen::Symlink(identity::link_stat(&meta, read_reparse(file)?))
                        }
                        _ => Seen::Special,
                    })
                }),
            };
            match current_seen {
                Ok(current) => {
                    if self
                        .recorder
                        .needs_listing_verification(&alias.path, &current)
                    {
                        if let Some(file) = file {
                            match directory_names(file) {
                                Ok(mut names) => {
                                    if !self.hidden.is_empty() {
                                        names
                                            .retain(|name| !self.is_hidden(&alias.path.join(name)));
                                    }
                                    self.recorder.verify_listing_before_change(
                                        &alias.path,
                                        &current,
                                        &names,
                                    );
                                }
                                Err(_) => self.recorder.veto(
                                    "overlay cannot verify a directory listing before changing it",
                                ),
                            }
                        }
                    }
                    self.recorder.verify_before_change(&alias.path, &current);
                }
                Err(_) => self
                    .recorder
                    .veto("overlay cannot verify the prior identity"),
            }
            let first = self.first.lock().unwrap();
            if let Some(first) = first.get(&alias.path) {
                let current = file.and_then(|file| observe_identity(file).ok());
                if current.as_ref() != Some(&first.identity) {
                    self.recorder.veto(format!(
                        "overlay input changed before write: {}",
                        alias.path.display()
                    ));
                }
            }
        }
        let prior = if capture_prior {
            self.prior(&alias.path, file)
        } else {
            None
        };
        if capture_prior && file.is_some() && prior.is_none() {
            self.recorder.veto(format!(
                "overlay cannot capture prior: {}",
                alias.path.display()
            ));
        }
        PendingChange {
            path: alias.path.clone(),
            prior,
            inode: file
                .and_then(|file| file_id(file).ok())
                .map(FileIdInfo::footprint),
            parent,
            created_dir,
        }
    }

    fn commit_change(&self, change: PendingChange) {
        self.recorder.change(
            &change.path,
            change.prior,
            change.inode,
            change.parent,
            change.created_dir,
        );
    }

    fn parent_change(&self, alias: &Alias, after: bool) {
        let Some(path) = alias.path.parent() else {
            return;
        };
        let mut first = self.first.lock().unwrap();
        if let Some(first) = first.get_mut(path) {
            match observe_identity(&alias.parent) {
                Ok(current) if after => {
                    first.identity = current;
                    first.own_entries_changed = true;
                }
                Ok(current) if current == first.identity => {}
                current => {
                    if std::env::var_os("STOOP_SMB_TRACE").is_some() {
                        eprintln!(
                            "stoop: Windows Host directory identity mismatch {} expected={:?} actual={current:?} written={}",
                            path.display(),
                            first.identity,
                            self.recorder.was_written(path)
                        );
                    }
                    self.recorder
                        .veto(format!("overlay directory changed: {}", path.display()));
                }
            }
        }
    }

    pub(crate) fn finish(self) -> crate::trace::Trace {
        for (path, first) in self.first.into_inner().unwrap() {
            if self.recorder.was_written(&path) {
                continue;
            }
            let current = if first.alias.name == "." {
                observe_identity(&first.alias.parent)
            } else {
                open_relative(&first.alias.parent, &first.alias.name, 0x0010_0080, 1, 0)
                    .and_then(|file| observe_identity(&file))
            };
            let unchanged = current.as_ref().ok().is_some_and(|current| {
                if first.own_entries_changed {
                    current.id == first.identity.id
                } else {
                    current == &first.identity
                }
            });
            if !unchanged {
                self.recorder
                    .veto(format!("overlay input changed: {}", path.display()));
            }
        }
        self.recorder.finish()
    }
}

impl WindowsHost {
    fn directory(&self, node: Node) -> io::Result<DirectoryInfo> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::Dir {
            return Err(io::Error::from(io::ErrorKind::NotADirectory));
        }
        Ok((
            Arc::clone(&entry.handle),
            entry.aliases[0].path.clone(),
            entry.export,
            entry.id.footprint(),
        ))
    }

    fn alias(&self, dir: Node, name: &OsStr) -> io::Result<(Alias, u32, (u64, u64))> {
        let wide = name.encode_wide().collect::<Vec<_>>();
        if wide.is_empty()
            || wide
                .iter()
                .any(|&c| c == 0 || c == b'/' as u16 || c == b'\\' as u16)
            || wide == [b'.' as u16]
            || wide == [b'.' as u16, b'.' as u16]
        {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let (parent, path, export, id) = self.directory(dir)?;
        let path = path.join(name);
        if self.is_hidden(&path) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok((
            Alias {
                parent,
                name: name.to_owned(),
                path,
            },
            export,
            id,
        ))
    }

    fn lookup_entry(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        let (alias, export, _) = self.alias(dir, name)?;
        let file = match open_relative(&alias.parent, name, 0x0010_0081, 1, 0) {
            Ok(file) => Arc::new(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.recorder.touch(&alias.path, Seen::Absent, false);
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let mut table = self.table.lock().unwrap();
        let node = table.intern(export, alias, file)?;
        let entry = table.get(node)?;
        self.record(entry, false)?;
        Ok((node, attributes(&entry.handle)?))
    }

    /// Windows links carry a directory bit. A dangling target has no type to inspect,
    /// so it is created as a file link even if a directory later appears there.
    fn resolve_target(&self, dir: Node, target: &Path, depth: usize) -> io::Result<Option<Node>> {
        if depth >= 40 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "symlink cycle"));
        }
        let (_, base, _, _) = self.directory(dir)?;
        let path = if target.is_absolute() {
            target.to_path_buf()
        } else {
            base.join(target)
        };
        let mut normalized = PathBuf::new();
        for part in path.components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                component => normalized.push(component.as_os_str()),
            }
        }
        let roots = {
            let table = self.table.lock().unwrap();
            table
                .roots
                .iter()
                .map(|&node| (node, table.entries[&node].aliases[0].path.clone()))
                .collect::<Vec<_>>()
        };
        let Some((mut node, root)) = roots
            .into_iter()
            .filter(|(_, root)| normalized.starts_with(root))
            .max_by_key(|(_, root)| root.components().count())
        else {
            return Ok(None);
        };
        let relative = normalized
            .strip_prefix(root)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        for component in relative.components() {
            let parent = node;
            let (child, attr) = match self.lookup_entry(parent, component.as_os_str()) {
                Ok(found) => found,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            node = if attr.kind == Kind::Symlink {
                let link = self.readlink(child)?;
                match self.resolve_target(parent, Path::new(&link), depth + 1)? {
                    Some(resolved) => resolved,
                    None => return Ok(None),
                }
            } else {
                child
            };
        }
        Ok(Some(node))
    }
}

impl Host for WindowsHost {
    fn export_count(&self) -> u32 {
        self.table.lock().unwrap().roots.len() as u32
    }

    fn root(&self, export: u32) -> Node {
        self.table.lock().unwrap().roots[export as usize]
    }

    fn export_path(&self, export: u32) -> Option<PathBuf> {
        let table = self.table.lock().unwrap();
        let node = table.roots.get(export as usize)?;
        table
            .entries
            .get(node)?
            .aliases
            .first()
            .map(|alias| alias.path.clone())
    }

    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        self.lookup_entry(dir, name)
    }

    fn getattr(&self, node: Node) -> io::Result<Attr> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        self.record(entry, false)?;
        attributes(&entry.handle)
    }

    fn readlink(&self, node: Node) -> io::Result<OsString> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::Symlink {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        self.record(entry, false)?;
        read_reparse(&entry.handle)
    }

    fn read(&self, node: Node, offset: u64, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::File {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        self.record(entry, true)?;
        let count = entry.handle.seek_read(buf, offset)?;
        Ok((
            count,
            offset.saturating_add(count as u64) >= entry.handle.metadata()?.len(),
        ))
    }

    fn write(&self, node: Node, offset: u64, data: &[u8]) -> io::Result<Attr> {
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.kind != Kind::File {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let alias = entry
            .aliases
            .first()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let writer = open_relative(&alias.parent, &alias.name, 0x0010_0183, 1, 0)?;
        if file_id(&writer)? != entry.id {
            self.recorder
                .veto("overlay write target changed during open");
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let mut changes = entry
            .aliases
            .iter()
            .map(|alias| self.before_change(alias, Some(&entry.handle), None, false))
            .collect::<Vec<_>>();
        let mut written = 0;
        while written < data.len() {
            let count = writer.seek_write(
                &data[written..],
                offset
                    .checked_add(written as u64)
                    .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
            )?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            if written == 0 {
                for change in changes.drain(..) {
                    self.commit_change(change);
                }
            }
            written += count;
        }
        attributes(&writer)
    }

    fn setattr(&self, node: Node, set: &SetAttr) -> io::Result<Attr> {
        if set.uid.is_some() || set.gid.is_some() {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        let alias = entry
            .aliases
            .first()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let writer = if alias.name == "." {
            Arc::clone(&entry.handle)
        } else {
            Arc::new(open_relative(
                &alias.parent,
                &alias.name,
                0x0010_0183,
                1,
                0,
            )?)
        };
        if file_id(&writer)? != entry.id {
            self.recorder
                .veto("overlay attribute target changed during open");
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let mut changes = entry
            .aliases
            .iter()
            .map(|alias| self.before_change(alias, Some(&entry.handle), None, false))
            .collect::<Vec<_>>();
        if let Some(size) = set.size {
            writer.set_len(size)?;
            for change in changes.drain(..) {
                self.commit_change(change);
            }
        }
        if set.mode.is_some() || set.atime.is_some() || set.mtime.is_some() {
            let mut basic = FileBasicInfo {
                creation_time: 0,
                last_access_time: 0,
                last_write_time: 0,
                change_time: 0,
                attributes: 0,
            };
            let timestamp = |time: std::time::SystemTime| -> io::Result<i64> {
                let ns = match time.duration_since(UNIX_EPOCH) {
                    Ok(value) => value.as_nanos() as i128,
                    Err(error) => -(error.duration().as_nanos() as i128),
                };
                i64::try_from(ns / 100 + 116_444_736_000_000_000)
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
            };
            if let Some(time) = set.atime {
                basic.last_access_time = timestamp(time)?;
            }
            if let Some(time) = set.mtime {
                basic.last_write_time = timestamp(time)?;
            }
            if let Some(mode) = set.mode {
                let mut attrs = writer.metadata()?.file_attributes();
                if mode & 0o222 == 0 {
                    attrs |= 1;
                } else {
                    attrs &= !1;
                }
                basic.attributes = attrs;
            }
            if unsafe {
                SetFileInformationByHandle(
                    writer.as_raw_handle(),
                    0,
                    (&basic as *const FileBasicInfo).cast(),
                    size_of::<FileBasicInfo>() as u32,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            for change in changes.drain(..) {
                self.commit_change(change);
            }
        }
        attributes(&writer)
    }

    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        let directory_link = if let NewKind::Symlink { target } = &kind {
            match self.resolve_target(dir, Path::new(target), 0)? {
                Some(node) => self.getattr(node)?.kind == Kind::Dir,
                None => false,
            }
        } else {
            false
        };
        let (alias, export, parent) = self.alias(dir, name)?;
        let previous = match open_relative(&alias.parent, &alias.name, 0x0010_0081, 1, 0) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if previous.is_some()
            && (exclusive || matches!(kind, NewKind::Symlink { .. } | NewKind::Dir { .. }))
        {
            return Err(io::Error::from(io::ErrorKind::AlreadyExists));
        }
        let directory = matches!(kind, NewKind::Dir { .. }) || directory_link;
        if matches!(kind, NewKind::Fifo { .. } | NewKind::Socket { .. }) {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let change = self.before_change(
            &alias,
            previous.as_ref(),
            Some(parent),
            previous.is_none() && directory,
        );
        if previous.is_none() {
            self.parent_change(&alias, false);
        }
        let handle = Arc::new(open_relative(
            &alias.parent,
            &alias.name,
            0x0011_0183,
            if exclusive || previous.is_none() {
                2
            } else {
                1
            },
            if directory { 1 } else { 0x40 },
        )?);
        if let NewKind::Symlink { target } = &kind {
            if let Err(error) = set_symlink(&handle, target) {
                if set_info(&handle, 21, &0x13u32.to_ne_bytes()).is_err() {
                    self.recorder
                        .veto("could not remove failed symlink creation");
                }
                return Err(error);
            }
        }
        if previous.is_none() {
            self.parent_change(&alias, true);
            self.commit_change(change);
        }
        let mut table = self.table.lock().unwrap();
        let node = table.intern(export, alias, handle)?;
        let entry = table.get(node)?;
        Ok((node, attributes(&entry.handle)?))
    }

    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
        let (alias, export, parent) = self.alias(dir, name)?;
        let file = open_relative(&alias.parent, &alias.name, NAMESPACE_SOURCE_ACCESS, 1, 0)?;
        let meta = file.metadata()?;
        let is_directory = meta.file_attributes() & 0x10 != 0;
        if is_directory != rmdir {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        let id = file_id(&file)?;
        self.parent_change(&alias, false);
        let change = self.before_change(&alias, Some(&file), Some(parent), false);
        let result = match set_info(&file, 21, &0x13u32.to_ne_bytes()) {
            Err(error) if matches!(error.raw_os_error(), Some(50 | 87)) => set_info(&file, 4, &[1]),
            result => result,
        };
        if let Err(error) = result {
            if rmdir && error.raw_os_error() == Some(145) {
                self.recorder.nonempty_directory_removal(&alias.path);
            }
            return Err(error);
        }
        self.commit_change(change);
        drop(file);
        self.parent_change(&alias, true);
        let mut table = self.table.lock().unwrap();
        if let Some(node) = table.identities.get(&(export, id)).copied() {
            let entry = table.entries.get_mut(&node).unwrap();
            entry.aliases.retain(|item| item.path != alias.path);
            if entry.aliases.is_empty() {
                table.identities.remove(&(export, id));
            }
        }
        Ok(())
    }

    /// Uses native replacement semantics; filesystem support for replacing directories varies.
    fn rename(&self, from_dir: Node, from: &OsStr, to_dir: Node, to: &OsStr) -> io::Result<()> {
        let (source, export, source_parent) = self.alias(from_dir, from)?;
        let (target, target_export, target_parent) = self.alias(to_dir, to)?;
        if export != target_export {
            if let Ok(file) =
                open_relative(&source.parent, &source.name, NAMESPACE_SOURCE_ACCESS, 1, 0)
            {
                if file
                    .metadata()
                    .is_ok_and(|meta| metadata_kind(&meta) == Kind::Dir)
                {
                    self.recorder.directory_rename(&source.path, &target.path);
                }
            }
            return Err(io::Error::from_raw_os_error(17));
        }
        if source.path == target.path {
            return Ok(());
        }
        let file = open_relative(&source.parent, &source.name, NAMESPACE_SOURCE_ACCESS, 1, 0)?;
        let source_metadata = file.metadata()?;
        if metadata_kind(&source_metadata) == Kind::Dir {
            self.recorder.directory_rename(&source.path, &target.path);
        }
        let previous = match open_relative(&target.parent, &target.name, 0x0010_0081, 1, 0) {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        let source_id = file_id(&file)?;
        let previous_id = previous.as_ref().map(file_id).transpose()?;
        if previous_id == Some(source_id) {
            return Ok(());
        }
        let target_directory = {
            let table = self.table.lock().unwrap();
            let entry = table.get(to_dir)?;
            let alias = entry
                .aliases
                .first()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            if alias.name == "." {
                OpenOptions::new()
                    .access_mode(RENAME_PARENT_ACCESS)
                    .custom_flags(0x0200_0000)
                    .open(&alias.path)?
            } else {
                open_relative(&alias.parent, &alias.name, RENAME_PARENT_ACCESS, 1, 1)?
            }
        };
        self.parent_change(&source, false);
        if source.path.parent() != target.path.parent() {
            self.parent_change(&target, false);
        }
        let source_change = self.before_change(&source, Some(&file), Some(source_parent), false);
        let target_change =
            self.before_change(&target, previous.as_ref(), Some(target_parent), false);
        if source_metadata.is_dir() {
            self.rename_directory(&source, &target, &file, &target_directory)?;
        } else {
            rename_native(
                &file,
                &target_directory,
                &source.path,
                &target.path,
                &target.name,
            )?;
        }
        self.commit_change(source_change);
        self.parent_change(&source, true);
        if source.path.parent() != target.path.parent() {
            self.parent_change(&target, true);
        }
        self.commit_change(target_change);
        let mut table = self.table.lock().unwrap();
        if let Some(id) = previous_id {
            if let Some(node) = table.identities.get(&(export, id)).copied() {
                let entry = table.entries.get_mut(&node).unwrap();
                entry.aliases.retain(|item| item.path != target.path);
                if entry.aliases.is_empty() {
                    table.identities.remove(&(export, id));
                }
            }
        }
        for entry in table
            .entries
            .values_mut()
            .filter(|entry| entry.export == export)
        {
            for alias in &mut entry.aliases {
                if alias.path == source.path {
                    *alias = target.clone();
                } else if let Ok(suffix) = alias.path.strip_prefix(&source.path) {
                    alias.path = target.path.join(suffix);
                }
            }
        }
        Ok(())
    }

    fn link(&self, node: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        let (target, export, parent) = self.alias(dir, name)?;
        let mut table = self.table.lock().unwrap();
        let entry = table.get(node)?;
        if entry.export != export {
            return Err(io::Error::from_raw_os_error(17));
        }
        if entry.kind != Kind::File {
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        }
        let source = entry
            .aliases
            .first()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        let file = open_relative(&source.parent, &source.name, 0x0010_0181, 1, 0)?;
        if file_id(&file)? != entry.id {
            self.recorder
                .veto("overlay link target changed during open");
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let mut changes = entry
            .aliases
            .iter()
            .map(|alias| self.before_change(alias, Some(&entry.handle), None, false))
            .collect::<Vec<_>>();
        changes.push(self.before_change(&target, None, Some(parent), false));
        self.parent_change(&target, false);
        native_link(&file, &target.parent, &target.name)?;
        self.parent_change(&target, true);
        for change in changes {
            self.commit_change(change);
        }
        let entry = table.entries.get_mut(&node).unwrap();
        entry.aliases.push(target);
        attributes(&file)
    }

    fn list(&self, dir: Node, with_attrs: bool) -> io::Result<Arc<Listing>> {
        let (handle, path, _, _) = self.directory(dir)?;
        let before = observe_identity(&handle)?;
        {
            let table = self.table.lock().unwrap();
            self.record(table.get(dir)?, false)?;
        }
        let mut names = identity::Names::new();
        let mut entries = Vec::new();
        for name in directory_names(&handle)? {
            if self.is_hidden(&path.join(&name)) {
                continue;
            }
            match self.lookup_entry(dir, &name) {
                Ok((node, attr)) => {
                    names.insert(name.as_encoded_bytes().into());
                    entries.push(DirEntry {
                        name,
                        node,
                        kind: attr.kind,
                        attr: with_attrs.then_some(attr),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.recorder
                        .veto("overlay directory changed during listing");
                }
                Err(error) => return Err(error),
            }
        }
        if observe_identity(&handle)? != before {
            self.recorder
                .veto("overlay directory changed during listing");
        }
        self.recorder
            .listing(&path, identity::dir_stat(&handle.metadata()?), names);
        Ok(Arc::new(Listing { entries }))
    }

    fn statfs(&self) -> io::Result<Statfs> {
        #[repr(C)]
        struct FullSize {
            total: i64,
            caller: i64,
            actual: i64,
            sectors: u32,
            bytes: u32,
        }
        let table = self.table.lock().unwrap();
        let root = table.get(table.roots[0])?;
        let mut data = FullSize {
            total: 0,
            caller: 0,
            actual: 0,
            sectors: 0,
            bytes: 0,
        };
        let mut status = IoStatusBlock {
            status: 0,
            information: 0,
        };
        let code = unsafe {
            NtQueryVolumeInformationFile(
                root.handle.as_raw_handle(),
                &mut status,
                (&mut data as *mut FullSize).cast(),
                size_of::<FullSize>() as u32,
                7,
            )
        };
        if code < 0 {
            return Err(io::Error::from_raw_os_error(
                unsafe { RtlNtStatusToDosError(code) } as i32,
            ));
        }
        let block = u64::from(data.sectors) * u64::from(data.bytes);
        Ok(Statfs {
            total_bytes: (data.total.max(0) as u64).saturating_mul(block),
            free_bytes: (data.actual.max(0) as u64).saturating_mul(block),
            avail_bytes: (data.caller.max(0) as u64).saturating_mul(block),
            total_files: 0,
            free_files: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-windows-host-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }
        fn host(&self) -> WindowsHost {
            WindowsHost::new(std::slice::from_ref(&self.0), []).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn inputs_match_identify_and_listing_is_whole() {
        use crate::ignore::Ignore;
        use crate::pathutil::Physical;
        use crate::run::build_inputs;
        use std::collections::BTreeSet;
        let fixture = Fixture::new();
        fs::write(fixture.0.join("a"), b"alpha").unwrap();
        fs::create_dir(fixture.0.join("folder")).unwrap();
        fs::write(fixture.0.join("folder/one"), b"one").unwrap();
        fs::write(fixture.0.join("folder/two"), b"two").unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (a, _) = host.lookup(root, OsStr::new("a")).unwrap();
        let mut data = [0; 5];
        host.read(a, 0, &mut data).unwrap();
        assert_eq!(&data, b"alpha");
        let (folder, _) = host.lookup(root, OsStr::new("folder")).unwrap();
        assert_eq!(host.list(folder, true).unwrap().entries.len(), 2);
        assert!(host.lookup(root, OsStr::new("missing")).is_err());
        let trace = host.finish();
        let mut physical = Physical::new(&fixture.0, &fixture.0);
        let (inputs, _) = build_inputs(
            &fixture.0,
            &mut physical,
            &trace,
            &Ignore::new(&[], None, &[]),
            &BTreeSet::new(),
        )
        .unwrap();
        for name in ["a", "folder", "folder/one", "folder/two", "missing"] {
            let found = inputs.iter().find(|item| item.path == name).unwrap();
            assert_eq!(
                found.id,
                crate::input::identify(&fixture.0.join(name), true, name == "folder").unwrap()
            );
        }
        assert_eq!(
            trace.listings[&fixture.0.join("folder")]
                .names
                .as_ref()
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn writes_keep_first_prior_and_write_through() {
        let fixture = Fixture::new();
        let path = fixture.0.join("data");
        fs::write(&path, b"initial").unwrap();
        let prior = crate::input::identify(&path, true, false).unwrap();
        let host = fixture.host();
        let (file, _) = host.lookup(host.root(0), OsStr::new("data")).unwrap();
        host.write(file, 0, b"first").unwrap();
        host.write(file, 0, b"again").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"againal");
        let trace = host.finish();
        assert_eq!(trace.priors["data"], prior);
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }

    #[test]
    fn replacement_with_same_size_and_mtime_is_vetoed() {
        let fixture = Fixture::new();
        let path = fixture.0.join("data");
        fs::write(&path, b"initial").unwrap();
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        let host = fixture.host();
        host.lookup(host.root(0), OsStr::new("data")).unwrap();
        let moved = fixture.0.join("old");
        fs::rename(&path, &moved).unwrap();
        fs::write(&path, b"changed").unwrap();
        let replacement = OpenOptions::new().write(true).open(&path).unwrap();
        replacement
            .set_times(fs::FileTimes::new().set_modified(modified))
            .unwrap();
        drop(replacement);
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        let trace = host.finish();
        assert!(!trace.unsound.is_empty());
    }

    #[test]
    fn external_change_before_write_vetoes() {
        let fixture = Fixture::new();
        let path = fixture.0.join("data");
        fs::write(&path, b"initial").unwrap();
        let host = fixture.host();
        let (file, _) = host.lookup(host.root(0), OsStr::new("data")).unwrap();
        fs::write(path, b"external").unwrap();
        host.write(file, 0, b"self").unwrap();
        assert!(!host.finish().unsound.is_empty());
    }

    #[test]
    fn hidden_paths_are_not_visible_or_listed() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("visible"), b"visible").unwrap();
        fs::write(fixture.0.join("secret"), b"secret").unwrap();
        let host =
            WindowsHost::new(std::slice::from_ref(&fixture.0), [PathBuf::from("secret")]).unwrap();
        assert!(host.lookup(host.root(0), OsStr::new("secret")).is_err());
        let list = host.list(host.root(0), true).unwrap();
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].name, "visible");
        let trace = host.finish();
        assert_eq!(trace.listings[&fixture.0].names.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn exports_are_distinct_and_publish_canonical_paths() {
        let first = Fixture::new();
        let second = Fixture::new();
        fs::write(first.0.join("a"), b"first").unwrap();
        fs::write(second.0.join("a"), b"second").unwrap();
        let host = WindowsHost::new(&[first.0.clone(), second.0.clone()], []).unwrap();
        assert_eq!(host.export_count(), 2);
        assert_eq!(host.export_path(0), Some(first.0.clone()));
        assert_eq!(host.export_path(1), Some(second.0.clone()));
        assert_eq!(host.export_path(2), None);
        let (one, _) = host.lookup(host.root(0), OsStr::new("a")).unwrap();
        let (two, _) = host.lookup(host.root(1), OsStr::new("a")).unwrap();
        assert_ne!(one, two);
        let mut data = [0; 6];
        assert_eq!(host.read(two, 0, &mut data).unwrap().0, 6);
        assert_eq!(&data, b"second");
    }

    #[test]
    fn junction_is_exposed_as_a_symlink() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("target")).unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J", "junction", "target"])
            .current_dir(&fixture.0)
            .status()
            .unwrap();
        assert!(status.success());
        let host = fixture.host();
        let (node, attr) = host.lookup(host.root(0), OsStr::new("junction")).unwrap();
        assert_eq!(attr.kind, Kind::Symlink);
        assert!(!host.readlink(node).unwrap().is_empty());
    }

    fn short_rename_case(directory: bool, replace: bool, destination: &str) -> io::Result<()> {
        let fixture = Fixture::new();
        let source = fixture.0.join("source");
        let target = fixture.0.join(destination);
        if directory {
            fs::create_dir(&source)?;
            fs::write(source.join("child"), b"source")?;
            if replace {
                fs::create_dir(&target)?;
            }
        } else {
            fs::write(&source, b"source")?;
            if replace {
                fs::write(&target, b"previous")?;
            }
        }
        let host = fixture.host();
        let root = host.root(0);
        if directory {
            let (dir, _) = host.lookup(root, OsStr::new("source"))?;
            let (child, _) = host.lookup(dir, OsStr::new("child"))?;
            host.read(child, 0, &mut [0; 6])?;
        }
        host.rename(root, OsStr::new("source"), root, OsStr::new(destination))?;
        let value = if directory {
            fs::read(target.join("child"))?
        } else {
            fs::read(target)?
        };
        if value != b"source" || source.exists() {
            return Err(io::Error::other(
                "renamed contents or source name were wrong",
            ));
        }
        Ok(())
    }

    fn compare_short_rename(directory: bool, replace: bool) {
        let control = short_rename_case(directory, replace, "long");
        let short = short_rename_case(directory, replace, "x");
        eprintln!("long-name control: {control:?}; one-unit target: {short:?}");
        assert!(control.is_ok(), "long-name control failed: {control:?}");
        assert!(short.is_ok(), "one-unit target failed: {short:?}");
    }

    #[test]
    fn windows_short_rename_file() {
        compare_short_rename(false, false);
    }

    #[test]
    fn windows_short_rename_file_replace() {
        compare_short_rename(false, true);
    }

    #[test]
    fn windows_short_rename_directory() {
        compare_short_rename(true, false);
    }

    #[test]
    fn windows_short_rename_directory_replace() {
        compare_short_rename(true, true);
    }

    #[test]
    fn rename_directory_with_open_child_and_file_replacement() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("from")).unwrap();
        fs::write(fixture.0.join("from").join("child"), b"child").unwrap();
        fs::write(fixture.0.join("first"), b"first").unwrap();
        fs::write(fixture.0.join("second"), b"second").unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (directory, _) = host.lookup(root, OsStr::new("from")).unwrap();
        let (child, _) = host.lookup(directory, OsStr::new("child")).unwrap();
        host.read(child, 0, &mut [0; 5]).unwrap();
        host.rename(root, OsStr::new("from"), root, OsStr::new("to"))
            .unwrap();
        assert_eq!(
            fs::read(fixture.0.join("to").join("child")).unwrap(),
            b"child"
        );
        host.rename(root, OsStr::new("first"), root, OsStr::new("second"))
            .unwrap();
        assert_eq!(fs::read(fixture.0.join("second")).unwrap(), b"first");
    }

    #[test]
    fn windows_rename_files_with_and_without_replacement_and_open_source() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("source"), b"source").unwrap();
        fs::write(fixture.0.join("destination"), b"old").unwrap();
        let held = OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2 | 0x4)
            .open(fixture.0.join("source"))
            .unwrap();
        let host = fixture.host();
        let root = host.root(0);
        host.rename(root, OsStr::new("source"), root, OsStr::new("new"))
            .unwrap();
        assert!(!fixture.0.join("source").exists());
        assert_eq!(fs::read(fixture.0.join("new")).unwrap(), b"source");
        let mut data = [0; 6];
        held.seek_read(&mut data, 0).unwrap();
        assert_eq!(&data, b"source");
        host.rename(root, OsStr::new("new"), root, OsStr::new("destination"))
            .unwrap();
        assert!(!fixture.0.join("new").exists());
        assert_eq!(fs::read(fixture.0.join("destination")).unwrap(), b"source");
        held.seek_read(&mut data, 0).unwrap();
        assert_eq!(&data, b"source");
    }

    #[test]
    fn windows_rename_directory_restores_open_descendants() {
        let fixture = Fixture::new();
        fs::create_dir_all(fixture.0.join("source/deep")).unwrap();
        fs::write(fixture.0.join("source/deep/child"), b"child").unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (source, _) = host.lookup(root, OsStr::new("source")).unwrap();
        let (deep, _) = host.lookup(source, OsStr::new("deep")).unwrap();
        let (child, _) = host.lookup(deep, OsStr::new("child")).unwrap();
        host.read(child, 0, &mut [0; 5]).unwrap();
        host.rename(root, OsStr::new("source"), root, OsStr::new("destination"))
            .unwrap();
        assert!(!fixture.0.join("source").exists());
        assert_eq!(
            fs::read(fixture.0.join("destination/deep/child")).unwrap(),
            b"child"
        );
        let mut data = [0; 5];
        host.read(child, 0, &mut data).unwrap();
        assert_eq!(&data, b"child");
        assert_eq!(host.lookup(deep, OsStr::new("child")).unwrap().0, child);
        host.rename(root, OsStr::new("destination"), root, OsStr::new("again"))
            .unwrap();
        host.read(child, 0, &mut data).unwrap();
        assert_eq!(&data, b"child");
        assert_eq!(
            fs::read(fixture.0.join("again/deep/child")).unwrap(),
            b"child"
        );
    }

    #[test]
    fn windows_delete_unlinks_open_file_and_directory() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("file"), b"old").unwrap();
        fs::create_dir(fixture.0.join("directory")).unwrap();
        let held_file = OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2 | 0x4)
            .open(fixture.0.join("file"))
            .unwrap();
        let held_directory = OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x2 | 0x4)
            .custom_flags(0x0200_0000)
            .open(fixture.0.join("directory"))
            .unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (node, _) = host.lookup(root, OsStr::new("file")).unwrap();
        host.remove(root, OsStr::new("file"), false).unwrap();
        host.remove(root, OsStr::new("directory"), true).unwrap();
        assert!(!fixture.0.join("file").exists());
        assert!(!fixture.0.join("directory").exists());
        fs::write(fixture.0.join("file"), b"new").unwrap();
        fs::create_dir(fixture.0.join("directory")).unwrap();
        let mut data = [0; 3];
        held_file.seek_read(&mut data, 0).unwrap();
        assert_eq!(&data, b"old");
        host.read(node, 0, &mut data).unwrap();
        assert_eq!(&data, b"old");
        assert!(held_directory.metadata().unwrap().is_dir());
        assert_eq!(fs::read(fixture.0.join("file")).unwrap(), b"new");
    }

    #[test]
    fn namespace_operations_write_through() {
        let fixture = Fixture::new();
        let host = fixture.host();
        let root = host.root(0);
        let (file, _) = host
            .create(root, OsStr::new("one"), NewKind::File { mode: 0o644 }, true)
            .unwrap();
        host.write(file, 0, b"hello").unwrap();
        host.link(file, root, OsStr::new("two")).unwrap();
        host.rename(root, OsStr::new("two"), root, OsStr::new("three"))
            .unwrap();
        assert_eq!(fs::read(fixture.0.join("three")).unwrap(), b"hello");
        host.remove(root, OsStr::new("three"), false).unwrap();
        assert!(!fixture.0.join("three").exists());
        assert_eq!(fs::read(fixture.0.join("one")).unwrap(), b"hello");
    }

    #[test]
    fn own_namespace_changes_do_not_veto_a_recorded_directory() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("nested")).unwrap();
        fs::write(fixture.0.join("nested").join("source"), b"source").unwrap();
        let host = fixture.host();
        let (directory, _) = host.lookup(host.root(0), OsStr::new("nested")).unwrap();
        host.list(directory, true).unwrap();
        let (created, _) = host
            .create(
                directory,
                OsStr::new("created"),
                NewKind::File { mode: 0o644 },
                true,
            )
            .unwrap();
        host.write(created, 0, b"created").unwrap();
        host.rename(
            directory,
            OsStr::new("created"),
            directory,
            OsStr::new("renamed"),
        )
        .unwrap();
        host.remove(directory, OsStr::new("renamed"), false)
            .unwrap();
        let trace = host.finish();
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
        assert!(trace.listings.contains_key(&fixture.0.join("nested")));
        assert!(trace
            .footprint
            .entries
            .contains(&fixture.0.join("nested").join("created")));
    }

    #[test]
    fn external_input_change_still_vetoes_after_own_directory_change() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("nested")).unwrap();
        let source = fixture.0.join("nested").join("source");
        fs::write(&source, b"source").unwrap();
        let host = fixture.host();
        let (directory, _) = host.lookup(host.root(0), OsStr::new("nested")).unwrap();
        let (input, _) = host.lookup(directory, OsStr::new("source")).unwrap();
        host.read(input, 0, &mut [0; 6]).unwrap();
        host.create(
            directory,
            OsStr::new("created"),
            NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
        fs::write(source, b"externally changed").unwrap();
        let trace = host.finish();
        assert!(
            trace
                .unsound
                .iter()
                .any(|reason| reason.contains("overlay input changed")),
            "{:?}",
            trace.unsound
        );
    }

    #[test]
    fn symlink_directory_and_dangling_targets_are_classified() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("target")).unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (dir_link, attr) = host
            .create(
                root,
                OsStr::new("dirlink"),
                NewKind::Symlink {
                    target: OsString::from("target"),
                },
                true,
            )
            .unwrap();
        assert_eq!(attr.kind, Kind::Symlink);
        assert_eq!(host.readlink(dir_link).unwrap(), "target");
        let (dangling, attr) = host
            .create(
                root,
                OsStr::new("missinglink"),
                NewKind::Symlink {
                    target: OsString::from("absent"),
                },
                true,
            )
            .unwrap();
        assert_eq!(attr.kind, Kind::Symlink);
        assert_eq!(host.readlink(dangling).unwrap(), "absent");
        assert!(
            fs::symlink_metadata(fixture.0.join("dirlink"))
                .unwrap()
                .file_attributes()
                & 0x10
                != 0
        );
        assert_eq!(
            fs::symlink_metadata(fixture.0.join("missinglink"))
                .unwrap()
                .file_attributes()
                & 0x10,
            0
        );
        let trace = host.finish();
        assert!(trace.touched.contains_key(&fixture.0.join("target")));
        assert!(trace.touched.contains_key(&fixture.0.join("absent")));
    }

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
    #[test]
    fn windows_rename_replaces_empty_directory_and_preserves_nonempty_target() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("source")).unwrap();
        fs::create_dir(fixture.0.join("empty")).unwrap();
        fs::create_dir(fixture.0.join("nonempty")).unwrap();
        fs::write(fixture.0.join("nonempty/child"), b"old").unwrap();
        let host = fixture.host();
        let root = host.root(0);
        let (source, _) = host.lookup(root, OsStr::new("source")).unwrap();
        host.rename(root, OsStr::new("source"), root, OsStr::new("empty"))
            .unwrap();
        assert!(!fixture.0.join("source").exists());
        assert_eq!(host.lookup(root, OsStr::new("empty")).unwrap().0, source);
        let error = host
            .rename(root, OsStr::new("empty"), root, OsStr::new("nonempty"))
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(145)); // ERROR_DIR_NOT_EMPTY
        assert!(fixture.0.join("empty").is_dir());
        assert_eq!(fs::read(fixture.0.join("nonempty/child")).unwrap(), b"old");
    }
    #[test]
    fn windows_remove_temporary_directory_then_create_sibling() {
        let fixture = Fixture::new();
        fs::create_dir(fixture.0.join("output")).unwrap();
        let host = fixture.host();
        let (output, _) = host.lookup(host.root(0), OsStr::new("output")).unwrap();
        let (temporary, _) = host
            .create(
                output,
                OsStr::new("temporary"),
                NewKind::Dir { mode: 0o755 },
                true,
            )
            .unwrap();
        host.create(
            temporary,
            OsStr::new("child"),
            NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
        host.remove(temporary, OsStr::new("child"), false).unwrap();
        host.remove(output, OsStr::new("temporary"), true).unwrap();
        host.create(
            output,
            OsStr::new("sibling"),
            NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
        let trace = host.finish();
        assert!(trace.unsound.is_empty(), "{:?}", trace.unsound);
    }
}

//! Windows SMB drive mapping with in-memory credentials.

use std::ffi::{c_void, OsStr};
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr::{null, null_mut};

#[repr(C)]
struct NetResource {
    scope: u32,
    resource_type: u32,
    display_type: u32,
    usage: u32,
    local_name: *const u16,
    remote_name: *const u16,
    comment: *const u16,
    provider: *const u16,
}

#[repr(C)]
struct TransportOption {
    tag: u32,
    length: u16,
    reserved: u16,
    transport_type: u32,
    skip_certificate_check: u8,
    tcp_port: u16,
    quic_port: u16,
    rdma_port: u16,
    flags: u32,
}

#[link(name = "mpr")]
extern "system" {
    fn WNetAddConnection4W(
        owner: isize,
        resource: *const NetResource,
        auth: *const u8,
        auth_len: u32,
        flags: u32,
        options: *const c_void,
        options_len: u32,
    ) -> u32;
    fn WNetCancelConnection2W(name: *const u16, flags: u32, force: i32) -> u32;
    fn WNetGetConnectionW(local: *const u16, remote: *mut u16, length: *mut u32) -> u32;
}

#[link(name = "kernel32")]
extern "system" {
    fn QueryDosDeviceW(name: *const u16, target: *mut u16, max: u32) -> u32;
    fn DefineDosDeviceW(flags: u32, name: *const u16, target: *const u16) -> i32;
    fn GetLogicalDrives() -> u32;
}

fn debug_mapping(drive: &OsStr, name: &[u16], operation: &str, status: u32) {
    if std::env::var_os("STOOP_DEBUG").is_none() {
        return;
    }
    let mut target = vec![0u16; 1024];
    let length =
        unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    let end = target.iter().position(|&ch| ch == 0).unwrap_or(0);
    eprintln!(
        "stoop: windows overlay: {operation} {} status={status} logical={:#x} dos_length={length} dos_target={:?}",
        drive.to_string_lossy(),
        unsafe { GetLogicalDrives() },
        std::ffi::OsString::from_wide(&target[..end])
    );
}

#[link(name = "secur32")]
extern "system" {
    fn SspiEncodeStringsAsAuthIdentity(
        user: *const u16,
        domain: *const u16,
        password: *const u16,
        identity: *mut *mut c_void,
    ) -> u32;
    fn SspiMarshalAuthIdentity(identity: *mut c_void, len: *mut u32, bytes: *mut *mut u8) -> u32;
    fn SspiFreeAuthIdentity(identity: *mut c_void);
    fn SspiLocalFree(buffer: *mut c_void);
}

/// WNet can forget a disconnected connection while its DOS drive remains mapped.
/// Remove only the exact redirector target recorded for this run.
fn remove_orphaned_mapping(
    name: &[u16],
    drive: &OsStr,
    expected_remote: &OsStr,
    status: u32,
) -> io::Result<()> {
    let mut target = vec![0u16; 1024];
    let length =
        unsafe { QueryDosDeviceW(name.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    if length == 0 {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(2) && status == 2250 {
            Ok(())
        } else if error.raw_os_error() == Some(2) {
            result(status)
        } else {
            Err(error)
        };
    }
    let end = target.iter().position(|&ch| ch == 0).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "unterminated DOS drive target")
    })?;
    let target_name = std::ffi::OsString::from_wide(&target[..end]);
    let target_name = target_name.to_string_lossy();
    let prefix = format!(r"\Device\LanmanRedirector\;{}", drive.to_string_lossy());
    let remote = expected_remote.to_string_lossy();
    let expected = remote
        .strip_prefix(r"\\")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid expected SMB share"))?;
    let matches = target_name
        .get(..prefix.len())
        .is_some_and(|value| value.eq_ignore_ascii_case(&prefix))
        && target_name
            .get(prefix.len()..)
            .and_then(|value| value.split_once('\\'))
            .is_some_and(|(id, share)| {
                id.len() == 16
                    && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                    && share.eq_ignore_ascii_case(expected)
            });
    if !matches {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "drive belongs to another mapping",
        ));
    }
    if unsafe { DefineDosDeviceW(0x1 | 0x2 | 0x4 | 0x8, name.as_ptr(), target.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut remaining = [0u16; 1024];
    if unsafe {
        QueryDosDeviceW(
            name.as_ptr(),
            remaining.as_mut_ptr(),
            remaining.len() as u32,
        )
    } != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "another DOS mapping remains on the drive",
        ));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(2) {
        Ok(())
    } else {
        Err(error)
    }
}
fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut value: Vec<u16> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "embedded NUL"));
    }
    value.push(0);
    Ok(value)
}

fn result(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

struct Identity(*mut c_void);
impl Drop for Identity {
    fn drop(&mut self) {
        unsafe { SspiFreeAuthIdentity(self.0) }
    }
}

struct Marshalled(*mut u8);
impl Drop for Marshalled {
    fn drop(&mut self) {
        unsafe { SspiLocalFree(self.0.cast()) }
    }
}

/// Map one export without exposing the password in a process command line.
pub(super) fn connect(drive: &OsStr, remote: &OsStr, port: u16, password: &str) -> io::Result<()> {
    let drive = wide(drive)?;
    let remote = wide(remote)?;
    let user = wide(OsStr::new("ovnfs"))?;
    let mut secret = wide(OsStr::new(password))?;
    let mut identity = null_mut();
    let status = unsafe {
        SspiEncodeStringsAsAuthIdentity(user.as_ptr(), null(), secret.as_ptr(), &mut identity)
    };
    secret.fill(0);
    result(status)?;
    let identity = Identity(identity);
    let mut auth_len = 0;
    let mut auth = null_mut();
    result(unsafe { SspiMarshalAuthIdentity(identity.0, &mut auth_len, &mut auth) })?;
    let auth = Marshalled(auth);
    let resource = NetResource {
        scope: 0,
        resource_type: 1,
        display_type: 0,
        usage: 0,
        local_name: drive.as_ptr(),
        remote_name: remote.as_ptr(),
        comment: null(),
        provider: null(),
    };
    let transport = TransportOption {
        tag: 0x5061_7254,
        length: size_of::<TransportOption>() as u16,
        reserved: 0,
        transport_type: 1,
        skip_certificate_check: 0,
        tcp_port: port,
        quic_port: 0,
        rdma_port: 0,
        flags: 1,
    };
    let (options, options_len) = if port == 445 {
        (null(), 0)
    } else {
        (
            (&transport as *const TransportOption).cast(),
            size_of::<TransportOption>() as u32,
        )
    };
    if std::env::var_os("STOOP_PROBE_PRECLEAR").is_some() {
        let ipc = wide(OsStr::new(r"\\127.0.0.1\IPC$"))?;
        let share_status = unsafe { WNetCancelConnection2W(remote.as_ptr(), 0, 1) };
        let ipc_status = unsafe { WNetCancelConnection2W(ipc.as_ptr(), 0, 1) };
        eprintln!("SMB_PROBE_PRECLEAR share={share_status} ipc={ipc_status}");
    }
    let mut status =
        unsafe { WNetAddConnection4W(0, &resource, auth.0, auth_len, 4, options, options_len) };
    if std::env::var_os("STOOP_PROBE_RETRY").is_some() {
        let server_end = remote.iter().skip(2).position(|&c| c == b'\\' as u16);
        let server = server_end.map(|end| {
            let mut value = remote[..end + 2].to_vec();
            value.push(0);
            value
        });
        for attempt in 1..=3 {
            if status != 67 && status != 1219 {
                break;
            }
            let share_status = unsafe { WNetCancelConnection2W(remote.as_ptr(), 0, 1) };
            let server_status = server
                .as_ref()
                .map(|name| unsafe { WNetCancelConnection2W(name.as_ptr(), 0, 1) });
            eprintln!("SMB_PROBE_RETRY attempt={attempt} initial={status} cancel_share={share_status} cancel_server={server_status:?}");
            std::thread::sleep(std::time::Duration::from_millis(200));
            status = unsafe {
                WNetAddConnection4W(0, &resource, auth.0, auth_len, 4, options, options_len)
            };
            eprintln!("SMB_PROBE_RETRY_RESULT attempt={attempt} status={status}");
        }
    }
    result(status)
}

/// Disconnect only if the drive still points to this run's share.
pub(super) fn disconnect(drive: &OsStr, expected_remote: &OsStr) -> io::Result<()> {
    let name = wide(drive)?;
    let mut size = 512;
    let mut remote = vec![0u16; size as usize];
    let mut status = unsafe { WNetGetConnectionW(name.as_ptr(), remote.as_mut_ptr(), &mut size) };
    if status == 234 {
        remote.resize(size as usize, 0);
        status = unsafe { WNetGetConnectionW(name.as_ptr(), remote.as_mut_ptr(), &mut size) };
    }
    debug_mapping(drive, &name, "WNetGetConnection", status);
    if status == 2250 || status == 1201 {
        return remove_orphaned_mapping(&name, drive, expected_remote, status);
    }
    result(status)?;
    let end = remote
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(remote.len());
    let found = std::ffi::OsString::from_wide(&remote[..end]);
    if !found
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected_remote.to_string_lossy())
    {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "drive belongs to another mapping",
        ));
    }
    if std::env::var_os("STOOP_PROBE_UNFORCED").is_some() {
        let started = std::time::Instant::now();
        for attempt in 0..=100 {
            let code = unsafe { WNetCancelConnection2W(name.as_ptr(), 0, 0) };
            eprintln!(
                "SMB_UNFORCED attempt={attempt} status={code} elapsed_ms={}",
                started.elapsed().as_millis()
            );
            if code == 0 {
                return Ok(());
            }
            if attempt == 100 || std::env::var_os("STOOP_PROBE_FIRST_ONLY").is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let status = unsafe { WNetCancelConnection2W(name.as_ptr(), 0, 1) };
    debug_mapping(drive, &name, "WNetCancelConnection", status);
    result(status)
}

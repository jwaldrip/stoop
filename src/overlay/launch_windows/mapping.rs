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

extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

type EncodeFn =
    unsafe extern "system" fn(*const u16, *const u16, *const u16, *mut *mut c_void) -> u32;
type MarshalFn = unsafe extern "system" fn(*mut c_void, *mut u32, *mut *mut u8) -> u32;
type FreeFn = unsafe extern "system" fn(*mut c_void);

/// The Sspi identity functions live in sspicli.dll. They are resolved at run time so the
/// binary never links sspicli.lib, which some Windows SDK installs do not provide.
struct Sspi {
    encode: EncodeFn,
    marshal: MarshalFn,
    free: FreeFn,
    local_free: FreeFn,
}

impl Sspi {
    fn load() -> Option<Self> {
        let name = wide(OsStr::new("sspicli.dll")).ok()?;
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let symbol = |name: &[u8]| {
            let address = unsafe { GetProcAddress(module, name.as_ptr()) };
            (!address.is_null()).then_some(address)
        };
        unsafe {
            Some(Self {
                encode: std::mem::transmute::<*mut c_void, EncodeFn>(symbol(
                    b"SspiEncodeStringsAsAuthIdentity\0",
                )?),
                marshal: std::mem::transmute::<*mut c_void, MarshalFn>(symbol(
                    b"SspiMarshalAuthIdentity\0",
                )?),
                free: std::mem::transmute::<*mut c_void, FreeFn>(symbol(
                    b"SspiFreeAuthIdentity\0",
                )?),
                local_free: std::mem::transmute::<*mut c_void, FreeFn>(symbol(b"SspiLocalFree\0")?),
            })
        }
    }
}

fn sspi() -> io::Result<&'static Sspi> {
    static SSPI: std::sync::LazyLock<Option<Sspi>> = std::sync::LazyLock::new(Sspi::load);
    SSPI.as_ref()
        .ok_or_else(|| io::Error::other("sspicli.dll does not export the Sspi identity functions"))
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

struct Identity(*mut c_void, FreeFn);
impl Drop for Identity {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0) }
    }
}

struct Marshalled(*mut u8, FreeFn);
impl Drop for Marshalled {
    fn drop(&mut self) {
        unsafe { (self.1)(self.0.cast()) }
    }
}

/// Map one export without exposing the password in a process command line.
pub(super) fn connect(drive: &OsStr, remote: &OsStr, port: u16, password: &str) -> io::Result<()> {
    let drive = wide(drive)?;
    let remote = wide(remote)?;
    let user = wide(OsStr::new("ovnfs"))?;
    let mut secret = wide(OsStr::new(password))?;
    let mut identity = null_mut();
    let sspi = sspi().inspect_err(|_| secret.fill(0))?;
    let status = unsafe { (sspi.encode)(user.as_ptr(), null(), secret.as_ptr(), &mut identity) };
    secret.fill(0);
    result(status)?;
    let identity = Identity(identity, sspi.free);
    let mut auth_len = 0;
    let mut auth = null_mut();
    result(unsafe { (sspi.marshal)(identity.0, &mut auth_len, &mut auth) })?;
    let auth = Marshalled(auth, sspi.local_free);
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
    result(unsafe { WNetAddConnection4W(0, &resource, auth.0, auth_len, 4, options, options_len) })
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
    if status == 2250 || status == 1201 {
        return Ok(());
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
    result(unsafe { WNetCancelConnection2W(name.as_ptr(), 0, 1) })
}

//! Bind a loopback SMB listener without requiring the Windows Server driver to release its wildcard socket.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::os::windows::io::{AsRawSocket, FromRawSocket};

#[repr(C)]
struct SockAddrIn {
    family: u16,
    port: u16,
    address: u32,
    zero: [u8; 8],
}

#[link(name = "ws2_32")]
extern "system" {
    fn socket(family: i32, kind: i32, protocol: i32) -> usize;
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const i8, length: i32) -> i32;
    fn bind(socket: usize, address: *const SockAddrIn, length: i32) -> i32;
    fn listen(socket: usize, backlog: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

pub(super) fn bind_reuse(address: SocketAddrV4) -> io::Result<TcpListener> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SMB requires loopback",
        ));
    }
    // Initialize Winsock through std before creating a socket for std to own.
    drop(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?);
    let socket = unsafe { socket(2, 1, 6) };
    if socket == usize::MAX {
        return Err(last_error());
    }
    let listener = unsafe { TcpListener::from_raw_socket(socket as _) };
    let enabled: i32 = 1;
    if unsafe {
        setsockopt(
            listener.as_raw_socket() as usize,
            0xffff,
            4,
            (&enabled as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    } != 0
    {
        return Err(last_error());
    }
    let raw = SockAddrIn {
        family: 2,
        port: address.port().to_be(),
        address: u32::from_ne_bytes(address.ip().octets()),
        zero: [0; 8],
    };
    if unsafe {
        bind(
            listener.as_raw_socket() as usize,
            &raw,
            std::mem::size_of::<SockAddrIn>() as i32,
        )
    } != 0
        || unsafe { listen(listener.as_raw_socket() as usize, 128) } != 0
    {
        return Err(last_error());
    }
    Ok(listener)
}

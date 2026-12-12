//! Pass a FUSE device from a privileged mount namespace to the observer.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// A single byte associates one SCM_RIGHTS descriptor with one message.
pub(crate) fn send_fd(socket: &UnixStream, fd: RawFd) -> io::Result<()> {
    send_fd_with_marker(socket, fd, b'F')
}

// glibc and musl expose different integer types for ancillary lengths.
#[allow(clippy::unnecessary_cast)]
fn send_fd_with_marker(socket: &UnixStream, fd: RawFd, marker: u8) -> io::Result<()> {
    let mut byte = [marker];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    // usize gives cmsghdr the alignment required by CMSG_FIRSTHDR.
    let mut control = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd);
    }
    loop {
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent == 1 {
            return Ok(());
        }
        if sent >= 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete descriptor message",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Receive exactly one descriptor, already close-on-exec. Every received fd is owned even on error.
pub(crate) fn receive_fd(socket: &UnixStream) -> io::Result<OwnedFd> {
    receive_fd_with_marker(socket, b'F')
}

/// fusermount3 sends a NUL byte instead of the marker used by stoop helpers.
pub(crate) fn receive_fusermount_fd(socket: &UnixStream) -> io::Result<OwnedFd> {
    receive_fd_with_marker(socket, 0)
}

#[allow(clippy::unnecessary_cast)]
fn receive_fd_with_marker(socket: &UnixStream, marker: u8) -> io::Result<OwnedFd> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: byte.len(),
    };
    let mut control = [0usize; 8];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control) as _;
    let received = loop {
        let result = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if result >= 0 {
            break result;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut fds = Vec::new();
    let mut valid = received == 1 && byte[0] == marker && msg.msg_flags & libc::MSG_CTRUNC == 0;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let length = ((*cmsg).cmsg_len as usize).saturating_sub(header);
                valid &= length.is_multiple_of(mem::size_of::<RawFd>());
                for index in 0..length / mem::size_of::<RawFd>() {
                    let raw =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>().add(index));
                    fds.push(OwnedFd::from_raw_fd(raw));
                }
            } else {
                valid = false;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if !valid || fds.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected one FUSE descriptor",
        ));
    }
    Ok(fds.pop().unwrap())
}

/// Maximum descriptors in one inherited-descriptor message.
pub(crate) const FD_CHUNK_MAX: usize = 128;

/// Send target descriptor numbers and their open file descriptions in one message.
#[allow(clippy::unnecessary_cast)]
pub(crate) fn send_fd_chunk(socket: &UnixStream, fds: &[(i32, RawFd)]) -> io::Result<()> {
    if fds.is_empty() || fds.len() > FD_CHUNK_MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid descriptor chunk count",
        ));
    }
    let mut payload = [0u8; 4 + FD_CHUNK_MAX * 4];
    payload[..4].copy_from_slice(&(fds.len() as u32).to_ne_bytes());
    for (index, (target, _)) in fds.iter().enumerate() {
        payload[4 + index * 4..8 + index * 4].copy_from_slice(&target.to_ne_bytes());
    }
    let length = 4 + fds.len() * 4;
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: length,
    };
    // `usize` supplies cmsghdr alignment. Cast ancillary lengths for glibc and musl.
    let mut control = [0usize; 140];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let bytes = (fds.len() * mem::size_of::<RawFd>()) as u32;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(bytes) } as _;
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(bytes) as _;
        for (index, (_, fd)) in fds.iter().enumerate() {
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>().add(index), *fd);
        }
    }
    loop {
        let sent = unsafe { libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if sent == length as isize {
            return Ok(());
        }
        if sent >= 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "incomplete descriptor chunk",
            ));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Receive a chunk, owning every descriptor even if validation fails.
pub(crate) fn receive_fd_chunk(socket: &UnixStream) -> io::Result<Vec<(i32, OwnedFd)>> {
    receive_fd_chunk_with_capacity(socket, FD_CHUNK_MAX)
}

#[allow(clippy::unnecessary_cast)]
fn receive_fd_chunk_with_capacity(
    socket: &UnixStream,
    capacity: usize,
) -> io::Result<Vec<(i32, OwnedFd)>> {
    let mut payload = [0u8; 4 + FD_CHUNK_MAX * 4];
    let mut iov = libc::iovec {
        iov_base: payload.as_mut_ptr().cast(),
        iov_len: payload.len(),
    };
    let mut control = [0usize; 140];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    let control_bytes = (capacity * mem::size_of::<RawFd>()) as u32;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(control_bytes) } as _;
    let received = loop {
        let result = unsafe { libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if result >= 0 {
            break result as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    let mut received_fds = Vec::new();
    let mut valid = msg.msg_flags & libc::MSG_CTRUNC == 0;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header = libc::CMSG_LEN(0) as usize;
                let length = ((*cmsg).cmsg_len as usize).saturating_sub(header);
                valid &= length.is_multiple_of(mem::size_of::<RawFd>());
                for index in 0..length / mem::size_of::<RawFd>() {
                    let raw =
                        std::ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>().add(index));
                    received_fds.push(OwnedFd::from_raw_fd(raw));
                }
            } else {
                valid = false;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    let count = if received >= 4 {
        u32::from_ne_bytes(payload[..4].try_into().unwrap()) as usize
    } else {
        0
    };
    if !valid
        || count == 0
        || count > FD_CHUNK_MAX
        || count != received_fds.len()
        || received != 4 + count * 4
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid inherited descriptor chunk",
        ));
    }
    Ok(received_fds
        .into_iter()
        .enumerate()
        .map(|(index, fd)| {
            let offset = 4 + index * 4;
            let target = i32::from_ne_bytes(payload[offset..offset + 4].try_into().unwrap());
            (target, fd)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::overlay::{Bind, Server};
    use std::io::Write;
    use std::os::unix::net::UnixDatagram;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn passed_descriptor_serves_fuse_requests_and_is_cloexec() {
        let root = std::env::temp_dir().join(format!("stoop-fdpass-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let host = Arc::new(
            crate::overlay::host_unix::UnixHost::new(std::slice::from_ref(&root), []).unwrap(),
        );
        let (kernel, device) = UnixDatagram::pair().unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (sender, receiver) = UnixStream::pair().unwrap();
        send_fd(&sender, device.as_raw_fd()).unwrap();
        drop(device);
        let received = receive_fd(&receiver).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );
        let mut server = crate::overlay::fuse::FuseServer::start(
            host,
            Bind::Fuse {
                devices: vec![received.as_raw_fd()],
                mapped_gid: None,
            },
        )
        .unwrap();
        drop(received);
        let mut request = Vec::new();
        request.extend_from_slice(&56u32.to_ne_bytes());
        request.extend_from_slice(&26u32.to_ne_bytes());
        request.extend_from_slice(&1u64.to_ne_bytes());
        request.extend_from_slice(&0u64.to_ne_bytes());
        request.extend_from_slice(&[0u8; 16]);
        for value in [7u32, 31, 131072, 0] {
            request.extend_from_slice(&value.to_ne_bytes());
        }
        kernel.send(&request).unwrap();
        let mut reply = [0u8; 256];
        let n = kernel.recv(&mut reply).unwrap();
        assert!(n >= 40);
        assert_eq!(u64::from_ne_bytes(reply[8..16].try_into().unwrap()), 1);
        assert_eq!(i32::from_ne_bytes(reply[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(reply[16..20].try_into().unwrap()), 7);
        server.shutdown().unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn rejects_message_without_descriptor() {
        let (mut sender, receiver) = UnixStream::pair().unwrap();
        sender.write_all(b"F").unwrap();
        assert_eq!(
            receive_fd(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn fusermount_marker_is_distinct_from_stoop_marker() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (device, _peer) = UnixDatagram::pair().unwrap();
        send_fd_with_marker(&sender, device.as_raw_fd(), 0).unwrap();
        let received = receive_fusermount_fd(&receiver).unwrap();
        assert_ne!(
            unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            0
        );

        send_fd_with_marker(&sender, device.as_raw_fd(), b'F').unwrap();
        assert_eq!(
            receive_fusermount_fd(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        send_fd_with_marker(&sender, device.as_raw_fd(), 0).unwrap();
        assert_eq!(
            receive_fd(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn inherited_descriptor_chunks_preserve_targets_and_cloexec() {
        let source = std::fs::File::open("/dev/null").unwrap();
        for count in [1, 128, 129] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            let targets: Vec<_> = (0..count)
                .map(|index| (1000 + index as i32, source.as_raw_fd()))
                .collect();
            for chunk in targets.chunks(FD_CHUNK_MAX) {
                send_fd_chunk(&sender, chunk).unwrap();
            }
            let mut received = Vec::new();
            while received.len() < count {
                received.extend(receive_fd_chunk(&receiver).unwrap());
            }
            assert_eq!(received.len(), count);
            for ((actual, fd), (expected, _)) in received.iter().zip(&targets) {
                assert_eq!(actual, expected);
                assert_ne!(
                    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
                    0
                );
            }
        }
    }

    #[test]
    fn inherited_descriptor_chunk_rejects_short_payload() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let source = std::fs::File::open("/dev/null").unwrap();
        send_fd(&sender, source.as_raw_fd()).unwrap();
        assert_eq!(
            receive_fd_chunk(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    #[allow(clippy::unnecessary_cast)]
    fn inherited_descriptor_chunk_rejects_mismatched_count() {
        let (sender, receiver) = UnixStream::pair().unwrap();
        let source = std::fs::File::open("/dev/null").unwrap();
        let mut payload = [0u8; 12];
        payload[..4].copy_from_slice(&2u32.to_ne_bytes());
        payload[4..8].copy_from_slice(&7i32.to_ne_bytes());
        payload[8..12].copy_from_slice(&9i32.to_ne_bytes());
        let mut iov = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        let mut control = [0usize; 8];
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) } as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), source.as_raw_fd());
            assert_eq!(
                libc::sendmsg(sender.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                12
            );
        }
        assert_eq!(
            receive_fd_chunk(&receiver).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn truncated_inherited_descriptor_chunk_closes_received_fds() {
        const CHILD: &str = "STOOP_TEST_FDPASS_TRUNCATED_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "overlay::fdpass::tests::truncated_inherited_descriptor_chunk_closes_received_fds"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }
        let (sender, receiver) = UnixStream::pair().unwrap();
        let source = std::fs::File::open("/dev/null").unwrap();
        let before = std::fs::read_dir("/proc/self/fd").unwrap().count();
        let fds: Vec<_> = (0..8).map(|n| (n + 3, source.as_raw_fd())).collect();
        send_fd_chunk(&sender, &fds).unwrap();
        assert_eq!(
            receive_fd_chunk_with_capacity(&receiver, 1)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let after = std::fs::read_dir("/proc/self/fd").unwrap().count();
        assert_eq!(
            after, before,
            "truncated SCM_RIGHTS message leaked descriptors"
        );
    }
}

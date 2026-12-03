//! Fail-closed identity checks for Unix stream peers.

use std::collections::HashSet;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct SocketId {
    dev: u64,
    ino: u64,
}

pub(super) struct Peer {
    pub(super) socket: u64,
    cookie: u64,
    peer_pidfd: OwnedFd,
}

pub(super) fn socket_id(tid: i32, fd: i32) -> Option<SocketId> {
    let metadata = fs::metadata(format!("/proc/{tid}/fd/{fd}")).ok()?;
    metadata.file_type().is_socket().then_some(SocketId {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn same_socket(
    expected: Option<SocketId>,
    before: SocketId,
    duplicate: SocketId,
    after: Option<SocketId>,
) -> bool {
    expected.is_none_or(|expected| expected == before)
        && before == duplicate
        && after == Some(before)
}

fn safe_socket_type(kind: Option<i32>) -> bool {
    matches!(kind, Some(libc::SOCK_STREAM | libc::SOCK_SEQPACKET))
}

fn unique_fd_table(tid: i32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{tid}/status")) else {
        return false;
    };
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|value| value.trim().parse::<i32>().ok())
    };
    field("Tgid:") == Some(tid) && field("Threads:") == Some(1)
}

fn socket_option(fd: i32, option: i32) -> Option<i32> {
    let mut value = 0i32;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            &mut value as *mut _ as *mut _,
            &mut len,
        )
    };
    (result == 0 && len as usize == std::mem::size_of_val(&value)).then_some(value)
}

fn socket_cookie(fd: i32) -> Option<u64> {
    let mut value = 0u64;
    let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            &mut value as *mut _ as *mut _,
            &mut len,
        )
    };
    (result == 0 && len as usize == std::mem::size_of_val(&value)).then_some(value)
}

/// Duplicate exactly the descriptor that entered connect, or the freshly returned accept fd.
/// A shared table can replace either number while the tracee is stopped, so it is refused.
pub(super) fn inspect(
    tid: i32,
    fd: i32,
    expected: Option<SocketId>,
    shared: bool,
) -> Result<Peer, &'static str> {
    if shared {
        return Err("descriptor table was shared");
    }
    if !unique_fd_table(tid) {
        return Err("descriptor table is not exclusive or cannot be inspected");
    }
    let before = socket_id(tid, fd).ok_or("socket descriptor is unavailable")?;
    if expected.is_some_and(|identity| identity != before) {
        return Err("socket descriptor changed after syscall entry");
    }
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, tid, 0) } as i32;
    if pidfd < 0 {
        return Err("pidfd_open was refused");
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    let duplicate =
        unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0) } as i32;
    if duplicate < 0 {
        return Err("pidfd_getfd was refused");
    }
    let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(duplicate.as_raw_fd(), &mut stat) } != 0
        || !same_socket(
            expected,
            before,
            SocketId {
                dev: stat.st_dev,
                ino: stat.st_ino,
            },
            socket_id(tid, fd),
        )
    {
        return Err("socket descriptor identity changed");
    }
    if socket_option(duplicate.as_raw_fd(), libc::SO_DOMAIN) != Some(libc::AF_UNIX)
        || !safe_socket_type(socket_option(duplicate.as_raw_fd(), libc::SO_TYPE))
    {
        return Err("socket is not an inspectable Unix stream or seqpacket");
    }
    let cookie = socket_cookie(duplicate.as_raw_fd()).ok_or("socket cookie is unavailable")?;
    let peer_pidfd = socket_option(duplicate.as_raw_fd(), libc::SO_PEERPIDFD)
        .ok_or("SO_PEERPIDFD is unavailable or was refused")?;
    if peer_pidfd < 0 {
        return Err("SO_PEERPIDFD returned an invalid descriptor");
    }
    let peer_pidfd = unsafe { OwnedFd::from_raw_fd(peer_pidfd) };
    Ok(Peer {
        socket: before.ino,
        cookie,
        peer_pidfd,
    })
}

fn peer_pid(peer: &Peer) -> Option<i32> {
    let info =
        fs::read_to_string(format!("/proc/self/fdinfo/{}", peer.peer_pidfd.as_raw_fd())).ok()?;
    pidfd_pid(&info)
}

fn pidfd_pid(info: &str) -> Option<i32> {
    let pid = info
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))?
        .trim()
        .parse::<i32>()
        .ok()?;
    (pid > 0).then_some(pid)
}

fn diag_peer(peer: &Peer) -> Option<u64> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const UDIAG_SHOW_PEER: u32 = 4;
    let inode = u32::try_from(peer.socket)
        .ok()
        .filter(|inode| *inode != 0)?;
    let raw = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 4) };
    if raw < 0 {
        return None;
    }
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut request = [0u8; 40];
    request[0..4].copy_from_slice(&40u32.to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&1u16.to_ne_bytes());
    request[8..12].copy_from_slice(&1u32.to_ne_bytes());
    request[16] = libc::AF_UNIX as u8;
    request[20..24].copy_from_slice(&u32::MAX.to_ne_bytes());
    request[24..28].copy_from_slice(&inode.to_ne_bytes());
    request[28..32].copy_from_slice(&UDIAG_SHOW_PEER.to_ne_bytes());
    request[32..36].copy_from_slice(&(peer.cookie as u32).to_ne_bytes());
    request[36..40].copy_from_slice(&((peer.cookie >> 32) as u32).to_ne_bytes());
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            request.as_ptr() as *const _,
            request.len(),
            0,
            &kernel as *const _ as *const _,
            std::mem::size_of_val(&kernel) as libc::socklen_t,
        )
    };
    if sent != request.len() as isize {
        return None;
    }
    let mut ready = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut ready, 1, 1000) } != 1 || ready.revents & libc::POLLIN == 0 {
        return None;
    }
    let mut response = [0u8; 4096];
    let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut sender_len = std::mem::size_of_val(&sender) as libc::socklen_t;
    let len = unsafe {
        libc::recvfrom(
            socket.as_raw_fd(),
            response.as_mut_ptr() as *mut _,
            response.len(),
            libc::MSG_TRUNC,
            &mut sender as *mut _ as *mut _,
            &mut sender_len,
        )
    };
    if len < 0
        || len as usize > response.len()
        || sender_len as usize != std::mem::size_of_val(&sender)
        || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return None;
    }
    parse_diag(&response[..len as usize], inode, peer.cookie)
}

fn parse_diag(bytes: &[u8], inode: u32, cookie: u64) -> Option<u64> {
    let u16_at = |at| Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let u32_at = |at| Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let len = u32_at(0)? as usize;
    if len > bytes.len()
        || len < 32
        || u16_at(4)? != 20
        || u32_at(8)? != 1
        || bytes[16] != libc::AF_UNIX as u8
        || u32_at(20)? != inode
        || u32_at(24)? != cookie as u32
        || u32_at(28)? != (cookie >> 32) as u32
    {
        return None;
    }
    let mut at = 32usize;
    while at + 4 <= len {
        let size = u16_at(at)? as usize;
        if size < 4 || at.checked_add(size)? > len {
            return None;
        }
        if u16_at(at + 2)? == 2 && size == 8 {
            let peer = u32_at(at + 4)?;
            return (peer != 0).then_some(u64::from(peer));
        }
        at = at.checked_add((size + 3) & !3)?;
    }
    None
}

fn visible_proc_mount(mountinfo: &str) -> bool {
    let mut found = false;
    for line in mountinfo.lines() {
        let Some((before, after)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = before.split_whitespace();
        let (Some(root), Some(mount), Some(_options)) =
            (fields.nth(3), fields.next(), fields.next())
        else {
            return false;
        };
        if mount != "/proc" {
            continue;
        }
        if root != "/" || after.split_whitespace().next() != Some("proc") {
            return false;
        }
        for option in line.split(|ch: char| ch == ',' || ch.is_ascii_whitespace()) {
            if option.starts_with("hidepid=") && option != "hidepid=0" && option != "hidepid=off" {
                return false;
            }
        }
        found = true;
    }
    found
}

fn complete_proc_namespace() -> Result<(), &'static str> {
    // The initial PID namespace has a fixed kernel inode (PROC_PID_INIT_INO).
    const INITIAL_PID_NAMESPACE: u64 = 0xefff_fffc;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c"/proc".as_ptr(), &mut stat) } != 0 || stat.f_type != 0x9fa0 {
        return Err("procfs is unavailable");
    }
    // fs/proc/self.c resolves self in the proc mount's PID namespace and fails
    // when the caller is not visible there. The initial namespace has no parent.
    let own = fs::metadata("/proc/self/ns/pid").map_err(|_| "own PID namespace is inaccessible")?;
    if own.ino() != INITIAL_PID_NAMESPACE {
        return Err("tracer is outside the initial PID namespace");
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo")
        .map_err(|_| "proc mount information is inaccessible")?;
    if !visible_proc_mount(&mounts) {
        return Err("proc mount is hidden, partial, or uninspectable");
    }
    Ok(())
}

fn descriptor_read_error(error: std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::NotFound => "a task descriptor disappeared during census",
        std::io::ErrorKind::PermissionDenied => "a task descriptor read was denied",
        _ => "task descriptor is uninspectable",
    }
}

/// No inaccessible process or descriptor may be assumed not to hold the socket.
fn all_holders_traced_in(
    proc_root: &Path,
    inodes: [u64; 2],
    traced: &HashSet<i32>,
) -> Result<(), &'static str> {
    let processes = fs::read_dir(proc_root).map_err(|_| "proc process census is unavailable")?;
    let wanted = inodes.map(|inode| format!("socket:[{inode}]"));
    let mut found = [false; 2];
    for process in processes {
        let process = process.map_err(|_| "proc process census changed")?;
        if process
            .file_name()
            .to_string_lossy()
            .parse::<i32>()
            .is_err()
        {
            continue;
        }
        let tasks = fs::read_dir(process.path().join("task"))
            .map_err(|_| "process task directory is unavailable")?;
        for task in tasks {
            let task = task.map_err(|_| "process task census changed")?;
            let tid = task
                .file_name()
                .to_string_lossy()
                .parse::<i32>()
                .map_err(|_| "task identifier is invalid")?;
            let descriptors = fs::read_dir(task.path().join("fd"))
                .map_err(|_| "task descriptor directory is unavailable")?;
            for descriptor in descriptors {
                let descriptor = descriptor.map_err(|_| "task descriptor census changed")?;
                let target = fs::read_link(descriptor.path()).map_err(|error| {
                    if std::env::var_os("STOOP_CENSUS_DEBUG").is_some() {
                        let command = fs::read_to_string(task.path().join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        eprintln!(
                            "CENSUS_DEBUG tgid={} tid={} fd={} tracer={} traced={} errno={:?} comm={:?}",
                            process.file_name().to_string_lossy(),
                            tid,
                            descriptor.file_name().to_string_lossy(),
                            std::process::id(),
                            traced.contains(&tid),
                            error.raw_os_error(),
                            command
                        );
                    }
                    descriptor_read_error(error)
                })?;
                for (index, name) in wanted.iter().enumerate() {
                    if target.as_os_str() == name.as_str() {
                        found[index] = true;
                        if !traced.contains(&tid) {
                            return Err("a socket holder is outside the trace");
                        }
                    }
                }
            }
        }
    }
    if found.into_iter().all(|seen| seen) {
        Ok(())
    } else {
        Err("a socket endpoint has no inspectable holder")
    }
}

pub(super) fn peer_inode(peer: &Peer) -> Option<u64> {
    diag_peer(peer)
}

pub(super) fn pair_is_owned(
    client: &Peer,
    server: &Peer,
    traced: &HashSet<i32>,
) -> Result<(), &'static str> {
    complete_proc_namespace()?;
    if client.socket == server.socket {
        return Err("socket endpoints have the same inode");
    }
    if !peer_pid(client).is_some_and(|pid| traced.contains(&pid))
        || !peer_pid(server).is_some_and(|pid| traced.contains(&pid))
    {
        return Err("peer pidfd is stale, unavailable, or outside the trace");
    }
    if diag_peer(client) != Some(server.socket) || diag_peer(server) != Some(client.socket) {
        return Err("socket diagnostics could not match both endpoints");
    }
    all_holders_traced_in(Path::new("/proc"), [client.socket, server.socket], traced)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_or_partial_proc_mounts_cannot_authorize_a_census() {
        let visible = "1 0 0:9 / /proc rw,nosuid - proc proc rw\n";
        assert!(visible_proc_mount(visible));
        assert!(!visible_proc_mount(
            "1 0 0:9 / /proc rw - proc proc rw,hidepid=2\n"
        ));
        assert!(!visible_proc_mount("1 0 0:9 /1 /proc rw - proc proc rw\n"));
        assert!(!visible_proc_mount("1 0 0:9 / /proc rw - tmpfs tmpfs rw\n"));
        assert!(!visible_proc_mount("1 0 0:9 / /other rw - proc proc rw\n"));
        assert!(!visible_proc_mount("malformed\n"));
    }

    #[test]
    fn pidfd_info_rejects_exited_and_uninspectable_peers() {
        assert_eq!(pidfd_pid("Pid:\t42\nNSpid:\t42\n"), Some(42));
        assert_eq!(pidfd_pid("Pid:\t-1\n"), None);
        assert_eq!(pidfd_pid("Pid:\t0\n"), None);
        assert_eq!(pidfd_pid("Pid:\tunknown\n"), None);
        assert_eq!(pidfd_pid("NSpid:\t42\n"), None);
    }

    #[test]
    fn socket_identity_and_type_refuse_replacements() {
        let original = SocketId { dev: 1, ino: 2 };
        let replaced = SocketId { dev: 1, ino: 3 };
        assert!(same_socket(
            Some(original),
            original,
            original,
            Some(original)
        ));
        assert!(!same_socket(
            Some(replaced),
            original,
            original,
            Some(original)
        ));
        assert!(!same_socket(
            Some(original),
            original,
            replaced,
            Some(original)
        ));
        assert!(!same_socket(
            Some(original),
            original,
            original,
            Some(replaced)
        ));
        assert!(!same_socket(Some(original), original, original, None));
        assert!(safe_socket_type(Some(libc::SOCK_STREAM)));
        assert!(safe_socket_type(Some(libc::SOCK_SEQPACKET)));
        assert!(!safe_socket_type(Some(libc::SOCK_DGRAM)));
        assert!(!safe_socket_type(None));
    }

    #[test]
    fn descriptor_read_errors_never_authorize_incomplete_censuses() {
        assert_eq!(
            descriptor_read_error(std::io::Error::from_raw_os_error(libc::ENOENT)),
            "a task descriptor disappeared during census"
        );
        assert_eq!(
            descriptor_read_error(std::io::Error::from_raw_os_error(libc::EACCES)),
            "a task descriptor read was denied"
        );
        assert_eq!(
            descriptor_read_error(std::io::Error::from_raw_os_error(libc::EINVAL)),
            "task descriptor is uninspectable"
        );
    }

    #[test]
    fn holder_census_refuses_unknown_or_outside_holders() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root =
            std::env::temp_dir().join(format!("stoop-socket-holders-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let first = root.join("101/task/101/fd");
        fs::create_dir_all(&first).unwrap();
        let traced = HashSet::from([101]);
        assert!(all_holders_traced_in(&root, [44, 45], &traced).is_err());
        symlink("socket:[44]", first.join("3")).unwrap();
        assert!(all_holders_traced_in(&root, [44, 45], &traced).is_err());
        symlink("socket:[45]", first.join("4")).unwrap();
        assert!(all_holders_traced_in(&root, [44, 45], &traced).is_ok());
        let outsider = root.join("102/task/102/fd");
        fs::create_dir_all(&outsider).unwrap();
        symlink("socket:[44]", outsider.join("3")).unwrap();
        assert_eq!(
            all_holders_traced_in(&root, [44, 45], &traced),
            Err("a socket holder is outside the trace")
        );
        fs::remove_file(outsider.join("3")).unwrap();
        fs::write(outsider.join("3"), b"not a descriptor link").unwrap();
        assert_eq!(
            all_holders_traced_in(&root, [44, 45], &traced),
            Err("task descriptor is uninspectable")
        );
        fs::remove_file(outsider.join("3")).unwrap();
        fs::set_permissions(&outsider, fs::Permissions::from_mode(0o000)).unwrap();
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                all_holders_traced_in(&root, [44, 45], &traced),
                Err("task descriptor directory is unavailable")
            );
        }
        fs::set_permissions(&outsider, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir(&outsider).unwrap();
        fs::write(&outsider, b"not a descriptor directory").unwrap();
        assert_eq!(
            all_holders_traced_in(&root, [44, 45], &traced),
            Err("task descriptor directory is unavailable")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_or_unmatched_diag_is_refused() {
        assert_eq!(parse_diag(&[], 1, 0), None);
        let mut response = [0u8; 40];
        response[0..4].copy_from_slice(&40u32.to_ne_bytes());
        response[4..6].copy_from_slice(&20u16.to_ne_bytes());
        response[8..12].copy_from_slice(&1u32.to_ne_bytes());
        response[16] = libc::AF_UNIX as u8;
        response[20..24].copy_from_slice(&7u32.to_ne_bytes());
        response[24..28].copy_from_slice(&3u32.to_ne_bytes());
        response[28..32].copy_from_slice(&4u32.to_ne_bytes());
        response[32..34].copy_from_slice(&8u16.to_ne_bytes());
        response[34..36].copy_from_slice(&2u16.to_ne_bytes());
        response[36..40].copy_from_slice(&9u32.to_ne_bytes());
        let cookie = (4u64 << 32) | 3;
        assert_eq!(parse_diag(&response, 7, cookie), Some(9));
        assert_eq!(parse_diag(&response, 8, cookie), None);
        assert_eq!(parse_diag(&response, 7, cookie + 1), None);
        response[32..34].copy_from_slice(&99u16.to_ne_bytes());
        assert_eq!(parse_diag(&response, 7, cookie), None);
    }
}

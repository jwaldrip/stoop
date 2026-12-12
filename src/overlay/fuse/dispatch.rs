use super::state::State;
use super::wire::{self, get_u32, get_u64, put_u16, put_u32, put_u64, Request, MAX_IO};
use crate::overlay::{Attr, Kind, NewKind, Node, SetAttr};
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FUSE_MAJOR: u32 = 7;
const FUSE_MINOR: u32 = 31;
const MAX_WRITE: u32 = MAX_IO as u32;

fn errno(code: i32) -> io::Error {
    io::Error::from_raw_os_error(code)
}

fn component(bytes: &[u8]) -> io::Result<&OsStr> {
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(errno(libc::EINVAL));
    }
    Ok(OsStr::from_bytes(bytes))
}

fn kind_mode(kind: Kind) -> u32 {
    match kind {
        Kind::File => 0o100000,
        Kind::Dir => 0o040000,
        Kind::Symlink => 0o120000,
        Kind::Fifo => 0o010000,
        Kind::Socket => 0o140000,
        Kind::CharDev => 0o020000,
        Kind::BlockDev => 0o060000,
    }
}

fn encode_time(time: SystemTime) -> (u64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            if d.subsec_nanos() == 0 {
                ((-(d.as_secs() as i64)) as u64, 0)
            } else {
                (
                    (-(d.as_secs() as i64) - 1) as u64,
                    1_000_000_000 - d.subsec_nanos(),
                )
            }
        }
    }
}

fn decode_time(seconds: u64, nanos: u32) -> io::Result<SystemTime> {
    if nanos >= 1_000_000_000 {
        return Err(errno(libc::EINVAL));
    }
    let signed = seconds as i64;
    if signed >= 0 {
        UNIX_EPOCH.checked_add(Duration::new(signed as u64, nanos))
    } else {
        let epoch = UNIX_EPOCH.checked_sub(Duration::from_secs(signed.unsigned_abs()));
        epoch.and_then(|time| time.checked_add(Duration::from_nanos(u64::from(nanos))))
    }
    .ok_or_else(|| errno(libc::EOVERFLOW))
}

/// The group id a mount reports for an inode. In a user namespace that maps one group, any
/// other group is unmapped and Linux refuses every write to the inode, so the mapped group
/// stands in for it.
fn reported_gid(mapped_gid: Option<u32>, real: u32) -> u32 {
    mapped_gid.unwrap_or(real)
}

fn attr(out: &mut Vec<u8>, id: u64, a: &Attr, mapped_gid: Option<u32>) {
    put_u64(out, id);
    put_u64(out, a.size);
    put_u64(out, a.used.saturating_add(511) / 512);
    let (atime, ansec) = encode_time(a.atime);
    let (mtime, mnsec) = encode_time(a.mtime);
    let (ctime, cnsec) = encode_time(a.ctime);
    put_u64(out, atime);
    put_u64(out, mtime);
    put_u64(out, ctime);
    put_u32(out, ansec);
    put_u32(out, mnsec);
    put_u32(out, cnsec);
    put_u32(out, kind_mode(a.kind) | (a.mode & 0o7777));
    put_u32(out, a.nlink);
    put_u32(out, a.uid);
    put_u32(out, reported_gid(mapped_gid, a.gid));
    let (major, minor) = a.rdev;
    let device = ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    put_u32(out, device);
    put_u32(out, 4096);
    put_u32(out, 0);
}

fn entry(state: &State, id: u64, a: &Attr) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_u64(&mut out, id);
    put_u64(&mut out, 0);
    put_u64(&mut out, state.cache_validity());
    put_u64(&mut out, state.cache_validity());
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    attr(&mut out, id, a, state.mapped_gid);
    out
}

fn negative_entry(state: &State) -> Vec<u8> {
    let mut out = vec![0; 128];
    out[16..24].copy_from_slice(&state.cache_validity().to_ne_bytes());
    out
}

fn attributes(state: &State, id: u64, a: &Attr) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    put_u64(&mut out, state.cache_validity());
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    attr(&mut out, id, a, state.mapped_gid);
    out
}

fn opened(handle: u64, keep_cache: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    put_u64(&mut out, handle);
    put_u32(
        &mut out,
        if keep_cache {
            wire::FOPEN_KEEP_CACHE
        } else {
            0
        },
    );
    put_u32(&mut out, 0);
    out
}

fn created(state: &State, dir: u64, node: Node, a: &Attr, open: bool) -> io::Result<Vec<u8>> {
    let id = state.inode(node, dir)?;
    let mut out = entry(state, id, a);
    if open {
        out.extend_from_slice(&opened(0, true));
    }
    Ok(out)
}

fn one_name(body: &[u8]) -> io::Result<&OsStr> {
    component(wire::names(body, 1)?[0])
}

fn init(state: &State, body: &[u8]) -> io::Result<Vec<u8>> {
    let major = get_u32(body, 0)?;
    let minor = get_u32(body, 4)?;
    let mut out = Vec::with_capacity(64);
    put_u32(&mut out, FUSE_MAJOR);
    if major > FUSE_MAJOR {
        put_u32(&mut out, FUSE_MINOR);
        return Ok(out);
    }
    if major != FUSE_MAJOR || minor < 12 {
        return Err(errno(libc::EPROTO));
    }
    let minor = minor.min(FUSE_MINOR);
    let readahead = get_u32(body, 8)?.min(MAX_WRITE);
    let offered = get_u32(body, 12)?;
    let mut supported = wire::FUSE_ASYNC_READ | wire::FUSE_BIG_WRITES;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if minor >= 28 && page_size > 0 {
        supported |= wire::FUSE_MAX_PAGES;
    }
    let flags = offered & supported;
    state.set_flags(flags);
    if std::env::var_os("STOOP_DEBUG").is_some() {
        eprintln!("stoop: fuse INIT offered=0x{offered:x} accepted=0x{flags:x}");
    }
    put_u32(&mut out, minor);
    put_u32(&mut out, readahead);
    put_u32(&mut out, flags);
    put_u16(&mut out, 4);
    put_u16(&mut out, 3);
    put_u32(&mut out, MAX_WRITE);
    if minor >= 23 {
        put_u32(&mut out, 1);
        let max_pages = if flags & wire::FUSE_MAX_PAGES != 0 {
            let page_size = page_size as usize;
            MAX_IO.div_ceil(page_size).min(u16::MAX as usize) as u16
        } else {
            0
        };
        put_u16(&mut out, max_pages);
        put_u16(&mut out, 0);
        out.resize(64, 0);
    }
    Ok(out)
}

fn setattr(body: &[u8]) -> io::Result<SetAttr> {
    if body.len() < 88 {
        return Err(wire::invalid());
    }
    let valid = get_u32(body, 0)?;
    let now = SystemTime::now();
    let atime = if valid & (1 << 7) != 0 {
        Some(now)
    } else if valid & (1 << 4) != 0 {
        Some(decode_time(get_u64(body, 32)?, get_u32(body, 56)?)?)
    } else {
        None
    };
    let mtime = if valid & (1 << 8) != 0 {
        Some(now)
    } else if valid & (1 << 5) != 0 {
        Some(decode_time(get_u64(body, 40)?, get_u32(body, 60)?)?)
    } else {
        None
    };
    Ok(SetAttr {
        mode: (valid & 1 != 0).then(|| get_u32(body, 68)).transpose()?,
        uid: (valid & 2 != 0).then(|| get_u32(body, 76)).transpose()?,
        gid: (valid & 4 != 0).then(|| get_u32(body, 80)).transpose()?,
        size: (valid & 8 != 0).then(|| get_u64(body, 16)).transpose()?,
        atime,
        mtime,
    })
}

fn append_dirent(out: &mut Vec<u8>, limit: usize, ino: u64, next: u64, name: &[u8]) -> bool {
    let Some(length) = 24usize
        .checked_add(name.len())
        .and_then(|n| n.checked_add(7))
        .map(|n| n & !7)
    else {
        return false;
    };
    if length > limit.saturating_sub(out.len()) || name.len() > u32::MAX as usize {
        return false;
    }
    let start = out.len();
    put_u64(out, ino);
    put_u64(out, next);
    put_u32(out, name.len() as u32);
    // The names-only snapshot does not record entry attributes.
    put_u32(out, 0); // DT_UNKNOWN
    out.extend_from_slice(name);
    out.resize(start + length, 0);
    true
}

fn readdir(state: &State, req: &Request<'_>) -> io::Result<Vec<u8>> {
    let handle = get_u64(req.body, 0)?;
    let offset = get_u64(req.body, 8)?;
    let size = (get_u32(req.body, 16)? as usize).min(MAX_IO);
    let directory = state.directory(handle, state.node(req.nodeid)?)?;
    let listing = directory.listing(state.host.as_ref(), offset == 0)?;
    let mut out = Vec::with_capacity(size);
    let mut index = usize::try_from(offset).map_err(|_| errno(libc::EINVAL))?;
    let count = listing.entries.len().saturating_add(2);
    while index < count {
        let next = (index + 1) as u64;
        let (inode, name): (u64, &[u8]) = match index {
            0 => (req.nodeid, b"."),
            1 => (directory.parent, b".."),
            n => {
                let item = &listing.entries[n - 2];
                (state.inode(item.node, req.nodeid)?, item.name.as_bytes())
            }
        };
        if !append_dirent(&mut out, size, inode, next, name) {
            break;
        }
        index += 1;
    }
    Ok(out)
}

fn access(req: &Request<'_>, a: &Attr) -> io::Result<()> {
    let mask = get_u32(req.body, 0)?;
    if mask & !7 != 0 {
        return Err(errno(libc::EINVAL));
    }
    if req.uid == 0 {
        if mask & 1 != 0 && a.kind != Kind::Dir && a.mode & 0o111 == 0 {
            return Err(errno(libc::EACCES));
        }
        return Ok(());
    }
    let shift = if req.uid == a.uid {
        6
    } else if req.gid == a.gid {
        3
    } else {
        0
    };
    if ((a.mode >> shift) & mask) == mask {
        Ok(())
    } else {
        Err(errno(libc::EACCES))
    }
}

pub fn dispatch(state: &State, req: &Request<'_>) -> io::Result<Vec<u8>> {
    match req.opcode {
        26 => init(state, req.body),
        1 => match state
            .host
            .lookup(state.node(req.nodeid)?, one_name(req.body)?)
        {
            Ok((node, a)) => created(state, req.nodeid, node, &a, false),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(negative_entry(state)),
            Err(error) => Err(error),
        },
        3 => Ok(attributes(
            state,
            req.nodeid,
            &state.host.getattr(state.node(req.nodeid)?)?,
        )),
        4 => Ok(attributes(
            state,
            req.nodeid,
            &state
                .host
                .setattr(state.node(req.nodeid)?, &setattr(req.body)?)?,
        )),
        5 => Ok(state.host.readlink(state.node(req.nodeid)?)?.into_vec()),
        6 => {
            let names = wire::names(req.body, 2)?;
            let kind = NewKind::Symlink {
                target: OsString::from_vec(names[1].to_vec()),
            };
            let (node, a) =
                state
                    .host
                    .create(state.node(req.nodeid)?, component(names[0])?, kind, true)?;
            created(state, req.nodeid, node, &a, false)
        }
        8 | 9 => {
            let (kind, offset) = if req.opcode == 8 {
                let mode = get_u32(req.body, 0)?;
                let kind = match mode & 0o170000 {
                    0o010000 => NewKind::Fifo {
                        mode: mode & 0o7777,
                    },
                    0o140000 => NewKind::Socket {
                        mode: mode & 0o7777,
                    },
                    _ => return Err(errno(libc::EOPNOTSUPP)),
                };
                (kind, 16)
            } else {
                (
                    NewKind::Dir {
                        mode: get_u32(req.body, 0)? & 0o7777,
                    },
                    8,
                )
            };
            let name = one_name(req.body.get(offset..).ok_or_else(wire::invalid)?)?;
            let (node, a) = state
                .host
                .create(state.node(req.nodeid)?, name, kind, true)?;
            created(state, req.nodeid, node, &a, false)
        }
        10 | 11 => {
            state.host.remove(
                state.node(req.nodeid)?,
                one_name(req.body)?,
                req.opcode == 11,
            )?;
            Ok(Vec::new())
        }
        12 | 45 => {
            let target = get_u64(req.body, 0)?;
            let (flags, offset) = if req.opcode == 45 {
                (get_u32(req.body, 8)?, 16)
            } else {
                (0, 8)
            };
            let names = wire::names(req.body.get(offset..).ok_or_else(wire::invalid)?, 2)?;
            let from = component(names[0])?;
            let to = component(names[1])?;
            let from_dir = state.node(req.nodeid)?;
            let to_dir = state.node(target)?;
            let moved = state.host.lookup(from_dir, from).ok().map(|(node, _)| node);
            let swapped = if flags & 2 != 0 {
                state.host.lookup(to_dir, to).ok().map(|(node, _)| node)
            } else {
                None
            };
            state.host.rename_flags(from_dir, from, to_dir, to, flags)?;
            if let Some(node) = moved {
                state.move_parent(node, target);
            }
            if let Some(node) = swapped {
                state.move_parent(node, req.nodeid);
            }
            Ok(Vec::new())
        }
        13 => {
            let source = state.node(get_u64(req.body, 0)?)?;
            let name = one_name(req.body.get(8..).ok_or_else(wire::invalid)?)?;
            let a = state.host.link(source, state.node(req.nodeid)?, name)?;
            created(state, req.nodeid, source, &a, false)
        }
        14 => {
            let flags = get_u32(req.body, 0)?;
            let node = state.node(req.nodeid)?;
            // OPEN is always answered: the kernel then pins one descriptor per open file for its
            // lifetime, so reads and writes after an unlink or replace still reach the file.
            let a = state.host.getattr(node)?;
            if a.kind == Kind::Dir {
                return Err(errno(libc::EISDIR));
            }
            if a.kind == Kind::Symlink {
                return Err(errno(libc::ELOOP));
            }
            state.host.open(node, flags)?;
            Ok(opened(0, true))
        }
        15 => {
            get_u64(req.body, 0)?;
            let offset = get_u64(req.body, 8)?;
            let size = (get_u32(req.body, 16)? as usize).min(MAX_IO);
            let mut out = vec![0; size];
            let (read, _) = state.host.read(state.node(req.nodeid)?, offset, &mut out)?;
            if read > out.len() {
                return Err(errno(libc::EIO));
            }
            out.truncate(read);
            Ok(out)
        }
        16 => {
            get_u64(req.body, 0)?;
            let offset = get_u64(req.body, 8)?;
            let size = get_u32(req.body, 16)? as usize;
            let data = req.body.get(40..).ok_or_else(wire::invalid)?;
            if size != data.len() || size > MAX_IO {
                return Err(errno(libc::EINVAL));
            }
            state.host.write(state.node(req.nodeid)?, offset, data)?;
            let mut out = Vec::with_capacity(8);
            put_u32(&mut out, size as u32);
            put_u32(&mut out, 0);
            Ok(out)
        }
        17 => {
            let fs = state.host.statfs()?;
            let mut out = Vec::with_capacity(80);
            for value in [
                fs.total_bytes / 4096,
                fs.free_bytes / 4096,
                fs.avail_bytes / 4096,
                fs.total_files,
                fs.free_files,
            ] {
                put_u64(&mut out, value);
            }
            put_u32(&mut out, 4096);
            put_u32(&mut out, 255);
            put_u32(&mut out, 4096);
            out.resize(80, 0);
            Ok(out)
        }
        18 => {
            get_u64(req.body, 0)?;
            if let Ok(node) = state.node(req.nodeid) {
                state.host.release(node);
            }
            Ok(Vec::new())
        }
        20 | 30 => {
            get_u64(req.body, 0)?;
            let data_only = get_u32(req.body, 8)? & 1 != 0;
            let node = state.node(req.nodeid)?;
            match state.host.fsync(node, data_only) {
                Err(error) if error.raw_os_error() == Some(libc::ENOSYS) => Err(errno(libc::EIO)),
                result => {
                    result?;
                    Ok(Vec::new())
                }
            }
        }
        25 | 31..=33 => Err(errno(libc::ENOSYS)),
        27 => {
            get_u32(req.body, 0)?;
            Ok(opened(state.open_directory(req.nodeid)?, false))
        }
        28 => readdir(state, req),
        29 => {
            state.release_directory(get_u64(req.body, 0)?, state.node(req.nodeid)?)?;
            Ok(Vec::new())
        }
        34 => {
            access(req, &state.host.getattr(state.node(req.nodeid)?)?)?;
            Ok(Vec::new())
        }
        35 => {
            let flags = get_u32(req.body, 0)?;
            let mode = get_u32(req.body, 4)? & 0o7777;
            let name = one_name(req.body.get(16..).ok_or_else(wire::invalid)?)?;
            let (node, a) = state.host.create_open(
                state.node(req.nodeid)?,
                name,
                NewKind::File { mode },
                flags & libc::O_EXCL as u32 != 0,
                flags,
            )?;
            if flags & libc::O_TRUNC as u32 != 0 {
                let a = state.host.setattr(
                    node,
                    &SetAttr {
                        size: Some(0),
                        ..SetAttr::default()
                    },
                )?;
                return created(state, req.nodeid, node, &a, true);
            }
            created(state, req.nodeid, node, &a, true)
        }
        36 => {
            get_u64(req.body, 0)?;
            Err(errno(libc::ENOSYS))
        }
        38 => Ok(Vec::new()),
        _ => Err(errno(libc::ENOSYS)),
    }
}

#[cfg(test)]
mod review_tests {
    use super::*;
    use crate::overlay::host_unix::UnixHost;
    use crate::overlay::Host;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Tree(PathBuf);
    impl Tree {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "stoop-review-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            Self(std::fs::canonicalize(path).unwrap())
        }
    }
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn host(roots: &[PathBuf]) -> Arc<dyn Host> {
        Arc::new(UnixHost::new(roots, []).unwrap())
    }

    /// A State built the way the kernel builds one: an INIT request offering the capabilities a
    /// 6.x kernel sends, so the flags that enable OPEN and RELEASE come from the real negotiation.
    fn init_through_kernel(host: Arc<dyn Host>) -> State {
        let state = State::new(host, 0);
        let mut body = Vec::new();
        put_u32(&mut body, FUSE_MAJOR);
        put_u32(&mut body, FUSE_MINOR);
        put_u32(&mut body, 128 * 1024);
        put_u32(
            &mut body,
            wire::FUSE_ASYNC_READ
                | wire::FUSE_BIG_WRITES
                | wire::FUSE_NO_OPEN_SUPPORT
                | wire::FUSE_MAX_PAGES,
        );
        init(&state, &body).unwrap();
        state
    }

    fn readdir_body(handle: u64) -> Vec<u8> {
        let mut body = Vec::new();
        put_u64(&mut body, handle);
        put_u64(&mut body, 0);
        put_u32(&mut body, 4096);
        body.resize(40, 0);
        body
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn readdir_request(body: &[u8]) -> Request<'_> {
        Request {
            opcode: 28,
            unique: 1,
            nodeid: 1,
            uid: 0,
            gid: 0,
            body,
        }
    }

    #[test]
    fn review_f13_first_readdir_lists_a_name_created_after_opendir() {
        let tree = Tree::new("f13");
        let host = host(std::slice::from_ref(&tree.0));
        let state = State::new(host.clone(), 0);
        let handle = state.open_directory(1).unwrap();
        let root = state.node(1).unwrap();
        host.create(
            root,
            OsStr::new("created-after-open"),
            NewKind::File { mode: 0o644 },
            true,
        )
        .unwrap();
        let body = readdir_body(handle);
        let names = dispatch(&state, &readdir_request(&body)).unwrap();
        assert!(
            contains(&names, b"created-after-open"),
            "the first READDIR omitted a name created after OPENDIR"
        );
    }

    #[test]
    fn review_f13_control_first_readdir_lists_a_name_created_before_opendir() {
        let tree = Tree::new("f13c");
        std::fs::write(tree.0.join("existing"), b"").unwrap();
        let state = State::new(host(std::slice::from_ref(&tree.0)), 0);
        let handle = state.open_directory(1).unwrap();
        let body = readdir_body(handle);
        let names = dispatch(&state, &readdir_request(&body)).unwrap();
        assert!(contains(&names, b"existing"));
    }

    #[test]
    fn review_f14r_unlinked_file_reads_and_writes_through_its_open_handle() {
        let tree = Tree::new("f14r");
        std::fs::write(tree.0.join("kept"), b"old").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let (node, _) = host
            .lookup(state.node(1).unwrap(), OsStr::new("kept"))
            .unwrap();
        let id = state.inode(node, 1).unwrap();
        let call = |opcode: u32, body: &[u8]| {
            dispatch(
                &state,
                &Request {
                    opcode,
                    unique: 1,
                    nodeid: id,
                    uid: 0,
                    gid: 0,
                    body,
                },
            )
        };
        let mut open = Vec::new();
        put_u32(&mut open, libc::O_RDWR as u32);
        call(14, &open).unwrap();
        assert!(unix.pinned(node), "OPEN must pin the file");
        std::fs::remove_file(tree.0.join("kept")).unwrap();
        let mut read = Vec::new();
        put_u64(&mut read, 0);
        put_u64(&mut read, 0);
        put_u32(&mut read, 16);
        assert_eq!(call(15, &read).unwrap(), b"old");
        let mut write = Vec::new();
        put_u64(&mut write, 0);
        put_u64(&mut write, 0);
        put_u32(&mut write, 3);
        write.resize(40, 0);
        write.extend_from_slice(b"new");
        call(16, &write).unwrap();
        assert_eq!(call(15, &read).unwrap(), b"new");
        let mut release = Vec::new();
        put_u64(&mut release, 0);
        release.resize(24, 0);
        call(18, &release).unwrap();
        assert!(!unix.pinned(node), "RELEASE must drop the descriptor");
        assert!(
            call(15, &read).is_err(),
            "an unlinked file with no open must not read"
        );
    }

    /// A5: a file unlinked while open still takes truncate and mode changes through its pin. Its
    /// name is gone, so only the pinned descriptor can answer for it.
    #[test]
    fn review_f14r2_unlinked_open_file_truncates_and_chmods_through_its_pin() {
        let tree = Tree::new("a5pin");
        std::fs::write(tree.0.join("kept"), b"abcdef").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let (node, _) = host.lookup(host.root(0), OsStr::new("kept")).unwrap();
        host.open(node, libc::O_RDWR as u32).unwrap();
        std::fs::remove_file(tree.0.join("kept")).unwrap();
        let truncated = host
            .setattr(
                node,
                &SetAttr {
                    size: Some(3),
                    ..SetAttr::default()
                },
            )
            .unwrap();
        assert_eq!(
            truncated.size, 3,
            "truncate reaches the unlinked file through its pin"
        );
        let chmodded = host
            .setattr(
                node,
                &SetAttr {
                    mode: Some(0o600),
                    ..SetAttr::default()
                },
            )
            .unwrap();
        assert_eq!(
            chmodded.mode & 0o7777,
            0o600,
            "chmod reaches the unlinked file through its pin"
        );
        let mut buf = [0u8; 8];
        let (read, _) = host.read(node, 0, &mut buf).unwrap();
        assert_eq!(
            &buf[..read],
            b"abc",
            "the truncated bytes are the unlinked inode's"
        );
        let owner = host.setattr(
            node,
            &SetAttr {
                uid: Some(0),
                ..SetAttr::default()
            },
        );
        assert!(
            owner.is_err(),
            "a name-based change to an unlinked file is refused"
        );
        host.release(node);
    }

    /// F2N: a command opens a file, replaces its name, then reads through the open descriptor. The
    /// bytes it reads are the bytes the name had, so the prior binds as an input and the next run
    /// sees the replacement. Refusing without binding would let the next run skip the change.
    #[test]
    fn review_f2n_read_through_pin_after_replace_binds_the_prior() {
        let tree = Tree::new("f2n");
        std::fs::write(tree.0.join("config"), b"old\n").unwrap();
        std::fs::write(tree.0.join("tmp"), b"new\n").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let root = state.node(1).unwrap();
        let (config, _) = host.lookup(root, OsStr::new("config")).unwrap();
        let config_id = state.inode(config, 1).unwrap();
        let open = open_body(libc::O_RDONLY as u32);
        dispatch(
            &state,
            &Request {
                opcode: 14,
                unique: 1,
                nodeid: config_id,
                uid: 0,
                gid: 0,
                body: &open,
            },
        )
        .unwrap();
        host.rename(root, OsStr::new("tmp"), root, OsStr::new("config"))
            .unwrap();
        let mut read = Vec::new();
        put_u64(&mut read, 0);
        put_u64(&mut read, 0);
        put_u32(&mut read, 16);
        let bytes = dispatch(
            &state,
            &Request {
                opcode: 15,
                unique: 1,
                nodeid: config_id,
                uid: 0,
                gid: 0,
                body: &read,
            },
        )
        .unwrap();
        assert_eq!(
            bytes, b"old\n",
            "the pinned descriptor reads the replaced bytes"
        );
        drop(state);
        drop(host);
        let trace = Arc::try_unwrap(unix)
            .ok()
            .expect("the test holds the only host reference")
            .finish();
        assert!(
            trace.unsound.is_empty(),
            "the proof is not refused: {:?}",
            trace.unsound
        );
        assert!(
            trace.bound_priors.contains("config"),
            "the replaced name's prior binds as an input"
        );
    }

    /// F2N control: a read with no pinned descriptor cannot reach the replaced file's bytes, so the
    /// proof is refused rather than bound to bytes the command never read.
    #[test]
    fn review_f2n_read_without_a_pin_after_replace_refuses_the_proof() {
        let tree = Tree::new("f2nnp");
        std::fs::write(tree.0.join("config"), b"old\n").unwrap();
        std::fs::write(tree.0.join("tmp"), b"new\n").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let root = host.root(0);
        let (config, _) = host.lookup(root, OsStr::new("config")).unwrap();
        host.rename(root, OsStr::new("tmp"), root, OsStr::new("config"))
            .unwrap();
        let mut buf = [0u8; 8];
        assert!(
            host.read(config, 0, &mut buf).is_err(),
            "without a pin the replaced bytes are unreachable"
        );
        drop(host);
        let trace = Arc::try_unwrap(unix)
            .ok()
            .expect("the test holds the only host reference")
            .finish();
        assert!(
            trace
                .unsound
                .iter()
                .any(|reason| reason.contains("cannot reach")),
            "the proof is refused: {:?}",
            trace.unsound
        );
    }

    fn open_body(flags: u32) -> Vec<u8> {
        let mut body = Vec::new();
        put_u32(&mut body, flags);
        body
    }

    fn release_body(handle: u64) -> Vec<u8> {
        let mut body = Vec::new();
        put_u64(&mut body, handle);
        body.resize(24, 0);
        body
    }

    fn create_request(flags: u32, name: &str) -> Vec<u8> {
        let mut body = Vec::new();
        put_u32(&mut body, flags);
        put_u32(&mut body, 0o444);
        put_u32(&mut body, 0);
        put_u32(&mut body, 0);
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body
    }

    /// A read-only open never holds a writable descriptor, so a binary that is running (ETXTBSY)
    /// or on a read-only mount (EROFS) can still be read through the pin.
    #[test]
    fn review_f14r2_read_only_open_pins_a_read_only_descriptor() {
        let tree = Tree::new("f14r2ro");
        std::fs::write(tree.0.join("kept"), b"old").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let (node, _) = host
            .lookup(state.node(1).unwrap(), OsStr::new("kept"))
            .unwrap();
        let id = state.inode(node, 1).unwrap();
        let call = |opcode: u32, body: &[u8]| {
            dispatch(
                &state,
                &Request {
                    opcode,
                    unique: 1,
                    nodeid: id,
                    uid: 0,
                    gid: 0,
                    body,
                },
            )
        };
        call(14, &open_body(libc::O_RDONLY as u32)).unwrap();
        assert_eq!(
            unix.pin_access(node),
            Some(libc::O_RDONLY),
            "a read-only open must not hold a writable descriptor"
        );
    }

    /// A writing open on a read-only pin upgrades it on the same inode, so the writes that follow
    /// reach the file the command opened, even after its name was replaced.
    #[test]
    fn review_f14r2_writing_open_upgrades_a_read_only_pin_on_the_same_inode() {
        use std::os::unix::fs::MetadataExt;
        let tree = Tree::new("f14r2up");
        std::fs::write(tree.0.join("kept"), b"old").unwrap();
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let (node, _) = host
            .lookup(state.node(1).unwrap(), OsStr::new("kept"))
            .unwrap();
        let id = state.inode(node, 1).unwrap();
        let call = |opcode: u32, body: &[u8]| {
            dispatch(
                &state,
                &Request {
                    opcode,
                    unique: 1,
                    nodeid: id,
                    uid: 0,
                    gid: 0,
                    body,
                },
            )
        };
        call(14, &open_body(libc::O_RDONLY as u32)).unwrap();
        let before = std::fs::metadata(tree.0.join("kept")).unwrap();
        call(14, &open_body(libc::O_WRONLY as u32)).unwrap();
        assert_eq!(
            unix.pin_access(node),
            Some(libc::O_RDWR),
            "upgrade is O_RDWR"
        );
        let after = std::fs::metadata(tree.0.join("kept")).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the upgrade stays on the same inode"
        );
        std::fs::remove_file(tree.0.join("kept")).unwrap();
        let mut write = Vec::new();
        put_u64(&mut write, 0);
        put_u64(&mut write, 0);
        put_u32(&mut write, 3);
        write.resize(40, 0);
        write.extend_from_slice(b"new");
        call(16, &write).unwrap();
        let mut read = Vec::new();
        put_u64(&mut read, 0);
        put_u64(&mut read, 0);
        put_u32(&mut read, 16);
        assert_eq!(call(15, &read).unwrap(), b"new");
    }

    /// A file created with mode 0444 is written through the descriptor that created it. Git writes
    /// its objects this way, and a host that is not root cannot reopen such a file for writing.
    #[test]
    fn review_f14r2_create_open_writes_through_its_creating_descriptor_at_mode_0444() {
        let tree = Tree::new("f14r2cr");
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let root = state.inode(state.node(1).unwrap(), 1).unwrap();
        let created = dispatch(
            &state,
            &Request {
                opcode: 35,
                unique: 1,
                nodeid: root,
                uid: 0,
                gid: 0,
                body: &create_request((libc::O_CREAT | libc::O_WRONLY) as u32, "object"),
            },
        )
        .unwrap();
        let node_id = wire::get_u64(&created, 0).unwrap();
        let mut write = Vec::new();
        put_u64(&mut write, 0);
        put_u64(&mut write, 0);
        put_u32(&mut write, 3);
        write.resize(40, 0);
        write.extend_from_slice(b"abc");
        dispatch(
            &state,
            &Request {
                opcode: 16,
                unique: 1,
                nodeid: node_id,
                uid: 0,
                gid: 0,
                body: &write,
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(tree.0.join("object")).unwrap(), b"abc");
    }

    /// Creating and releasing many files leaves no descriptors behind: the creating descriptor is
    /// the pin, and RELEASE drops it.
    #[test]
    fn review_f14r2_create_open_and_release_hold_no_descriptors() {
        let tree = Tree::new("f14r2cnt");
        let unix = Arc::new(UnixHost::new(std::slice::from_ref(&tree.0), []).unwrap());
        let host: Arc<dyn Host> = unix.clone();
        let state = init_through_kernel(host.clone());
        let root = state.inode(state.node(1).unwrap(), 1).unwrap();
        for index in 0..3_000 {
            let created = dispatch(
                &state,
                &Request {
                    opcode: 35,
                    unique: 1,
                    nodeid: root,
                    uid: 0,
                    gid: 0,
                    body: &create_request(
                        (libc::O_CREAT | libc::O_RDWR) as u32,
                        &format!("f{index}"),
                    ),
                },
            )
            .unwrap();
            let node_id = wire::get_u64(&created, 0).unwrap();
            dispatch(
                &state,
                &Request {
                    opcode: 18,
                    unique: 1,
                    nodeid: node_id,
                    uid: 0,
                    gid: 0,
                    body: &release_body(0),
                },
            )
            .unwrap();
        }
        assert_eq!(
            unix.open_descriptors(),
            0,
            "every create_open must be released"
        );
    }

    #[test]
    fn a_user_namespace_mount_reports_its_one_mapped_group() {
        // Linux refuses every write to an inode whose group the mount's user namespace does not
        // map, so the group the server reports must be the mapped one.
        let a = Attr {
            kind: Kind::File,
            mode: 0o644,
            nlink: 1,
            uid: 1001,
            gid: 1001,
            size: 3,
            used: 512,
            rdev: (0, 0),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            birthtime: None,
            fileid: 7,
        };
        let reported = |mapped| {
            let mut out = Vec::new();
            attr(&mut out, 7, &a, mapped);
            (
                get_u32(&out, 68).unwrap(),
                get_u32(&out, 72).unwrap(),
                get_u32(&out, 60).unwrap() & 0o7777,
            )
        };
        assert_eq!(reported(None), (1001, 1001, 0o644));
        // The owner and the mode are the real ones; only the group is the mapped one.
        assert_eq!(reported(Some(65534)), (1001, 65534, 0o644));
        assert_eq!(reported(Some(1001)), (1001, 1001, 0o644));
    }
}

use super::{wire, FuseServer};
use crate::overlay::host_unix::UnixHost;
use crate::overlay::{Attr, Bind, Host, Listing, NewKind, Node, Running, Server, SetAttr, Statfs};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "stoop-fuse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }
    fn host(&self) -> Arc<UnixHost> {
        Arc::new(UnixHost::new(std::slice::from_ref(&self.0), []).unwrap())
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Kernel {
    socket: UnixDatagram,
    server: Box<dyn Running>,
    next: u64,
}
impl Kernel {
    fn new(host: Arc<dyn Host>) -> Self {
        let (kernel, device) = UnixDatagram::pair().unwrap();
        kernel
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = FuseServer::start(
            host,
            Bind::Fuse {
                devices: vec![device.as_raw_fd()],
                mapped_gid: None,
            },
        )
        .unwrap();
        drop(device);
        Self {
            socket: kernel,
            server,
            next: 1,
        }
    }
    fn send(&mut self, opcode: u32, node: u64, body: &[u8]) -> u64 {
        let id = self.next;
        self.next += 1;
        let mut data = Vec::new();
        wire::put_u32(&mut data, (40 + body.len()) as u32);
        wire::put_u32(&mut data, opcode);
        wire::put_u64(&mut data, id);
        wire::put_u64(&mut data, node);
        wire::put_u32(&mut data, unsafe { libc::geteuid() });
        wire::put_u32(&mut data, unsafe { libc::getegid() });
        wire::put_u32(&mut data, std::process::id());
        wire::put_u32(&mut data, 0);
        data.extend_from_slice(body);
        self.socket.send(&data).unwrap();
        id
    }
    fn recv(&self, unique: u64) -> (i32, Vec<u8>) {
        let mut bytes = vec![0; wire::MAX_REQUEST];
        let n = self.socket.recv(&mut bytes).unwrap();
        bytes.truncate(n);
        assert_eq!(wire::get_u32(&bytes, 0).unwrap() as usize, n);
        assert_eq!(wire::get_u64(&bytes, 8).unwrap(), unique);
        let error = i32::from_ne_bytes(bytes[4..8].try_into().unwrap());
        (error, bytes[16..].to_vec())
    }
    fn call(&mut self, opcode: u32, node: u64, body: &[u8]) -> Vec<u8> {
        let id = self.send(opcode, node, body);
        let (error, body) = self.recv(id);
        assert_eq!(error, 0, "opcode {opcode}");
        body
    }
    fn init_flags(&mut self, offered: u32) -> Vec<u8> {
        let mut init = Vec::new();
        for value in [7, 38, 256 * 1024, offered] {
            wire::put_u32(&mut init, value);
        }
        let reply = self.call(26, 0, &init);
        assert_eq!(wire::get_u32(&reply, 0).unwrap(), 7);
        assert_eq!(wire::get_u32(&reply, 4).unwrap(), 31);
        assert_eq!(wire::get_u32(&reply, 20).unwrap(), wire::MAX_IO as u32);
        reply
    }
    fn init(&mut self) {
        let offered = wire::FUSE_ASYNC_READ | wire::FUSE_BIG_WRITES;
        let reply = self.init_flags(offered);
        assert_eq!(wire::get_u32(&reply, 12).unwrap(), offered);
    }
    fn lookup(&mut self, parent: u64, name: &str) -> u64 {
        let reply = self.call(1, parent, format!("{name}\0").as_bytes());
        wire::get_u64(&reply, 0).unwrap()
    }
}

fn words64(values: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in values {
        wire::put_u64(&mut out, *value);
    }
    out
}
fn open_body() -> Vec<u8> {
    open_body_with(libc::O_RDONLY as u32)
}
fn open_body_with(flags: u32) -> Vec<u8> {
    let mut body = Vec::new();
    wire::put_u32(&mut body, flags);
    body
}
fn read_body(handle: u64, offset: u64, size: u32) -> Vec<u8> {
    let mut body = words64(&[handle, offset]);
    wire::put_u32(&mut body, size);
    body.resize(40, 0);
    body
}
fn write_body(handle: u64, offset: u64, data: &[u8]) -> Vec<u8> {
    let mut body = read_body(handle, offset, data.len() as u32);
    body.extend_from_slice(data);
    body
}
fn create_body(name: &str, mode: u32) -> Vec<u8> {
    let mut body = vec![0; 16];
    body[4..8].copy_from_slice(&mode.to_ne_bytes());
    body.extend_from_slice(format!("{name}\0").as_bytes());
    body
}
fn dir_names(data: &[u8]) -> Vec<(String, u64)> {
    let mut offset = 0;
    let mut entries = Vec::new();
    while offset < data.len() {
        let cookie = wire::get_u64(data, offset + 8).unwrap();
        let len = wire::get_u32(data, offset + 16).unwrap() as usize;
        assert_eq!(wire::get_u32(data, offset + 20).unwrap(), 0); // DT_UNKNOWN
        let name = String::from_utf8(data[offset + 24..offset + 24 + len].to_vec()).unwrap();
        entries.push((name, cookie));
        offset += (24 + len + 7) & !7;
    }
    entries
}

#[test]
fn protocol_round_trip_uses_host_and_stable_directory_snapshots() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("source"), b"abcdef").unwrap();
    fs::write(fixture.0.join("other"), b"other").unwrap();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    let source = kernel.lookup(1, "source");
    let attr = kernel.call(3, source, &[]);
    assert_eq!(wire::get_u64(&attr, 24).unwrap(), 6);
    let open = kernel.call(14, source, &open_body_with(libc::O_RDWR as u32));
    let fh = wire::get_u64(&open, 0).unwrap();
    assert_eq!(fh, 0);
    assert_eq!(wire::get_u32(&open, 8).unwrap(), wire::FOPEN_KEEP_CACHE);
    assert_eq!(kernel.call(15, source, &read_body(fh, 1, 3)), b"bcd");
    let written = kernel.call(16, source, &write_body(fh, 2, b"XY"));
    assert_eq!(wire::get_u32(&written, 0).unwrap(), 2);
    assert_eq!(fs::read(fixture.0.join("source")).unwrap(), b"abXYef");
    let mut sync = words64(&[fh]);
    wire::put_u32(&mut sync, 1);
    wire::put_u32(&mut sync, 0);
    kernel.call(20, source, &sync);
    sync[8..12].copy_from_slice(&0u32.to_ne_bytes());
    kernel.call(20, source, &sync);
    let flush = kernel.send(25, source, &words64(&[fh, 0, 0]));
    assert_eq!(kernel.recv(flush).0, -libc::ENOSYS);

    let dh = wire::get_u64(&kernel.call(27, 1, &open_body()), 0).unwrap();
    let first = dir_names(&kernel.call(28, 1, &read_body(dh, 0, 32)));
    assert_eq!(first, vec![(".".to_string(), 1)]);
    let file = kernel.call(35, 1, &create_body("new", 0o640));
    let new_node = wire::get_u64(&file, 0).unwrap();
    let new_fh = wire::get_u64(&file, 128).unwrap();
    assert_eq!(new_fh, 0);
    assert_eq!(wire::get_u32(&file, 136).unwrap(), wire::FOPEN_KEEP_CACHE);
    kernel.call(16, new_node, &write_body(new_fh, 0, b"new content"));
    let mut names = first;
    let mut cookie = 1;
    loop {
        let page = dir_names(&kernel.call(28, 1, &read_body(dh, cookie, 32)));
        if page.is_empty() {
            break;
        }
        cookie = page.last().unwrap().1;
        names.extend(page);
    }
    assert!(names.iter().any(|(name, _)| name == "source"));
    assert!(names.iter().any(|(name, _)| name == "other"));
    assert!(!names.iter().any(|(name, _)| name == "new"));
    let rewound = dir_names(&kernel.call(28, 1, &read_body(dh, 0, 4096)));
    assert!(rewound.iter().any(|(name, _)| name == "new"));
    kernel.call(29, 1, &words64(&[dh]));

    let mut mkdir = vec![0; 8];
    mkdir[0..4].copy_from_slice(&0o755u32.to_ne_bytes());
    mkdir.extend_from_slice(b"dir\0");
    let dir = wire::get_u64(&kernel.call(9, 1, &mkdir), 0).unwrap();
    let mut rename = words64(&[dir]);
    rename.extend_from_slice(b"new\0renamed\0");
    kernel.call(12, 1, &rename);
    assert_eq!(
        fs::read(fixture.0.join("dir/renamed")).unwrap(),
        b"new content"
    );
    let mut rename2 = words64(&[dir]);
    rename2.extend_from_slice(&[0; 8]);
    rename2.extend_from_slice(b"renamed\0final\0");
    kernel.call(45, dir, &rename2);
    assert_eq!(
        fs::read(fixture.0.join("dir/final")).unwrap(),
        b"new content"
    );

    let link = kernel.call(6, dir, b"sym\0final\0");
    let symlink = wire::get_u64(&link, 0).unwrap();
    assert_eq!(kernel.call(5, symlink, &[]), b"final");
    let mut hard = words64(&[new_node]);
    hard.extend_from_slice(b"hard\0");
    let hard_node = wire::get_u64(&kernel.call(13, 1, &hard), 0).unwrap();
    assert_eq!(hard_node, new_node);
    let mut set = vec![0; 88];
    set[0..4].copy_from_slice(&(1u32 << 3).to_ne_bytes());
    set[16..24].copy_from_slice(&3u64.to_ne_bytes());
    kernel.call(4, new_node, &set);
    assert_eq!(fs::read(fixture.0.join("hard")).unwrap(), b"new");
    kernel.call(10, dir, b"sym\0");
    kernel.call(10, dir, b"final\0");
    kernel.call(11, 1, b"dir\0");
    kernel.call(10, 1, b"hard\0");
    kernel.call(18, source, &words64(&[fh, 0, 0]));
    let statfs = kernel.call(17, 1, &[]);
    assert!(wire::get_u32(&statfs, 40).unwrap() > 0);
    kernel.server.shutdown().unwrap();
    kernel.server.shutdown().unwrap();
}

#[test]
fn invalid_requests_receive_errors_without_stopping_the_server() {
    let fixture = Fixture::new();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    let id = kernel.send(1, 1, b"missing-terminator");
    assert_eq!(kernel.recv(id).0, -libc::EINVAL);
    let id = kernel.send(1, 1, b"../escape\0");
    assert_eq!(kernel.recv(id).0, -libc::EINVAL);
    let id = kernel.send(4, 1, &[0; 3]);
    assert_eq!(kernel.recv(id).0, -libc::EINVAL);
    let id = kernel.send(36, 0, &words64(&[999]));
    assert_eq!(kernel.recv(id).0, -libc::ENOSYS);
    let id = kernel.send(44, 1, &[]);
    assert_eq!(kernel.recv(id).0, -libc::ENOSYS);
    let mut broken = vec![0; 40];
    broken[0..4].copy_from_slice(&41u32.to_ne_bytes());
    broken[8..16].copy_from_slice(&777u64.to_ne_bytes());
    kernel.socket.send(&broken).unwrap();
    assert_eq!(kernel.recv(777).0, -libc::EINVAL);
    kernel.send(2, 1, &words64(&[1]));
    let mut batch = vec![0; 8];
    batch[0..4].copy_from_slice(&1u32.to_ne_bytes());
    batch.extend_from_slice(&words64(&[1, 1]));
    kernel.send(42, 0, &batch);
    kernel.call(3, 1, &[]);
}

#[test]
fn malformed_forgets_and_zero_unique_never_get_replies() {
    let fixture = Fixture::new();
    let state = super::state::State::new(fixture.host(), 0);
    let mut header = vec![0; 40];
    header[0..4].copy_from_slice(&41u32.to_ne_bytes());
    header[8..16].copy_from_slice(&99u64.to_ne_bytes());
    for opcode in [2u32, 42] {
        header[4..8].copy_from_slice(&opcode.to_ne_bytes());
        assert!(super::server::process(&state, &header).is_none());
    }
    header[4..8].copy_from_slice(&3u32.to_ne_bytes());
    header[8..16].copy_from_slice(&0u64.to_ne_bytes());
    assert!(super::server::process(&state, &header).is_none());
    header[8..16].copy_from_slice(&99u64.to_ne_bytes());
    let reply = super::server::process(&state, &header).unwrap();
    assert_eq!(
        i32::from_ne_bytes(reply[4..8].try_into().unwrap()),
        -libc::EINVAL
    );
}

#[test]
fn stale_kernel_reply_is_dropped_and_the_next_reply_can_be_written() {
    let stop = std::sync::atomic::AtomicBool::new(false);
    let mut attempts = 0;
    let mut writer = |_: i32, data: &[u8]| {
        attempts += 1;
        if attempts == 1 {
            Err(io::Error::from_raw_os_error(libc::ENOENT))
        } else {
            Ok(data.len())
        }
    };
    super::server::write_response_with(-1, b"old", &stop, &mut writer).unwrap();
    super::server::write_response_with(-1, b"new", &stop, &mut writer).unwrap();
    assert_eq!(attempts, 2);
    let error = super::server::write_response_with(-1, b"broken", &stop, |_, _| {
        Err(io::Error::from_raw_os_error(libc::EBADF))
    })
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EBADF));
}

#[test]
fn reply_write_retries_transient_errors_and_rejects_short_writes() {
    let stop = std::sync::atomic::AtomicBool::new(false);
    for code in [libc::EINTR, libc::EAGAIN] {
        let mut attempts = 0;
        super::server::write_response_with(-1, b"reply", &stop, |_, bytes| {
            attempts += 1;
            if attempts == 1 {
                Err(io::Error::from_raw_os_error(code))
            } else {
                Ok(bytes.len())
            }
        })
        .unwrap();
        assert_eq!(attempts, 2);
    }
    let error = super::server::write_response_with(-1, b"reply", &stop, |_, _| Ok(1)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WriteZero);
}

#[test]
fn separate_devices_serve_their_own_exports() {
    let first = Fixture::new();
    let second = Fixture::new();
    fs::write(first.0.join("same"), b"first").unwrap();
    fs::write(second.0.join("same"), b"second").unwrap();
    let host = Arc::new(UnixHost::new(&[first.0.clone(), second.0.clone()], []).unwrap());
    let (client_one, device_one) = UnixDatagram::pair().unwrap();
    let (mut client_two, device_two) = UnixDatagram::pair().unwrap();
    client_one
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client_two
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let error = match FuseServer::start(
        host.clone(),
        Bind::Fuse {
            devices: vec![device_one.as_raw_fd()],
            mapped_gid: None,
        },
    ) {
        Ok(_) => panic!("one device must not serve two exports"),
        Err(error) => error,
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let server = FuseServer::start(
        host,
        Bind::Fuse {
            devices: vec![device_one.as_raw_fd(), device_two.as_raw_fd()],
            mapped_gid: None,
        },
    )
    .unwrap();
    drop((device_one, device_two));
    let mut kernel = Kernel {
        socket: client_one,
        server,
        next: 1,
    };
    for expected in [b"first".as_slice(), b"second".as_slice()] {
        kernel.init();
        let node = kernel.lookup(1, "same");
        kernel.call(14, node, &open_body());
        assert_eq!(kernel.call(15, node, &read_body(node, 0, 32)), expected);
        std::mem::swap(&mut kernel.socket, &mut client_two);
    }
    kernel.server.shutdown().unwrap();
}

#[test]
fn host_requests_keep_using_the_preexisting_root_descriptor() {
    let fixture = Fixture::new();
    let root = fixture.0.join("export");
    let original = fixture.0.join("original");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("input"), b"original").unwrap();
    let host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());

    // Simulate a covering mount without mounting anything on the test host.
    fs::rename(&root, &original).unwrap();
    fs::create_dir(&root).unwrap();
    fs::write(root.join("input"), b"covered").unwrap();

    let mut kernel = Kernel::new(host);
    kernel.init();
    let node = kernel.lookup(1, "input");
    assert_eq!(kernel.call(15, node, &read_body(0, 0, 32)), b"original");
    let created = kernel.call(35, 1, &create_body("created", 0o600));
    let created_node = wire::get_u64(&created, 0).unwrap();
    kernel.call(16, created_node, &write_body(0, 0, b"written"));
    let mut rename = words64(&[1]);
    rename.extend_from_slice(b"created\0renamed\0");
    kernel.call(12, 1, &rename);
    kernel.server.shutdown().unwrap();

    assert_eq!(fs::read(original.join("renamed")).unwrap(), b"written");
    assert_eq!(fs::read(root.join("input")).unwrap(), b"covered");
    assert!(!root.join("renamed").exists());
}

#[test]
fn rename2_preserves_atomic_flags_and_updates_exchanged_parents() {
    let fixture = Fixture::new();
    fs::create_dir_all(fixture.0.join("left/source")).unwrap();
    fs::create_dir_all(fixture.0.join("right/target")).unwrap();
    fs::write(fixture.0.join("left/source/file"), b"left").unwrap();
    fs::write(fixture.0.join("right/target/file"), b"right").unwrap();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    let left = kernel.lookup(1, "left");
    let right = kernel.lookup(1, "right");
    let source = kernel.lookup(left, "source");
    let target = kernel.lookup(right, "target");
    let rename = |flags: u32| {
        let mut body = words64(&[right]);
        wire::put_u32(&mut body, flags);
        wire::put_u32(&mut body, 0);
        body.extend_from_slice(b"source\0target\0");
        body
    };
    let id = kernel.send(45, left, &rename(1));
    assert_eq!(kernel.recv(id).0, -libc::EEXIST);
    assert_eq!(
        fs::read(fixture.0.join("left/source/file")).unwrap(),
        b"left"
    );
    assert_eq!(
        fs::read(fixture.0.join("right/target/file")).unwrap(),
        b"right"
    );
    kernel.call(45, left, &rename(2));
    assert_eq!(kernel.lookup(right, "target"), source);
    assert_eq!(kernel.lookup(left, "source"), target);
    assert_eq!(
        fs::read(fixture.0.join("left/source/file")).unwrap(),
        b"right"
    );
    assert_eq!(
        fs::read(fixture.0.join("right/target/file")).unwrap(),
        b"left"
    );
    for (node, parent) in [(source, right), (target, left)] {
        let handle = wire::get_u64(&kernel.call(27, node, &open_body()), 0).unwrap();
        let page = kernel.call(28, node, &read_body(handle, 1, 32));
        assert_eq!(dir_names(&page)[0].0, "..");
        assert_eq!(wire::get_u64(&page, 0).unwrap(), parent);
    }
    let id = kernel.send(45, left, &rename(8));
    assert_eq!(kernel.recv(id).0, -libc::EINVAL);
    kernel.server.shutdown().unwrap();
}

#[test]
fn kernel_reads_and_partial_directory_pages_reach_the_recorder() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("data"), b"recorded").unwrap();
    fs::write(fixture.0.join("second"), b"also listed").unwrap();
    let host = fixture.host();
    let mut kernel = Kernel::new(host.clone());
    kernel.init();
    let node = kernel.lookup(1, "data");
    kernel.call(14, node, &open_body());
    assert_eq!(kernel.call(15, node, &read_body(node, 0, 32)), b"recorded");
    let absent = kernel.call(1, 1, b"absent\0");
    assert_eq!(wire::get_u64(&absent, 0).unwrap(), 0);
    assert!(wire::get_u64(&absent, 16).unwrap() > 0);
    let dir = wire::get_u64(&kernel.call(27, 1, &open_body()), 0).unwrap();
    assert_eq!(
        dir_names(&kernel.call(28, 1, &read_body(dir, 0, 32)))[0].0,
        "."
    );
    kernel.server.shutdown().unwrap();
    assert_eq!(
        Arc::strong_count(&host),
        1,
        "FUSE workers retained the host"
    );
    drop(kernel);
    let host = match Arc::try_unwrap(host) {
        Ok(host) => host,
        Err(_) => panic!("FUSE workers did not release the host"),
    };
    let trace = host.finish();
    let touched = &trace.touched[&fixture.0.join("data")];
    assert!(touched.read && touched.content);
    assert!(!trace.touched.contains_key(&fixture.0.join("second")));
    assert!(trace.touched.contains_key(&fixture.0.join("absent")));
    let names = trace.listings[&fixture.0].names.as_ref().unwrap();
    assert!(names.contains(b"data".as_slice()));
    assert!(names.contains(b"second".as_slice()));
}

struct BlockingHost {
    inner: Arc<UnixHost>,
    entered: Mutex<Option<mpsc::Sender<()>>>,
    getattr_calls: AtomicUsize,
    gate: Arc<(Mutex<bool>, Condvar)>,
}
impl Host for BlockingHost {
    fn export_count(&self) -> u32 {
        self.inner.export_count()
    }
    fn root(&self, export: u32) -> Node {
        self.inner.root(export)
    }
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        self.inner.lookup(dir, name)
    }
    fn getattr(&self, node: Node) -> io::Result<Attr> {
        self.getattr_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.getattr(node)
    }
    fn setattr(&self, node: Node, set: &SetAttr) -> io::Result<Attr> {
        self.inner.setattr(node, set)
    }
    fn readlink(&self, node: Node) -> io::Result<OsString> {
        self.inner.readlink(node)
    }
    fn read(&self, node: Node, offset: u64, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        if let Some(sender) = self.entered.lock().unwrap().take() {
            sender.send(()).unwrap();
        }
        let (lock, cond) = &*self.gate;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cond.wait(released).unwrap();
        }
        self.inner.read(node, offset, buf)
    }
    fn write(&self, node: Node, offset: u64, data: &[u8]) -> io::Result<Attr> {
        self.inner.write(node, offset, data)
    }
    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        self.inner.create(dir, name, kind, exclusive)
    }
    fn remove(&self, dir: Node, name: &OsStr, rmdir: bool) -> io::Result<()> {
        self.inner.remove(dir, name, rmdir)
    }
    fn rename(&self, from_dir: Node, from: &OsStr, to_dir: Node, to: &OsStr) -> io::Result<()> {
        self.inner.rename(from_dir, from, to_dir, to)
    }
    fn link(&self, node: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        self.inner.link(node, dir, name)
    }
    fn list(&self, dir: Node, attrs: bool) -> io::Result<Arc<Listing>> {
        self.inner.list(dir, attrs)
    }
    fn statfs(&self) -> io::Result<Statfs> {
        self.inner.statfs()
    }
}

#[test]
fn shutdown_returns_while_a_host_request_is_blocked() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("data"), b"data").unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (tx, rx) = mpsc::channel();
    let host = Arc::new(BlockingHost {
        inner: fixture.host(),
        entered: Mutex::new(Some(tx)),
        getattr_calls: AtomicUsize::new(0),
        gate: Arc::clone(&gate),
    });
    let mut kernel = Kernel::new(host.clone());
    kernel.init();
    let node = kernel.lookup(1, "data");
    kernel.call(14, node, &open_body());
    kernel.send(15, node, &read_body(node, 0, 4));
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let getattr_calls = host.getattr_calls.load(Ordering::Relaxed);
    kernel.send(3, 1, &[]);
    let start = Instant::now();
    let error = kernel.server.shutdown().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert!(error.to_string().contains("requests in flight: 1"));
    assert!(start.elapsed() < Duration::from_secs(1));
    let (lock, cond) = &*gate;
    *lock.lock().unwrap() = true;
    cond.notify_all();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match kernel.server.shutdown() {
            Ok(()) => break,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "FUSE workers did not finish");
                std::thread::yield_now();
            }
            Err(error) => panic!("unexpected shutdown error: {error}"),
        }
    }
    assert_eq!(host.getattr_calls.load(Ordering::Relaxed), getattr_calls);
    assert_eq!(Arc::strong_count(&host), 1);
}

#[test]
fn interrupt_waits_for_the_blocked_request_on_its_export() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("data"), b"data").unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (tx, rx) = mpsc::channel();
    let host = Arc::new(BlockingHost {
        inner: fixture.host(),
        entered: Mutex::new(Some(tx)),
        getattr_calls: AtomicUsize::new(0),
        gate: Arc::clone(&gate),
    });
    let mut kernel = Kernel::new(host);
    kernel.init();
    let node = kernel.lookup(1, "data");
    let read = kernel.send(15, node, &read_body(0, 0, 4));
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let interrupt = kernel.send(36, 0, &words64(&[read]));
    let getattr = kernel.send(3, 1, &[]);

    let (lock, cond) = &*gate;
    *lock.lock().unwrap() = true;
    cond.notify_all();
    assert_eq!(kernel.recv(read), (0, b"data".to_vec()));
    assert_eq!(kernel.recv(interrupt).0, -libc::ENOSYS);
    assert_eq!(kernel.recv(getattr).0, 0);
    kernel.server.shutdown().unwrap();
}

#[test]
fn a_blocked_export_does_not_stop_another_export() {
    let first = Fixture::new();
    let second = Fixture::new();
    fs::write(first.0.join("data"), b"data").unwrap();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (tx, rx) = mpsc::channel();
    let host = Arc::new(BlockingHost {
        inner: Arc::new(UnixHost::new(&[first.0.clone(), second.0.clone()], []).unwrap()),
        entered: Mutex::new(Some(tx)),
        getattr_calls: AtomicUsize::new(0),
        gate: Arc::clone(&gate),
    });
    let (client_one, device_one) = UnixDatagram::pair().unwrap();
    let (mut client_two, device_two) = UnixDatagram::pair().unwrap();
    for client in [&client_one, &client_two] {
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let server = FuseServer::start(
        host,
        Bind::Fuse {
            devices: vec![device_one.as_raw_fd(), device_two.as_raw_fd()],
            mapped_gid: None,
        },
    )
    .unwrap();
    drop((device_one, device_two));
    let mut kernel = Kernel {
        socket: client_one,
        server,
        next: 1,
    };
    kernel.init();
    let node = kernel.lookup(1, "data");
    std::mem::swap(&mut kernel.socket, &mut client_two);
    kernel.init();
    std::mem::swap(&mut kernel.socket, &mut client_two);
    let read = kernel.send(15, node, &read_body(0, 0, 4));
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    std::mem::swap(&mut kernel.socket, &mut client_two);
    kernel.call(3, 1, &[]);
    std::mem::swap(&mut kernel.socket, &mut client_two);

    let (lock, cond) = &*gate;
    *lock.lock().unwrap() = true;
    cond.notify_all();
    assert_eq!(kernel.recv(read), (0, b"data".to_vec()));
    kernel.server.shutdown().unwrap();
}

#[test]
fn failed_reply_is_reported_by_shutdown_after_later_requests() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("data"), vec![0; wire::MAX_IO]).unwrap();
    let (client, device) = UnixDatagram::pair().unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let send_buffer: libc::c_int = 4096;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                device.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&send_buffer as *const libc::c_int).cast(),
                std::mem::size_of_val(&send_buffer) as libc::socklen_t,
            )
        },
        0
    );
    let server = FuseServer::start(
        fixture.host(),
        Bind::Fuse {
            devices: vec![device.as_raw_fd()],
            mapped_gid: None,
        },
    )
    .unwrap();
    drop(device);
    let mut kernel = Kernel {
        socket: client,
        server,
        next: 1,
    };
    kernel.init();
    let node = kernel.lookup(1, "data");
    kernel.send(15, node, &read_body(0, 0, wire::MAX_IO as u32));
    let getattr = kernel.send(3, 1, &[]);
    assert_eq!(kernel.recv(getattr).0, 0);
    let error = kernel.server.shutdown().unwrap_err();
    assert!(error.to_string().contains("FUSE reply failed:"));
    assert!(kernel.server.shutdown().is_err());
}

#[test]
fn init_negotiates_only_supported_offered_capabilities() {
    let fixture = Fixture::new();
    let mut kernel = Kernel::new(fixture.host());
    let reply = kernel.init_flags(u32::MAX);
    let accepted = wire::get_u32(&reply, 12).unwrap();
    let required = wire::FUSE_ASYNC_READ | wire::FUSE_BIG_WRITES;
    assert_eq!(accepted & required, required);
    // No-open support is never accepted: the kernel must send OPEN and RELEASE for every file so
    // the host can pin one descriptor per open file for its lifetime.
    assert_eq!(accepted & wire::FUSE_NO_OPEN_SUPPORT, 0);
    assert_eq!(accepted & !(required | wire::FUSE_MAX_PAGES), 0);
    if accepted & wire::FUSE_MAX_PAGES != 0 {
        assert!(u16::from_ne_bytes(reply[28..30].try_into().unwrap()) > 0);
    }
    kernel.server.shutdown().unwrap();
}

#[test]
fn open_negotiation_and_file_handles_follow_the_kernel_contract() {
    // No-open support is never accepted, so OPEN is always answered and every open file holds
    // one pinned descriptor until its RELEASE.
    let fixture = Fixture::new();
    fs::write(fixture.0.join("file"), b"abcdef").unwrap();
    let mut kernel = Kernel::new(fixture.host());
    let init = kernel.init_flags(wire::FUSE_NO_OPEN_SUPPORT);
    assert_eq!(
        wire::get_u32(&init, 12).unwrap() & wire::FUSE_NO_OPEN_SUPPORT,
        0
    );
    let node = kernel.lookup(1, "file");
    let open = kernel.send(14, node, &open_body_with(libc::O_RDWR as u32));
    let (error, reply) = kernel.recv(open);
    assert_eq!(error, 0);
    assert_eq!(wire::get_u64(&reply, 0).unwrap(), 0);
    assert_eq!(wire::get_u32(&reply, 8).unwrap(), wire::FOPEN_KEEP_CACHE);
    for handle in [0, 0x1234_5678_9abc_def0] {
        assert_eq!(kernel.call(15, node, &read_body(handle, 1, 3)), b"bcd");
        let written = kernel.call(16, node, &write_body(handle, 2, b"c"));
        assert_eq!(wire::get_u32(&written, 0).unwrap(), 1);
        let mut sync = words64(&[handle]);
        wire::put_u32(&mut sync, 0);
        wire::put_u32(&mut sync, 0);
        kernel.call(20, node, &sync);
        kernel.call(18, node, &words64(&[handle, 0, 0]));
    }
    let created = kernel.call(35, 1, &create_body("created", 0o600));
    assert_eq!(wire::get_u64(&created, 128).unwrap(), 0);
    assert_eq!(
        wire::get_u32(&created, 136).unwrap(),
        wire::FOPEN_KEEP_CACHE
    );
    for opcode in [25, 31, 32, 33] {
        let id = kernel.send(opcode, node, &words64(&[0, 0, 0]));
        assert_eq!(kernel.recv(id).0, -libc::ENOSYS, "opcode {opcode}");
    }
    kernel.server.shutdown().unwrap();
}

#[test]
fn cache_override_requires_fault_injection_and_covers_all_timeouts() {
    const CHILD: &str = "STOOP_FUSE_CACHE_OVERRIDE_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "overlay::fuse::tests::cache_override_requires_fault_injection_and_covers_all_timeouts",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("STOOP_FUSE_ZERO_CACHE", "1")
            .env("STOOP_DEBUG", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("cache override child exercised"));
        let mode = if cfg!(feature = "fault-injection") {
            "zero"
        } else {
            "cached"
        };
        let marker = format!("stoop: fuse validity={mode}");
        assert!(String::from_utf8_lossy(&output.stderr)
            .lines()
            .any(|line| line == marker));
        return;
    }
    let expected = if cfg!(feature = "fault-injection") {
        0
    } else {
        86_400
    };
    let fixture = Fixture::new();
    fs::write(fixture.0.join("file"), b"data").unwrap();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    let entry = kernel.call(1, 1, b"file\0");
    let node = wire::get_u64(&entry, 0).unwrap();
    assert_ne!(node, 0);
    assert_eq!(wire::get_u64(&entry, 16).unwrap(), expected);
    assert_eq!(wire::get_u64(&entry, 24).unwrap(), expected);
    let attrs = kernel.call(3, node, &[]);
    assert_eq!(wire::get_u64(&attrs, 0).unwrap(), expected);
    let missing = kernel.call(1, 1, b"missing\0");
    assert_eq!(wire::get_u64(&missing, 0).unwrap(), 0);
    assert_eq!(wire::get_u64(&missing, 16).unwrap(), expected);
    assert_eq!(wire::get_u64(&missing, 24).unwrap(), 0);
    kernel.server.shutdown().unwrap();
    println!("cache override child exercised");
}

#[test]
fn unexpected_transport_exit_vetoes_shutdown() {
    let fixture = Fixture::new();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    kernel.socket.send(&[]).unwrap();
    kernel.socket.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match kernel.socket.send(&[]) {
            Ok(_) => {}
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.raw_os_error() == Some(libc::ENOBUFS) => {}
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::ECONNREFUSED)
                        | Some(libc::ECONNRESET)
                        | Some(libc::ENOTCONN)
                        | Some(libc::EPIPE)
                ) =>
            {
                break;
            }
            Err(error) => panic!("unexpected socket error: {error}"),
        }
        assert!(Instant::now() < deadline, "FUSE transport did not exit");
        std::thread::yield_now();
    }
    let error = kernel.server.shutdown().unwrap_err();
    assert!(error
        .to_string()
        .contains("FUSE transport exited unexpectedly"));
    assert!(kernel.server.shutdown().is_err());
}

#[test]
fn positive_and_negative_entries_and_attributes_have_long_validity() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("file"), b"data").unwrap();
    let mut kernel = Kernel::new(fixture.host());
    kernel.init();
    let entry = kernel.call(1, 1, b"file\0");
    let node = wire::get_u64(&entry, 0).unwrap();
    assert_ne!(node, 0);
    assert!(wire::get_u64(&entry, 16).unwrap() >= 3_600);
    assert!(wire::get_u64(&entry, 24).unwrap() >= 3_600);
    let attrs = kernel.call(3, node, &[]);
    assert!(wire::get_u64(&attrs, 0).unwrap() >= 3_600);
    let missing = kernel.call(1, 1, b"missing\0");
    assert_eq!(wire::get_u64(&missing, 0).unwrap(), 0);
    assert!(wire::get_u64(&missing, 16).unwrap() >= 3_600);
    assert_eq!(wire::get_u64(&missing, 24).unwrap(), 0);
    kernel.server.shutdown().unwrap();
}

#[test]
fn large_reads_and_writes_use_the_supplied_file_handle() {
    let fixture = Fixture::new();
    fs::write(fixture.0.join("file"), b"").unwrap();
    let host = fixture.host();
    let state = super::state::State::new(host.clone(), 0);
    let (node, _) = host.lookup(host.root(0), OsStr::new("file")).unwrap();
    let inode = state.inode(node, 1).unwrap();
    let data = vec![b'x'; 512 * 1024];
    let write = write_body(123, 0, &data);
    let request = wire::Request {
        opcode: 16,
        unique: 1,
        nodeid: inode,
        uid: 0,
        gid: 0,
        body: &write,
    };
    let written = super::dispatch::dispatch(&state, &request).unwrap();
    assert_eq!(wire::get_u32(&written, 0).unwrap(), data.len() as u32);
    let read = read_body(456, 0, data.len() as u32);
    let request = wire::Request {
        opcode: 15,
        unique: 2,
        nodeid: inode,
        uid: 0,
        gid: 0,
        body: &read,
    };
    assert_eq!(super::dispatch::dispatch(&state, &request).unwrap(), data);
}

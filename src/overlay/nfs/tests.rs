use super::{server::NfsServer, test_host::TestHost};
use crate::overlay::{Bind, Running, Server};
use std::fs;
use std::io;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
fn explicit_address_binds_exact_interface() {
    use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream};
    let root = PathBuf::from("/tmp").join(format!("stoop-nfs-address-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let address = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    let mut server = NfsServer::start(
        Arc::new(TestHost::new(root.clone())),
        Bind::Address(address),
    )
    .unwrap();
    let port = server.endpoint().port.unwrap();
    assert_ne!(port, 0);
    let stream = TcpStream::connect(SocketAddr::new(address.ip(), port)).unwrap();
    assert_eq!(
        stream.peer_addr().unwrap(),
        SocketAddr::new(address.ip(), port)
    );
    server.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "macos")]
#[test]
fn appledouble_is_private_and_not_listed() {
    use crate::overlay::{Host, NewKind};
    use std::ffi::OsStr;
    let root = PathBuf::from("/tmp").join(format!("stoop-nfs-sidecar-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let host = super::virtual_host::VirtualHost::new(Arc::new(TestHost::new(root.clone())));
    let dir = host.root(0);
    let (sidecar, _) = host
        .create(
            dir,
            OsStr::new("._sample"),
            NewKind::File { mode: 0o600 },
            true,
        )
        .unwrap();
    host.write(sidecar, 2, b"test").unwrap();
    let mut bytes = [0; 8];
    let (count, eof) = host.read(sidecar, 0, &mut bytes).unwrap();
    assert!(eof);
    assert_eq!(&bytes[..count], b"\0\0test");
    assert!(host.list(dir, false).unwrap().entries.is_empty());
    assert!(!root.join("._sample").exists());
    let (metadata, _) = host
        .lookup(dir, OsStr::new(".metadata_never_index"))
        .unwrap();
    assert_eq!(host.read(metadata, 0, &mut bytes).unwrap(), (0, true));
    assert!(!root.join(".metadata_never_index").exists());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(not(target_os = "macos"))]
#[test]
fn appledouble_is_an_ordinary_file_off_macos() {
    use crate::overlay::{Host, NewKind};
    use std::ffi::OsStr;
    let root = PathBuf::from("/tmp").join(format!("stoop-nfs-sidecar-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let host = super::virtual_host::VirtualHost::new(Arc::new(TestHost::new(root.clone())));
    let dir = host.root(0);
    let (sidecar, _) = host
        .create(
            dir,
            OsStr::new("._sample"),
            NewKind::File { mode: 0o600 },
            true,
        )
        .unwrap();
    host.write(sidecar, 2, b"test").unwrap();
    let mut bytes = [0; 8];
    let (count, eof) = host.read(sidecar, 0, &mut bytes).unwrap();
    assert!(eof);
    assert_eq!(&bytes[..count], b"\0\0test");
    assert_eq!(fs::read(root.join("._sample")).unwrap(), b"\0\0test");
    assert!(host
        .list(dir, false)
        .unwrap()
        .entries
        .iter()
        .any(|e| e.name.as_os_str() == OsStr::new("._sample")));
    let (metadata, _) = host
        .lookup(dir, OsStr::new(".metadata_never_index"))
        .unwrap();
    assert_eq!(host.read(metadata, 0, &mut bytes).unwrap(), (0, true));
    assert!(!root.join(".metadata_never_index").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn rpc_export_secret_readdirplus_and_shutdown() {
    use super::xdr::{read_record, write_record, Decoder, Encoder};
    use std::net::{Ipv4Addr, TcpStream};

    fn call(socket: &mut TcpStream, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
        let mut request = Encoder::default();
        for word in [42, 0, 2, program, 3, procedure, 0, 0, 0, 0] {
            request.u32(word);
        }
        request.data.extend_from_slice(args);
        write_record(socket, &request.data).unwrap();
        let response = read_record(socket).unwrap();
        let mut head = Decoder::new(&response);
        for word in [42, 1, 0, 0, 0, 0] {
            assert_eq!(head.u32().unwrap(), word);
        }
        response[24..].to_vec()
    }

    let root = PathBuf::from("/tmp").join(format!("stoop-nfs-rpc-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let first_root = root.join("first");
    let second_root = root.join("second");
    fs::create_dir(&first_root).unwrap();
    fs::create_dir(&second_root).unwrap();
    fs::write(first_root.join("shared"), b"first").unwrap();
    fs::write(second_root.join("shared"), b"second").unwrap();
    let mut server = NfsServer::start(
        Arc::new(TestHost::with_roots(vec![first_root, second_root])),
        Bind::Loopback { port: None },
    )
    .unwrap();
    let mut socket =
        TcpStream::connect((Ipv4Addr::LOCALHOST, server.endpoint().port.unwrap())).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut args = Encoder::default();
    args.opaque(b"/wrong-secret").unwrap();
    assert_eq!(
        Decoder::new(&call(&mut socket, 100005, 1, &args.data))
            .u32()
            .unwrap(),
        13
    );
    let mut args = Encoder::default();
    args.opaque(format!("{}/0", server.endpoint().secret).as_bytes())
        .unwrap();
    let mount = call(&mut socket, 100005, 1, &args.data);
    let mut decoded = Decoder::new(&mount);
    assert_eq!(decoded.u32().unwrap(), 0);
    let root_handle = decoded.opaque(64).unwrap().to_vec();
    let mut args = Encoder::default();
    args.opaque(format!("{}/1", server.endpoint().secret).as_bytes())
        .unwrap();
    let second_mount = call(&mut socket, 100005, 1, &args.data);
    let mut decoded = Decoder::new(&second_mount);
    assert_eq!(decoded.u32().unwrap(), 0);
    let second_handle = decoded.opaque(64).unwrap().to_vec();
    assert_ne!(root_handle, second_handle);
    for (handle, expected) in [
        (&root_handle, &b"first"[..]),
        (&second_handle, &b"second"[..]),
    ] {
        let mut lookup = Encoder::default();
        lookup.opaque(handle).unwrap();
        lookup.opaque(b"shared").unwrap();
        let response = call(&mut socket, 100003, 3, &lookup.data);
        let mut decoded = Decoder::new(&response);
        assert_eq!(decoded.u32().unwrap(), 0);
        let file_handle = decoded.opaque(64).unwrap();
        let mut read = Encoder::default();
        read.opaque(file_handle).unwrap();
        read.u64(0);
        read.u32(100);
        let response = call(&mut socket, 100003, 6, &read.data);
        let mut decoded = Decoder::new(&response);
        assert_eq!(decoded.u32().unwrap(), 0);
        if decoded.boolean().unwrap() {
            decoded.fixed(84).unwrap();
        }
        assert_eq!(decoded.u32().unwrap() as usize, expected.len());
        assert!(decoded.boolean().unwrap());
        assert_eq!(decoded.opaque(100).unwrap(), expected);
    }
    for invalid in ["2", "", "+1", "-1", "1x", "4294967296", "0/1"] {
        let mut args = Encoder::default();
        args.opaque(format!("{}/{}", server.endpoint().secret, invalid).as_bytes())
            .unwrap();
        assert_eq!(
            Decoder::new(&call(&mut socket, 100005, 1, &args.data))
                .u32()
                .unwrap(),
            2
        );
    }
    for bad_export in [0u32, 2] {
        let mut forged = second_handle.clone();
        forged[60..].copy_from_slice(&bad_export.to_be_bytes());
        let mut args = Encoder::default();
        args.opaque(&forged).unwrap();
        assert_eq!(
            Decoder::new(&call(&mut socket, 100003, 1, &args.data))
                .u32()
                .unwrap(),
            10001
        );
    }
    let mut exclusive = Encoder::default();
    exclusive.opaque(&root_handle).unwrap();
    exclusive.opaque(b"exclusive").unwrap();
    exclusive.u32(2);
    exclusive.fixed(b"verifier");
    let first = call(&mut socket, 100003, 8, &exclusive.data);
    assert_eq!(Decoder::new(&first).u32().unwrap(), 0);
    let replay = call(&mut socket, 100003, 8, &exclusive.data);
    assert_eq!(Decoder::new(&replay).u32().unwrap(), 0);
    let mut different = Encoder::default();
    different.opaque(&root_handle).unwrap();
    different.opaque(b"exclusive").unwrap();
    different.u32(2);
    different.fixed(b"distinct");
    assert_eq!(
        Decoder::new(&call(&mut socket, 100003, 8, &different.data))
            .u32()
            .unwrap(),
        17
    );
    let mut args = Encoder::default();
    args.opaque(&root_handle).unwrap();
    args.u64(0);
    args.u64(0);
    args.u32(4096);
    args.u32(4096);
    let response = call(&mut socket, 100003, 17, &args.data);
    let mut decoded = Decoder::new(&response);
    assert_eq!(decoded.u32().unwrap(), 10004);
    assert!(!decoded.boolean().unwrap());
    server.shutdown().unwrap();
    server.shutdown().unwrap();
    fs::remove_dir_all(root).unwrap();
}

mod create_tests {
    use super::*;
    use crate::overlay::host_unix::UnixHost;
    use std::ffi::CString;
    use std::net::{Ipv4Addr, TcpStream};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::super::xdr::{read_record, write_record, Decoder, Encoder};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct RpcFixture {
        root: PathBuf,
        host: Arc<UnixHost>,
        server: Box<dyn Running>,
        socket: TcpStream,
        handle: Vec<u8>,
    }

    impl RpcFixture {
        fn new() -> Self {
            let target = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
            fs::create_dir_all(&target).unwrap();
            let root = target.join(format!(
                "stoop-nfs-create-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::write(root.join("file"), b"original").unwrap();
            fs::create_dir(root.join("directory")).unwrap();
            symlink("file", root.join("link")).unwrap();
            symlink("missing", root.join("dangling")).unwrap();
            let fifo = CString::new(root.join("fifo").as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);

            let host = Arc::new(UnixHost::new(std::slice::from_ref(&root), []).unwrap());
            let server = NfsServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
            let mut socket =
                TcpStream::connect((Ipv4Addr::LOCALHOST, server.endpoint().port.unwrap())).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut args = Encoder::default();
            args.opaque(format!("{}/0", server.endpoint().secret).as_bytes())
                .unwrap();
            let response = Self::call(&mut socket, 100005, 1, &args.data);
            let mut decoded = Decoder::new(&response);
            assert_eq!(decoded.u32().unwrap(), 0);
            let handle = decoded.opaque(64).unwrap().to_vec();
            Self {
                root,
                host,
                server,
                socket,
                handle,
            }
        }

        fn call(socket: &mut TcpStream, program: u32, procedure: u32, args: &[u8]) -> Vec<u8> {
            let mut request = Encoder::default();
            for word in [42, 0, 2, program, 3, procedure, 0, 0, 0, 0] {
                request.u32(word);
            }
            request.data.extend_from_slice(args);
            write_record(socket, &request.data).unwrap();
            let response = read_record(socket).unwrap();
            let mut head = Decoder::new(&response);
            for word in [42, 1, 0, 0, 0, 0] {
                assert_eq!(head.u32().unwrap(), word);
            }
            response[24..].to_vec()
        }

        fn args(&self, name: &str) -> Encoder {
            let mut args = Encoder::default();
            args.opaque(&self.handle).unwrap();
            args.opaque(name.as_bytes()).unwrap();
            args
        }

        fn status(&mut self, procedure: u32, args: Encoder) -> u32 {
            let response = Self::call(&mut self.socket, 100003, procedure, &args.data);
            Decoder::new(&response).u32().unwrap()
        }

        fn create(&mut self, name: &str, mode: u32) -> u32 {
            let mut args = self.args(name);
            args.u32(mode);
            empty_attrs(&mut args);
            self.status(8, args)
        }
    }

    impl Drop for RpcFixture {
        fn drop(&mut self) {
            self.server.shutdown().unwrap();
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    fn empty_attrs(args: &mut Encoder) {
        for _ in 0..6 {
            args.u32(0);
        }
    }

    #[test]
    fn unchecked_create_existing_regular_file_succeeds() {
        let mut fixture = RpcFixture::new();
        assert_eq!(fixture.create("file", 0), 0);
        assert_eq!(fs::read(fixture.root.join("file")).unwrap(), b"original");
    }

    #[test]
    fn unchecked_create_existing_symlink_returns_exist() {
        let mut fixture = RpcFixture::new();
        assert_eq!(fixture.create("link", 0), 17);
        assert_eq!(
            fs::read_link(fixture.root.join("link")).unwrap(),
            PathBuf::from("file")
        );
        assert_eq!(fs::read(fixture.root.join("file")).unwrap(), b"original");
    }

    #[test]
    fn create_existing_other_nonregular_objects_returns_exist() {
        let mut fixture = RpcFixture::new();
        for (name, mode) in [
            ("directory", 0),
            ("link", 1),
            ("directory", 1),
            ("dangling", 0),
            ("fifo", 0),
            ("fifo", 1),
        ] {
            assert_eq!(
                fixture.create(name, mode),
                17,
                "CREATE mode {mode} on {name}"
            );
        }
    }

    #[test]
    fn other_namespace_creates_on_existing_names_return_exist() {
        let mut fixture = RpcFixture::new();
        for procedure in [9, 10, 11] {
            let mut args = fixture.args("file");
            if procedure == 11 {
                args.u32(7);
            }
            empty_attrs(&mut args);
            if procedure == 10 {
                args.opaque(b"target").unwrap();
            }
            assert_eq!(fixture.status(procedure, args), 17, "procedure {procedure}");
        }
        assert_eq!(fs::read(fixture.root.join("file")).unwrap(), b"original");
    }

    #[test]
    fn mknod_socket_on_existing_name_returns_exist() {
        let mut fixture = RpcFixture::new();
        let mut args = fixture.args("file");
        args.u32(6);
        empty_attrs(&mut args);
        assert_eq!(fixture.status(11, args), 17);
    }

    fn unchecked_with_mode(fixture: &mut RpcFixture, size: Option<u64>, set_mtime: bool) -> u32 {
        let mut args = fixture.args("file");
        args.u32(0);
        args.u32(1);
        args.u32(0o644);
        args.u32(0);
        args.u32(0);
        if let Some(size) = size {
            args.u32(1);
            args.u64(size);
        } else {
            args.u32(0);
        }
        args.u32(0);
        if set_mtime {
            args.u32(2);
            args.u32(1);
            args.u32(0);
        } else {
            args.u32(0);
        }
        fixture.status(8, args)
    }

    #[test]
    fn unchecked_create_truncates_existing_file_without_changing_mode() {
        use std::os::unix::fs::PermissionsExt;
        let mut fixture = RpcFixture::new();
        let path = fixture.root.join("file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(unchecked_with_mode(&mut fixture, Some(0), false), 0);
        assert_eq!(fixture.host.prior_bytes_used(), 8);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(fs::read(&path).unwrap().is_empty());
    }

    #[test]
    fn unchecked_create_without_size_preserves_existing_content_and_attributes() {
        use std::os::unix::fs::PermissionsExt;
        let mut fixture = RpcFixture::new();
        let path = fixture.root.join("file");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(unchecked_with_mode(&mut fixture, None, true), 0);
        assert_eq!(fixture.host.prior_bytes_used(), 0);
        let metadata = fs::metadata(&path).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o777, 0o755);
        assert_eq!(metadata.modified().unwrap(), modified);
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }

    #[test]
    fn unchecked_create_ignores_existing_file_owner_and_group() {
        use std::os::unix::fs::MetadataExt;
        let mut fixture = RpcFixture::new();
        let path = fixture.root.join("file");
        let before = fs::metadata(&path).unwrap();
        let mut args = fixture.args("file");
        args.u32(0);
        args.u32(0);
        args.u32(1);
        args.u32(u32::MAX - 1);
        args.u32(1);
        args.u32(u32::MAX - 1);
        args.u32(0);
        args.u32(0);
        args.u32(0);
        assert_eq!(fixture.status(8, args), 0);
        let after = fs::metadata(&path).unwrap();
        assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    }

    #[test]
    fn unchecked_create_new_file_applies_mode_and_size() {
        use std::os::unix::fs::PermissionsExt;
        let mut fixture = RpcFixture::new();
        let mut args = fixture.args("new");
        args.u32(0);
        args.u32(1);
        args.u32(0o600);
        args.u32(0);
        args.u32(0);
        args.u32(1);
        args.u64(2);
        args.u32(0);
        args.u32(0);
        assert_eq!(fixture.status(8, args), 0);
        let path = fixture.root.join("new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read(&path).unwrap(), [0, 0]);
    }
}

fn timed(command: &mut Command, deadline: Duration) -> io::Result<Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let started = Instant::now();
    loop {
        if child.try_wait()?.is_some() {
            return child.wait_with_output();
        }
        if started.elapsed() >= deadline {
            let _ = child.kill();
            let output = child.wait_with_output()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "command timed out: {}",
                    String::from_utf8_lossy(&output.stderr)
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

struct Fixture {
    root: PathBuf,
    mount: PathBuf,
    server: Option<Box<dyn Running>>,
    extra_mount: Option<PathBuf>,
    mounted: bool,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mount) = &self.extra_mount {
            let _ = timed(
                Command::new("/sbin/umount").arg(mount),
                Duration::from_secs(5),
            );
            let _ = timed(
                Command::new("/sbin/umount").arg("-f").arg(mount),
                Duration::from_secs(5),
            );
        }
        if self.mounted {
            let _ = timed(
                Command::new("/sbin/umount").arg(&self.mount),
                Duration::from_secs(5),
            );
            let _ = timed(
                Command::new("/sbin/umount").arg("-f").arg(&self.mount),
                Duration::from_secs(5),
            );
        }
        if let Some(mut server) = self.server.take() {
            let _ = server.shutdown();
        }
        let safe_to_remove = Command::new("/sbin/mount")
            .output()
            .ok()
            .is_some_and(|output| {
                if !output.status.success() {
                    return false;
                }
                let table = String::from_utf8_lossy(&output.stdout);
                let direct = self.root.to_string_lossy();
                let physical = format!("/private{}", direct);
                !table.contains(direct.as_ref()) && !table.contains(&physical)
            });
        if safe_to_remove {
            let _ = fs::remove_dir_all(&self.root);
        } else {
            eprintln!(
                "NFS fixture preserved because unmount could not be confirmed: {}",
                self.root.display()
            );
        }
    }
}

const SCRIPT: &str = r#"
import json, mmap, os, stat, sys
p=sys.argv[1]
os.mkdir(p+'/dir')
a=p+'/dir/a'
with open(a,'wb') as f: f.write(b'abcdefgh')
os.rename(a,p+'/dir/b')
a=p+'/dir/b'
os.symlink('b',p+'/dir/sym')
os.link(a,p+'/dir/hard')
os.chmod(a,0o600)
with open(a,'r+b') as f:
    f.truncate(6)
    with mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as m: mapped=m[:].decode()
    for i in range(200):
        with open(p+'/dir/e%03d'%i,'wb') as x: x.write(b'x')
    entries=sorted(os.listdir(p+'/dir'))
    os.unlink(a)
    f.seek(0)
    opened=f.read().decode()
    linked=open(p+'/dir/hard','rb').read().decode()
    print(json.dumps({'mapped':mapped,'open':opened,'linked':linked,'target':os.readlink(p+'/dir/sym'),'mode':stat.S_IMODE(os.stat(p+'/dir/hard').st_mode),'names':entries},sort_keys=True))
"#;

#[cfg(target_os = "macos")]
#[test]
fn mount_conformance() {
    let root = PathBuf::from("/tmp").join(format!("stoop-nfs-test-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let host = root.join("host");
    let second_host = root.join("host2");
    let native = root.join("native");
    let mount = root.join("mnt");
    let second_mount = root.join("mnt2");
    let socket = root.join("sock");
    for dir in [&host, &second_host, &native, &mount, &second_mount] {
        fs::create_dir(dir).unwrap();
    }
    fs::write(host.join("export-marker"), b"first").unwrap();
    fs::write(second_host.join("export-marker"), b"second").unwrap();
    let server = NfsServer::start(
        Arc::new(TestHost::with_roots(vec![host.clone(), second_host])),
        Bind::UnixSocket(socket.clone()),
    )
    .unwrap();
    let secret = server.endpoint().secret.clone();
    let mut fixture = Fixture {
        root: root.clone(),
        mount: mount.clone(),
        server: Some(server),
        extra_mount: None,
        mounted: false,
    };
    let options = format!(
        "vers=3,port={},mountport={},locallocks,nobrowse,nordirplus,intr,rwsize=1048576,noatime",
        socket.display(),
        socket.display()
    );
    let source = format!("<{}>:{}/0", socket.display(), secret);
    // Treat the mount as potentially present even if the command fails or times out.
    fixture.mounted = true;
    let result = timed(
        Command::new("/sbin/mount_nfs")
            .args(["-o", &options, &source])
            .arg(&mount),
        Duration::from_secs(15),
    )
    .expect("mount_nfs timed out");
    assert!(
        result.status.success(),
        "mount_nfs: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    fixture.extra_mount = Some(second_mount.clone());
    let second_source = format!("<{}>:{}/1", socket.display(), secret);
    let result = timed(
        Command::new("/sbin/mount_nfs")
            .args(["-o", &options, &second_source])
            .arg(&second_mount),
        Duration::from_secs(15),
    )
    .expect("second mount_nfs timed out");
    assert!(
        result.status.success(),
        "second mount_nfs: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    for (dir, expected) in [(&mount, &b"first"[..]), (&second_mount, &b"second"[..])] {
        let result = timed(
            Command::new("/bin/cat").arg(dir.join("export-marker")),
            Duration::from_secs(10),
        )
        .unwrap();
        assert!(
            result.status.success(),
            "export read: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, expected);
    }
    fn run(path: &Path) -> Output {
        timed(
            Command::new("/usr/bin/python3")
                .arg("-c")
                .arg(SCRIPT)
                .arg(path),
            Duration::from_secs(30),
        )
        .expect("conformance command timed out")
    }
    let expected = run(&native);
    assert!(
        expected.status.success(),
        "native fixture: {}",
        String::from_utf8_lossy(&expected.stderr)
    );
    let observed = run(&mount);
    assert!(
        observed.status.success(),
        "NFS fixture: {}",
        String::from_utf8_lossy(&observed.stderr)
    );
    assert_eq!(observed.stdout, expected.stdout);
    let second_unmounted = timed(
        Command::new("/sbin/umount").arg(&second_mount),
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(
        second_unmounted.status.success(),
        "second unmount: {}",
        String::from_utf8_lossy(&second_unmounted.stderr)
    );
    fixture.extra_mount = None;
    let unmounted = timed(
        Command::new("/sbin/umount").arg(&mount),
        Duration::from_secs(10),
    )
    .unwrap();
    assert!(
        unmounted.status.success(),
        "unmount: {}",
        String::from_utf8_lossy(&unmounted.stderr)
    );
    fixture.mounted = false;
    fixture.server.as_mut().unwrap().shutdown().unwrap();
    assert!(!socket.exists());
    assert!(!fs::read_dir(host.join("dir")).unwrap().any(|e| e
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("._")));
}

#[cfg(target_os = "linux")]
const LINUX_CONFORMANCE_SCRIPT: &str = r#"
import ctypes, errno, json, os, sys
p = sys.argv[1]
os.mkdir(p + '/features')
a, b = p + '/features/a', p + '/features/b'
with open(a, 'w') as f: f.write('alpha')
with open(b, 'w') as f: f.write('beta')
libc = ctypes.CDLL(None, use_errno=True)
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
result = libc.renameat2(-100, os.fsencode(a), -100, os.fsencode(b), 2)
if result == 0:
    if open(a).read() != 'beta' or open(b).read() != 'alpha':
        raise AssertionError('RENAME_EXCHANGE did not exchange file contents')
    exchange = 'ok'
else:
    error = ctypes.get_errno()
    if error not in (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOSYS):
        raise OSError(error, 'RENAME_EXCHANGE')
    exchange = 'unsupported'
try:
    fd = os.open(p + '/features', os.O_TMPFILE | os.O_RDWR, 0o600)
except OSError as error:
    if error.errno != errno.EOPNOTSUPP:
        raise
    tmpfile = 'unsupported'
else:
    os.close(fd)
    tmpfile = 'ok'
print(json.dumps({'rename_exchange': exchange, 'tmpfile': tmpfile}, sort_keys=True))
"#;

// Row: operation, native, NFS, FUSE. O_TMPFILE is unsupported by both frontends.
#[cfg(target_os = "linux")]
const CONFORMANCE: [(&str, &str, &str, &str); 2] = [
    ("rename_exchange", "ok", "unsupported", "ok"),
    ("tmpfile", "ok", "unsupported", "unsupported"),
];

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an explicitly selected Linux overlay tier"]
fn linux_mount_conformance() {
    let tier = std::env::var("STOOP_OVERLAY_TIERS").expect("STOOP_OVERLAY_TIERS is required");
    let binary =
        std::env::var_os("STOOP_CONFORMANCE_BIN").expect("STOOP_CONFORMANCE_BIN is required");
    assert!(
        matches!(tier.as_str(), "fuse-sudo" | "nfs-sudo" | "fuse-host"),
        "unsupported conformance tier: {tier}"
    );
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let root = Scratch(
        std::env::temp_dir().join(format!("stoop-linux-conformance-{}", std::process::id())),
    );
    fs::create_dir(&root.0).unwrap();
    let native = root.0.join("native");
    let observed = root.0.join("observed");
    fs::create_dir(&native).unwrap();
    fs::create_dir(&observed).unwrap();

    let run = |path: &std::path::Path, script: &str, key: &str, overlay: bool| {
        let mut command = if overlay {
            let mut command = Command::new(&binary);
            command
                .args(["run", "--root"])
                .arg(path)
                .args(["--observer", "overlay", "--key", key, "--"])
                .env("STOOP_STORE", root.0.join("store"))
                .env("STOOP_OVERLAY_TIERS", &tier)
                .env("STOOP_DEBUG", "1")
                .env("STOOP_REPORT", "off");
            command.arg("/usr/bin/python3");
            command
        } else {
            Command::new("/usr/bin/python3")
        };
        command.current_dir(path).args(["-c", script]).arg(path);
        let output = timed(&mut command, Duration::from_secs(60)).expect("conformance timed out");
        assert!(
            output.status.success(),
            "{key}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if overlay {
            let frontend = if tier == "nfs-sudo" { "nfs" } else { "fuse" };
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains(&format!("stoop: overlay frontend={frontend} tier={tier}")),
                "requested overlay did not start: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        output
    };

    let expected = run(&native, SCRIPT, "native-common", false);
    let actual = run(&observed, SCRIPT, "overlay-common", true);
    assert_eq!(actual.stdout, expected.stdout, "common conformance: {tier}");
    println!("PASS {tier} common filesystem conformance equals native");

    let native_features = run(&native, LINUX_CONFORMANCE_SCRIPT, "native-features", false);
    let overlay_features = run(
        &observed,
        LINUX_CONFORMANCE_SCRIPT,
        "overlay-features",
        true,
    );
    let native_values: serde_json::Value = serde_json::from_slice(&native_features.stdout).unwrap();
    let overlay_values: serde_json::Value =
        serde_json::from_slice(&overlay_features.stdout).unwrap();
    for (name, native_expected, nfs_expected, fuse_expected) in CONFORMANCE {
        let overlay_expected = if tier == "nfs-sudo" {
            nfs_expected
        } else {
            fuse_expected
        };
        assert_eq!(native_values[name], native_expected, "native {name}");
        assert_eq!(overlay_values[name], overlay_expected, "{tier} {name}");
        println!("PASS {tier} {name}: native={native_expected} overlay={overlay_expected}");
    }
}

#[test]
fn start_declares_no_opens_until_shutdown() {
    let root = std::env::temp_dir().join(format!("stoop-nfs-declare-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let host = Arc::new(
        crate::overlay::host_unix::UnixHost::new(std::slice::from_ref(&root), []).unwrap(),
    );
    assert!(!host.no_opens(), "a host starts without the declaration");
    let mut server = NfsServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    assert!(
        host.no_opens(),
        "NFS declares that it sends no opens while it serves"
    );
    server.shutdown().unwrap();
    assert!(!host.no_opens(), "the declaration ends with the server");
    fs::remove_dir_all(&root).unwrap();
}

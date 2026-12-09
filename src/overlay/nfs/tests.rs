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

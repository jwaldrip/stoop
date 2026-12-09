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
    let mut server = NfsServer::start(
        Arc::new(TestHost::new(root.clone())),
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
    args.opaque(server.endpoint().secret.as_bytes()).unwrap();
    let mount = call(&mut socket, 100005, 1, &args.data);
    let mut decoded = Decoder::new(&mount);
    assert_eq!(decoded.u32().unwrap(), 0);
    let root_handle = decoded.opaque(64).unwrap().to_vec();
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
    mounted: bool,
}
impl Drop for Fixture {
    fn drop(&mut self) {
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
                let direct = self.mount.to_string_lossy();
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
    let native = root.join("native");
    let mount = root.join("mnt");
    let socket = root.join("sock");
    for dir in [&host, &native, &mount] {
        fs::create_dir(dir).unwrap();
    }
    let server = NfsServer::start(
        Arc::new(TestHost::new(host.clone())),
        Bind::UnixSocket(socket.clone()),
    )
    .unwrap();
    let secret = server.endpoint().secret.clone();
    let mut fixture = Fixture {
        root: root.clone(),
        mount: mount.clone(),
        server: Some(server),
        mounted: false,
    };
    let options = format!(
        "vers=3,port={},mountport={},locallocks,nobrowse,nordirplus,intr,rwsize=1048576,noatime",
        socket.display(),
        socket.display()
    );
    let source = format!("<{}>:{}", socket.display(), secret);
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

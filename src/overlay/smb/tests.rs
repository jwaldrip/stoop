use super::{digest::*, server::SmbServer};
use crate::overlay::{
    Attr, Bind, DirEntry, Host, Kind, Listing, NewKind, Node, Running, Server, SetAttr, Statfs,
};
use ring::hmac;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

struct TempHost {
    root: PathBuf,
    second: PathBuf,
    entries: Mutex<HashMap<Node, PathBuf>>,
    aliases: Mutex<HashMap<PathBuf, Node>>,
    reparse_node: Mutex<Option<Node>>,
    listed_with_attributes: std::sync::atomic::AtomicBool,
    list_calls: std::sync::atomic::AtomicUsize,
    root_block: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    read_calls: std::sync::atomic::AtomicUsize,
    write_block: Mutex<Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
    lookup_probe: Mutex<Option<(PathBuf, std::sync::mpsc::Sender<()>)>>,
}
impl TempHost {
    fn new() -> Self {
        let mut nonce = [0; 16];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut nonce).unwrap();
        let suffix: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
        let root = std::env::temp_dir().join(format!("stoop-smb-{suffix}"));
        fs::create_dir(&root).unwrap();
        let second = std::env::temp_dir().join(format!("stoop-smb-{suffix}-extra"));
        fs::create_dir(&second).unwrap();
        Self {
            root: root.clone(),
            second: second.clone(),
            list_calls: std::sync::atomic::AtomicUsize::new(0),
            read_calls: std::sync::atomic::AtomicUsize::new(0),
            root_block: Mutex::new(None),
            entries: Mutex::new(HashMap::from([(Node(1), root), (Node(2), second)])),
            reparse_node: Mutex::new(None),
            aliases: Mutex::new(HashMap::new()),
            write_block: Mutex::new(None),
            lookup_probe: Mutex::new(None),
            listed_with_attributes: std::sync::atomic::AtomicBool::new(false),
        }
    }
    fn path(&self, node: Node) -> io::Result<PathBuf> {
        self.entries
            .lock()
            .unwrap()
            .get(&node)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }
    fn intern(&self, path: PathBuf) -> Node {
        let mut entries = self.entries.lock().unwrap();
        if let Some((node, _)) = entries.iter().find(|(_, p)| **p == path) {
            return *node;
        }
        let node = Node(entries.len() as u64 + 2);
        entries.insert(node, path);
        node
    }
    fn attr(&self, node: Node) -> io::Result<Attr> {
        let meta = fs::symlink_metadata(self.path(node)?)?;
        let kind = if *self.reparse_node.lock().unwrap() == Some(node) {
            Kind::Symlink
        } else if meta.is_dir() {
            Kind::Dir
        } else if meta.is_symlink() {
            Kind::Symlink
        } else {
            Kind::File
        };
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        Ok(Attr {
            kind,
            mode: 0o666,
            nlink: 1,
            uid: 0,
            gid: 0,
            size: meta.len(),
            used: meta.len(),
            rdev: (0, 0),
            atime: meta.accessed().unwrap_or(modified),
            mtime: modified,
            ctime: modified,
            birthtime: meta.created().ok(),
            fileid: node.0,
        })
    }
}
impl Drop for TempHost {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
        fs::remove_dir_all(&self.second).unwrap();
    }
}
impl Host for TempHost {
    fn export_count(&self) -> u32 {
        2
    }
    fn export_path(&self, export: u32) -> Option<PathBuf> {
        match export {
            0 => Some(self.root.clone()),
            1 => Some(self.second.clone()),
            _ => None,
        }
    }
    fn root(&self, export: u32) -> Node {
        let block = self.root_block.lock().unwrap().take();
        if let Some((entered, release)) = block {
            let _ = entered.send(());
            let _ = release.recv();
        }
        assert!(export < 2);
        Node(u64::from(export) + 1)
    }
    fn lookup(&self, dir: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        let path = self.path(dir)?.join(name);
        let mut probe = self.lookup_probe.lock().unwrap();
        if probe
            .as_ref()
            .is_some_and(|(expected, _)| *expected == path)
        {
            if let Some((_, sender)) = probe.take() {
                let _ = sender.send(());
            }
        }
        drop(probe);
        fs::symlink_metadata(&path)?;
        let alias = self.aliases.lock().unwrap().get(&path).copied();
        let node = alias.unwrap_or_else(|| self.intern(path));
        Ok((node, self.attr(node)?))
    }
    fn getattr(&self, n: Node) -> io::Result<Attr> {
        self.attr(n)
    }
    fn setattr(&self, n: Node, s: &SetAttr) -> io::Result<Attr> {
        if let Some(size) = s.size {
            OpenOptions::new()
                .write(true)
                .open(self.path(n)?)?
                .set_len(size)?;
        }
        self.attr(n)
    }
    fn readlink(&self, n: Node) -> io::Result<OsString> {
        Ok(fs::read_link(self.path(n)?)?.into_os_string())
    }
    fn read(&self, n: Node, off: u64, b: &mut [u8]) -> io::Result<(usize, bool)> {
        self.read_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let mut file = fs::File::open(self.path(n)?)?;
        file.seek(SeekFrom::Start(off))?;
        let count = file.read(b)?;
        Ok((count, off + count as u64 >= file.metadata()?.len()))
    }
    fn write(&self, n: Node, off: u64, b: &[u8]) -> io::Result<Attr> {
        let block = self.write_block.lock().unwrap().take();
        if let Some((entered, release)) = block {
            let _ = entered.send(());
            let _ = release.recv();
        }
        let mut file = OpenOptions::new().write(true).open(self.path(n)?)?;
        file.seek(SeekFrom::Start(off))?;
        file.write_all(b)?;
        self.attr(n)
    }
    fn create(
        &self,
        dir: Node,
        name: &OsStr,
        kind: NewKind,
        exclusive: bool,
    ) -> io::Result<(Node, Attr)> {
        let path = self.path(dir)?.join(name);
        match kind {
            NewKind::File { .. } => {
                OpenOptions::new()
                    .write(true)
                    .create_new(exclusive)
                    .create(!exclusive)
                    .open(&path)?;
            }
            NewKind::Dir { .. } => fs::create_dir(&path)?,
            #[cfg(unix)]
            NewKind::Symlink { target } => std::os::unix::fs::symlink(target, &path)?,
            _ => return Err(io::ErrorKind::Unsupported.into()),
        }
        let node = self.intern(path);
        Ok((node, self.attr(node)?))
    }
    fn remove(&self, dir: Node, name: &OsStr, is_dir: bool) -> io::Result<()> {
        let path = self.path(dir)?.join(name);
        if is_dir {
            fs::remove_dir(&path)?;
        } else {
            fs::remove_file(&path)?;
        }
        let mut aliases = self.aliases.lock().unwrap();
        if let Some(node) = aliases.remove(&path) {
            let replacement = aliases
                .iter()
                .find_map(|(alias, id)| (*id == node).then(|| alias.clone()));
            let mut entries = self.entries.lock().unwrap();
            if entries.get(&node) == Some(&path) {
                if let Some(replacement) = replacement {
                    entries.insert(node, replacement);
                }
            }
        }
        Ok(())
    }
    fn rename(&self, from: Node, name: &OsStr, to: Node, new_name: &OsStr) -> io::Result<()> {
        let old = self.path(from)?.join(name);
        let new = self.path(to)?.join(new_name);
        fs::rename(&old, &new)?;
        let mut aliases = self.aliases.lock().unwrap();
        if let Some(node) = aliases.remove(&old) {
            aliases.insert(new.clone(), node);
        }
        drop(aliases);
        for path in self.entries.lock().unwrap().values_mut() {
            if let Ok(suffix) = path.strip_prefix(&old) {
                *path = if suffix.as_os_str().is_empty() {
                    new.clone()
                } else {
                    new.join(suffix)
                };
            }
        }
        Ok(())
    }
    fn link(&self, n: Node, dir: Node, name: &OsStr) -> io::Result<Attr> {
        fs::hard_link(self.path(n)?, self.path(dir)?.join(name))?;
        self.attr(n)
    }
    fn list(&self, dir: Node, with_attrs: bool) -> io::Result<Arc<Listing>> {
        self.list_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if with_attrs {
            self.listed_with_attributes
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
        let mut entries = Vec::new();
        for entry in fs::read_dir(self.path(dir)?)? {
            let entry = entry?;
            let node = self.intern(entry.path());
            let attr = self.attr(node)?;
            entries.push(DirEntry {
                name: entry.file_name(),
                node,
                kind: attr.kind,
                attr: with_attrs.then_some(attr),
            });
        }
        Ok(Arc::new(Listing { entries }))
    }
    fn statfs(&self) -> io::Result<Statfs> {
        Ok(Statfs::default())
    }
}
fn p16(b: &mut [u8], i: usize, v: u16) {
    b[i..i + 2].copy_from_slice(&v.to_le_bytes())
}
fn p32(b: &mut [u8], i: usize, v: u32) {
    b[i..i + 4].copy_from_slice(&v.to_le_bytes())
}
fn p64(b: &mut [u8], i: usize, v: u64) {
    b[i..i + 8].copy_from_slice(&v.to_le_bytes())
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().unwrap())
}
fn u64at(b: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
}
fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
fn der(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if bytes.len() < 128 {
        out.push(bytes.len() as u8);
    } else if bytes.len() < 256 {
        out.extend([0x81, bytes.len() as u8]);
    } else {
        out.extend([0x82, (bytes.len() >> 8) as u8, bytes.len() as u8]);
    }
    out.extend_from_slice(bytes);
    out
}
fn spnego_initial(token: &[u8]) -> Vec<u8> {
    let mechanism = [0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];
    let mut fields = der(0xa0, &der(0x30, &der(6, &mechanism)));
    fields.extend(der(0xa2, &der(4, token)));
    let mut body = der(6, &[0x2b, 6, 1, 5, 5, 2]);
    body.extend(der(0xa0, &der(0x30, &fields)));
    der(0x60, &body)
}
fn spnego_reply(token: &[u8]) -> Vec<u8> {
    der(0xa1, &der(0x30, &der(0xa2, &der(4, token))))
}

fn field(b: &[u8], i: usize) -> &[u8] {
    let n = u16::from_le_bytes(b[i..i + 2].try_into().unwrap()) as usize;
    let start = u32at(b, i + 4) as usize;
    &b[start..start + n]
}
fn put_field(b: &mut Vec<u8>, i: usize, v: &[u8]) {
    let pos = b.len() as u32;
    p16(b, i, v.len() as u16);
    p16(b, i + 2, v.len() as u16);
    p32(b, i + 4, pos);
    b.extend_from_slice(v)
}
fn signature(b: &mut [u8], key: &[u8]) {
    b[48..64].fill(0);
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), b);
    b[48..64].copy_from_slice(&tag.as_ref()[..16])
}
struct Client {
    stream: TcpStream,
    session: u64,
    tree: u32,
    key: Option<[u8; 16]>,
    id: u64,
}
impl Client {
    fn call(&mut self, command: u16, body: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[..4].copy_from_slice(b"\xfeSMB");
        p16(&mut p, 4, 64);
        p16(&mut p, 12, command);
        p16(&mut p, 14, 4);
        p64(&mut p, 24, self.id);
        self.id += 1;
        p32(&mut p, 36, self.tree);
        p64(&mut p, 40, self.session);
        if self.key.is_some() && command != 1 {
            p32(&mut p, 16, 8)
        }
        p.extend_from_slice(body);
        if let Some(key) = self.key {
            if command != 1 {
                signature(&mut p, &key)
            }
        }
        let n = p.len();
        self.stream
            .write_all(&[0, (n >> 16) as u8, (n >> 8) as u8, n as u8])
            .unwrap();
        self.stream.write_all(&p).unwrap();
        let mut h = [0; 4];
        self.stream
            .read_exact(&mut h)
            .unwrap_or_else(|e| panic!("SMB command {command}: {e}"));
        let n = ((h[1] as usize) << 16) | ((h[2] as usize) << 8) | h[3] as usize;
        let mut out = vec![0; n];
        self.stream.read_exact(&mut out).unwrap();
        if let Some(key) = self.key {
            let actual = out[48..64].to_vec();
            let mut copy = out.clone();
            signature(&mut copy, &key);
            assert_eq!(actual, copy[48..64]);
        }
        out
    }
    fn setup(&mut self, password: &str) -> bool {
        let mut n = vec![0u8; 38];
        p16(&mut n, 0, 36);
        p16(&mut n, 2, 1);
        p16(&mut n, 36, 0x0210);
        assert_eq!(u32at(&self.call(0, &n), 8), 0);
        let mut token = vec![0u8; 32];
        token[..8].copy_from_slice(b"NTLMSSP\0");
        p32(&mut token, 8, 1);
        p32(&mut token, 12, 0x00880211);
        let token = spnego_initial(&token);
        let mut b = vec![0u8; 24];
        p16(&mut b, 0, 25);
        p16(&mut b, 12, 88);
        p16(&mut b, 14, token.len() as u16);
        b.extend(token);
        let r = self.call(1, &b);
        assert_eq!(u32at(&r, 8), 0xc0000016);
        self.session = u64at(&r, 40);
        let offset = r.windows(8).position(|w| w == b"NTLMSSP\0").unwrap();
        let challenge = &r[offset..];
        let mut blob = vec![0; 28];
        blob[0] = 1;
        blob[1] = 1;
        let mut attrs = field(challenge, 40);
        while u16::from_le_bytes(attrs[..2].try_into().unwrap()) != 0 {
            let id = u16::from_le_bytes(attrs[..2].try_into().unwrap());
            let len = u16::from_le_bytes(attrs[2..4].try_into().unwrap()) as usize;
            if id == 7 {
                blob[8..16].copy_from_slice(&attrs[4..12]);
            }
            attrs = &attrs[4 + len..];
        }
        blob[16..24].copy_from_slice(b"client12");
        blob.extend_from_slice(field(challenge, 40));
        blob.extend_from_slice(&[0; 4]);
        let key = ntlmv2_key(password, "ovnfs", "WORKGROUP");
        let mut proof_input = challenge[24..32].to_vec();
        proof_input.extend_from_slice(&blob);
        let proof = hmac_md5(&key, &proof_input);
        let mut nt = proof.to_vec();
        nt.extend(blob);
        let sessionkey = hmac_md5(&key, &proof);
        let mut a = vec![0; 64];
        a[..8].copy_from_slice(b"NTLMSSP\0");
        p32(&mut a, 8, 3);
        p32(&mut a, 60, u32at(challenge, 20));
        for (i, v) in [
            vec![],
            nt,
            utf16("WORKGROUP"),
            utf16("ovnfs"),
            utf16("CLIENT"),
            vec![],
        ]
        .iter()
        .enumerate()
        {
            put_field(&mut a, 12 + 8 * i, v)
        }
        let a = spnego_reply(&a);
        let mut b = vec![0; 24];
        p16(&mut b, 0, 25);
        p16(&mut b, 12, 88);
        p16(&mut b, 14, a.len() as u16);
        b.extend(a);
        let out = self.call(1, &b);
        if u32at(&out, 8) != 0 {
            return false;
        }
        let sig = out[48..64].to_vec();
        let mut copy = out.clone();
        signature(&mut copy, &sessionkey);
        assert_eq!(sig, copy[48..64]);
        self.key = Some(sessionkey);
        true
    }
}
fn receive_async(client: &mut Client) -> Vec<u8> {
    let mut header = [0u8; 4];
    client.stream.read_exact(&mut header).unwrap();
    let len = (header[1] as usize) << 16 | (header[2] as usize) << 8 | header[3] as usize;
    let mut packet = vec![0; len];
    client.stream.read_exact(&mut packet).unwrap();
    let expected = packet[48..64].to_vec();
    let mut copy = packet.clone();
    signature(&mut copy, &client.key.unwrap());
    assert_eq!(expected, copy[48..64]);
    assert_eq!(u32at(&packet, 16) & 3, 3);
    packet
}
fn cancel(client: &mut Client, message: u64, async_id: u64) {
    let mut packet = vec![0u8; 68];
    packet[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut packet, 4, 64);
    p16(&mut packet, 12, 12);
    p32(&mut packet, 16, 10);
    p64(&mut packet, 24, message);
    p64(&mut packet, 32, async_id);
    p64(&mut packet, 40, client.session);
    p16(&mut packet, 64, 4);
    signature(&mut packet, &client.key.unwrap());
    client.stream.write_all(&[0, 0, 0, 68]).unwrap();
    client.stream.write_all(&packet).unwrap();
}

#[test]
fn logoff_retires_authenticated_connection() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut client = Client {
        stream,
        session: 0,
        tree: 0,
        key: None,
        id: 0,
    };
    assert!(client.setup(&endpoint.secret));
    assert_eq!(u32at(&client.call(2, &[4, 0, 0, 0]), 8), 0);
    let mut byte = [0];
    assert_eq!(client.stream.read(&mut byte).unwrap(), 0);
}

#[test]
fn shutdown_and_drop_close_idle_and_partial_connections() {
    for drop_only in [false, true] {
        let host = Arc::new(TempHost::new());
        let mut server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
        let endpoint = server.endpoint().clone();
        let connect = || {
            let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut client = Client {
                stream,
                session: 0,
                tree: 0,
                key: None,
                id: 0,
            };
            assert!(client.setup(&endpoint.secret));
            client
        };
        let idle = connect();
        let mut partial = connect();
        partial
            .stream
            .write_all(&[0, 0, 0, 68, 0xfe, b'S'])
            .unwrap();
        let (finished, done) = std::sync::mpsc::channel();
        let shutdown = std::thread::spawn(move || {
            let result = if drop_only {
                drop(server);
                Ok(())
            } else {
                server.shutdown()
            };
            let _ = finished.send(result);
        });
        let result = done.recv_timeout(std::time::Duration::from_secs(3));
        drop(idle);
        drop(partial);
        shutdown.join().unwrap();
        assert!(
            matches!(result, Ok(Ok(()))),
            "shutdown or drop did not close idle and partial connections: {result:?}"
        );
    }
}

#[test]
fn shutdown_and_drop_are_bounded_when_host_stalls() {
    for drop_only in [false, true] {
        let host = Arc::new(TempHost::new());
        let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let endpoint = server.endpoint().clone();
        let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut client = Client {
            stream,
            session: 0,
            tree: 0,
            key: None,
            id: 0,
        };
        assert!(client.setup(&endpoint.secret));
        let name = utf16("\\\\localhost\\ovnfs");
        let mut tree = vec![0; 8];
        p16(&mut tree, 0, 9);
        p16(&mut tree, 4, 72);
        p16(&mut tree, 6, name.len() as u16);
        tree.extend(name);
        let response = client.call(3, &tree);
        assert_eq!(u32at(&response, 8), 0);
        client.tree = u32at(&response, 36);

        let (entered, blocked) = std::sync::mpsc::channel();
        let (release, resume) = std::sync::mpsc::channel();
        *host.root_block.lock().unwrap() = Some((entered, resume));
        let mut packet = vec![0; 120];
        packet[..4].copy_from_slice(b"\xfeSMB");
        p16(&mut packet, 4, 64);
        p16(&mut packet, 12, 5);
        p16(&mut packet, 14, 4);
        p32(&mut packet, 16, 8);
        p64(&mut packet, 24, client.id);
        p32(&mut packet, 36, client.tree);
        p64(&mut packet, 40, client.session);
        p16(&mut packet, 64, 57);
        p32(&mut packet, 88, 0x001f01ff);
        p32(&mut packet, 96, 7);
        p32(&mut packet, 100, 1);
        p32(&mut packet, 104, 1);
        signature(&mut packet, &client.key.unwrap());
        client.stream.write_all(&[0, 0, 0, 120]).unwrap();
        client.stream.write_all(&packet).unwrap();
        blocked
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let (finished, done) = std::sync::mpsc::channel();
        let shutdown = std::thread::spawn(move || {
            let result = if drop_only {
                drop(server);
                Ok(())
            } else {
                server.shutdown()
            };
            let _ = finished.send(result.map_err(|e| e.kind()));
        });
        let result = done.recv_timeout(std::time::Duration::from_secs(3));
        let _ = release.send(());
        drop(client);
        shutdown.join().unwrap();
        assert!(
            if drop_only {
                matches!(result, Ok(Ok(())))
            } else {
                matches!(result, Ok(Err(io::ErrorKind::TimedOut)))
            },
            "shutdown or drop did not respect its deadline: {result:?}"
        );
    }
}

#[test]
fn loopback_session_and_io() {
    let host = Arc::new(TempHost::new());
    let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let new_client = || {
        let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        Client {
            stream,
            session: 0,
            tree: 0,
            key: None,
            id: 0,
        }
    };
    let mut wrong = new_client();
    assert!(!wrong.setup("incorrect"));
    drop(wrong);
    let mut c = new_client();
    assert!(c.setup(&endpoint.secret));
    let invalid_name = utf16("\\\\localhost\\ovnfs-2");
    let mut invalid_tree = vec![0; 8];
    p16(&mut invalid_tree, 0, 9);
    p16(&mut invalid_tree, 4, 72);
    p16(&mut invalid_tree, 6, invalid_name.len() as u16);
    invalid_tree.extend(invalid_name);
    assert_eq!(u32at(&c.call(3, &invalid_tree), 8), 0xc00000cc);
    let extra_name = utf16("\\\\localhost\\OVNFS-1");
    let mut extra_tree = vec![0; 8];
    p16(&mut extra_tree, 0, 9);
    p16(&mut extra_tree, 4, 72);
    p16(&mut extra_tree, 6, extra_name.len() as u16);
    extra_tree.extend(extra_name);
    let extra = c.call(3, &extra_tree);
    assert_eq!(u32at(&extra, 8), 0);
    let base_tree = c.tree;
    c.tree = u32at(&extra, 36);
    let mut root_open = vec![0; 56];
    p16(&mut root_open, 0, 57);
    p32(&mut root_open, 24, 0x001f01ff);
    p32(&mut root_open, 32, 7);
    p32(&mut root_open, 36, 1);
    p32(&mut root_open, 40, 1);
    assert_eq!(u32at(&c.call(5, &root_open), 8), 0);
    c.tree = base_tree;
    let name = utf16("\\\\localhost\\ovnfs");
    let mut tree = vec![0; 8];
    p16(&mut tree, 0, 9);
    p16(&mut tree, 4, 72);
    p16(&mut tree, 6, name.len() as u16);
    tree.extend(name);
    let r = c.call(3, &tree);
    assert_eq!(u32at(&r, 8), 0);
    c.tree = u32at(&r, 36);
    let mut ioctl = vec![0; 56];
    p16(&mut ioctl, 0, 57);
    p32(&mut ioctl, 4, 0x00140204);
    p64(&mut ioctl, 8, u64::MAX);
    p64(&mut ioctl, 16, u64::MAX);
    p32(&mut ioctl, 24, 120);
    p32(&mut ioctl, 28, 26);
    p32(&mut ioctl, 44, 24);
    p32(&mut ioctl, 48, 1);
    let mut validation = vec![0; 26];
    p16(&mut validation, 22, 1);
    p16(&mut validation, 24, 0x0210);
    ioctl.extend(validation);
    let verified = c.call(11, &ioctl);
    assert_eq!(u32at(&verified, 8), 0);
    assert_eq!(&verified[134..136], &0x0210u16.to_le_bytes());
    p32(&mut ioctl, 4, 0x001401fc);
    assert_eq!(u32at(&c.call(11, &ioctl), 8), 0xc00000bb);
    p32(&mut ioctl, 4, 0x00060194);
    assert_eq!(u32at(&c.call(11, &ioctl), 8), 0xc000019c);
    let old_tree = c.tree;
    let ipc = utf16("\\\\localhost\\IPC$");
    let mut tree = vec![0; 8];
    p16(&mut tree, 0, 9);
    p16(&mut tree, 4, 72);
    p16(&mut tree, 6, ipc.len() as u16);
    tree.extend(ipc);
    let ipc = c.call(3, &tree);
    assert_eq!(u32at(&ipc, 8), 0);
    c.tree = u32at(&ipc, 36);
    assert_eq!(u32at(&c.call(11, &ioctl), 8), 0xc000019c);
    p32(&mut ioctl, 4, 0x0011c017);
    assert_eq!(u32at(&c.call(11, &ioctl), 8), 0xc00000bb);
    c.tree = old_tree;
    let name = utf16("sample.txt");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    create[3] = 9;
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 3);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    let mut invalid_create = create.clone();
    p32(&mut invalid_create, 40, 0x41);
    assert_eq!(u32at(&c.call(5, &invalid_create), 8), 0xc000000d);
    assert!(!host.root.join("sample.txt").exists());
    let r = c.call(5, &create);
    assert_eq!(u32at(&r, 8), 0);
    assert_eq!(r[66], 0);
    let id = u64at(&r, 128);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 5);
    p64(&mut write, 16, id);
    p64(&mut write, 24, id);
    write.extend_from_slice(b"hello");
    assert_eq!(u32at(&c.call(9, &write), 8), 0);
    #[cfg(unix)]
    {
        let mut link_create = create[..56].to_vec();
        let name = utf16("alias");
        p16(&mut link_create, 46, name.len() as u16);
        link_create.extend(name);
        let link = c.call(5, &link_create);
        assert_eq!(u32at(&link, 8), 0);
        let link_id = u64at(&link, 128);
        let target = utf16("sample.txt");
        let mut reparse = vec![0u8; 20];
        p32(&mut reparse, 0, 0xa000000c);
        p16(&mut reparse, 4, (12 + target.len()) as u16);
        p16(&mut reparse, 10, target.len() as u16);
        p32(&mut reparse, 16, 1);
        reparse.extend_from_slice(&target);
        let mut request = vec![0u8; 56];
        p16(&mut request, 0, 57);
        p32(&mut request, 4, 0x000900a4);
        p64(&mut request, 8, link_id);
        p64(&mut request, 16, link_id);
        p32(&mut request, 24, 120);
        p32(&mut request, 28, reparse.len() as u32);
        p32(&mut request, 48, 1);
        request.extend(reparse);
        assert_eq!(u32at(&c.call(11, &request), 8), 0);
        let mut readlink = vec![0u8; 56];
        p16(&mut readlink, 0, 57);
        p32(&mut readlink, 4, 0x000900a8);
        p64(&mut readlink, 8, link_id);
        p64(&mut readlink, 16, link_id);
        p32(&mut readlink, 44, 4096);
        p32(&mut readlink, 48, 1);
        let result = c.call(11, &readlink);
        assert_eq!(u32at(&result, 8), 0);
        assert_eq!(u32at(&result, 112), 0xa000000c);
        let mut close = vec![0; 24];
        p16(&mut close, 0, 24);
        p64(&mut close, 8, link_id);
        p64(&mut close, 16, link_id);
        assert_eq!(u32at(&c.call(6, &close), 8), 0);
        let followed = c.call(5, &link_create);
        assert_eq!(u32at(&followed, 8), 0);
        assert_ne!(u32at(&followed, 120) & 0x400, 0);
        let followed_id = u64at(&followed, 128);
        p64(&mut close, 8, followed_id);
        p64(&mut close, 16, followed_id);
        assert_eq!(u32at(&c.call(6, &close), 8), 0);
        fs::remove_file(host.root.join("alias")).unwrap();
        fs::create_dir(host.root.join("dir")).unwrap();
        std::os::unix::fs::symlink("dir", host.root.join("dirlink")).unwrap();
        let mut dir_create = create[..56].to_vec();
        let name = utf16("dirlink");
        p32(&mut dir_create, 40, 1);
        p16(&mut dir_create, 46, name.len() as u16);
        dir_create.extend(name);
        let dir = c.call(5, &dir_create);
        assert_eq!(u32at(&dir, 8), 0);
        assert_eq!(u32at(&dir, 120) & 0x410, 0x410);
        let dir_id = u64at(&dir, 128);
        p64(&mut close, 8, dir_id);
        p64(&mut close, 16, dir_id);
        assert_eq!(u32at(&c.call(6, &close), 8), 0);
        let mut root = vec![0; 56];
        p16(&mut root, 0, 57);
        p32(&mut root, 24, 0x001f01ff);
        p32(&mut root, 32, 7);
        p32(&mut root, 36, 1);
        p32(&mut root, 40, 1);
        let root = c.call(5, &root);
        assert_eq!(u32at(&root, 8), 0);
        let root_id = u64at(&root, 128);
        let mut query = vec![0; 32];
        p16(&mut query, 0, 33);
        query[2] = 1;
        p64(&mut query, 8, root_id);
        p64(&mut query, 16, root_id);
        p16(&mut query, 24, 96);
        let pattern = utf16("dirlink");
        p16(&mut query, 26, pattern.len() as u16);
        p32(&mut query, 28, 4096);
        query.extend(pattern);
        let result = c.call(14, &query);
        assert_eq!(u32at(&result, 8), 0);
        assert_eq!(u32at(&result, 128) & 0x410, 0x410);
        p64(&mut close, 8, root_id);
        p64(&mut close, 16, root_id);
        assert_eq!(u32at(&c.call(6, &close), 8), 0);
        std::os::unix::fs::symlink(host.root.join("dir"), host.root.join("abslink")).unwrap();
        let mut absolute = create[..56].to_vec();
        let abs_name = utf16("abslink");
        p32(&mut absolute, 40, 1);
        p16(&mut absolute, 46, abs_name.len() as u16);
        absolute.extend(abs_name);
        let abs = c.call(5, &absolute);
        assert_eq!(u32at(&abs, 8), 0);
        assert_eq!(u32at(&abs, 120) & 0x410, 0x410);
        let abs_id = u64at(&abs, 128);
        p64(&mut close, 8, abs_id);
        p64(&mut close, 16, abs_id);
        assert_eq!(u32at(&c.call(6, &close), 8), 0);
        fs::remove_file(host.root.join("abslink")).unwrap();
        std::os::unix::fs::symlink("/outside-stoop-export", host.root.join("outside")).unwrap();
        let mut outside = create[..56].to_vec();
        let outside_name = utf16("outside");
        p32(&mut outside, 40, 1);
        p16(&mut outside, 46, outside_name.len() as u16);
        outside.extend(outside_name);
        assert_eq!(u32at(&c.call(5, &outside), 8), 0xc000003a);
        fs::remove_file(host.root.join("outside")).unwrap();
        fs::remove_file(host.root.join("dirlink")).unwrap();
        fs::remove_dir(host.root.join("dir")).unwrap();
    }
    let mut read = vec![0; 48];
    p16(&mut read, 0, 49);
    p32(&mut read, 4, 5);
    p64(&mut read, 16, id);
    p64(&mut read, 24, id);
    let r = c.call(8, &read);
    assert_eq!(u32at(&r, 8), 0);
    assert_eq!(&r[80..], b"hello");
    p64(&mut read, 24, id + 1);
    assert_eq!(u32at(&c.call(8, &read), 8), 0xc0000008);
    p64(&mut read, 24, id);
    for (kind, class) in [
        (1, 4),
        (1, 5),
        (1, 18),
        (1, 22),
        (1, 34),
        (1, 35),
        (2, 1),
        (2, 3),
        (2, 4),
        (2, 5),
        (2, 7),
    ] {
        let mut info = vec![0; 40];
        p16(&mut info, 0, 41);
        info[2] = kind;
        info[3] = class;
        p32(&mut info, 4, 4096);
        p64(&mut info, 24, id);
        p64(&mut info, 32, id);
        let reply = c.call(16, &info);
        assert_eq!(u32at(&reply, 8), 0, "query info type {kind} class {class}");
    }
    let other = c.call(5, &create);
    assert_eq!(u32at(&other, 8), 0);
    let other_id = u64at(&other, 128);
    let mut lock = vec![0; 48];
    p16(&mut lock, 0, 48);
    p16(&mut lock, 2, 1);
    p64(&mut lock, 8, id);
    p64(&mut lock, 16, id);
    p64(&mut lock, 32, 5);
    p32(&mut lock, 40, 0x12);
    assert_eq!(u32at(&c.call(10, &lock), 8), 0);
    p64(&mut read, 16, other_id);
    p64(&mut read, 24, other_id);
    assert_eq!(u32at(&c.call(8, &read), 8), 0xc0000054);
    p32(&mut lock, 40, 4);
    assert_eq!(u32at(&c.call(10, &lock), 8), 0);
    assert_eq!(u32at(&c.call(8, &read), 8), 0);
    let mut other_close = vec![0; 24];
    p16(&mut other_close, 0, 24);
    p64(&mut other_close, 8, other_id);
    p64(&mut other_close, 16, other_id);
    assert_eq!(u32at(&c.call(6, &other_close), 8), 0);
    let target = utf16("renamed.txt");
    let mut rename = vec![0u8; 32];
    p16(&mut rename, 0, 33);
    rename[2] = 1;
    rename[3] = 10;
    p16(&mut rename, 8, 96);
    p64(&mut rename, 16, id);
    p64(&mut rename, 24, id);
    let mut body = vec![0u8; 20];
    p32(&mut body, 16, target.len() as u32);
    body.extend(target);
    p32(&mut rename, 4, body.len() as u32);
    rename.extend(body);
    assert_eq!(u32at(&c.call(17, &rename), 8), 0);
    let target = utf16("final.txt");
    rename.truncate(32);
    rename[3] = 65;
    let mut body = vec![0u8; 20];
    p32(&mut body, 0, 2);
    p32(&mut body, 16, target.len() as u32);
    body.extend(target);
    p32(&mut rename, 4, body.len() as u32);
    rename.extend(body);
    assert_eq!(u32at(&c.call(17, &rename), 8), 0);
    p64(&mut read, 16, id);
    p64(&mut read, 24, id);
    assert_eq!(&c.call(8, &read)[80..], b"hello");
    let mut set = vec![0u8; 32];
    p16(&mut set, 0, 33);
    set[2] = 1;
    set[3] = 4;
    p16(&mut set, 8, 96);
    p64(&mut set, 16, id);
    p64(&mut set, 24, id);
    p32(&mut set, 4, 40);
    set.extend([0; 40]);
    assert_eq!(u32at(&c.call(17, &set), 8), 0);
    set.truncate(32);
    set[3] = 20;
    p32(&mut set, 4, 8);
    set.extend_from_slice(&5u64.to_le_bytes());
    assert_eq!(u32at(&c.call(17, &set), 8), 0);
    let mut close = vec![0; 24];
    p16(&mut close, 0, 24);
    p64(&mut close, 8, id);
    p64(&mut close, 16, id);
    assert_eq!(u32at(&c.call(6, &close), 8), 0);
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 1);
    p32(&mut create, 40, 1);
    let r = c.call(5, &create);
    assert_eq!(u32at(&r, 8), 0);
    let root = u64at(&r, 128);
    let mut query = vec![0; 32];
    p16(&mut query, 0, 33);
    query[2] = 12;
    p64(&mut query, 8, root);
    p64(&mut query, 16, root);
    p32(&mut query, 28, 4096);
    let r = c.call(14, &query);
    assert_eq!(u32at(&r, 8), 0);
    assert_eq!(&r[84..102], utf16("final.txt"));
    let mut compound_create = vec![0u8; 120];
    compound_create[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut compound_create, 4, 64);
    p16(&mut compound_create, 12, 5);
    p16(&mut compound_create, 14, 1);
    p32(&mut compound_create, 16, 8);
    p64(&mut compound_create, 24, c.id);
    c.id += 1;
    p32(&mut compound_create, 36, c.tree);
    p64(&mut compound_create, 40, c.session);
    p16(&mut compound_create, 64, 57);
    p32(&mut compound_create, 88, 0x001f01ff);
    p32(&mut compound_create, 96, 7);
    p32(&mut compound_create, 100, 3);
    p32(&mut compound_create, 104, 0x40);
    let name = utf16("chain.txt");
    p16(&mut compound_create, 108, 120);
    p16(&mut compound_create, 110, name.len() as u16);
    compound_create.extend_from_slice(&name);
    compound_create.resize((compound_create.len() + 7) & !7, 0);
    let first_len = compound_create.len();
    p32(&mut compound_create, 20, first_len as u32);
    signature(&mut compound_create, &c.key.unwrap());
    let mut compound_write = vec![0u8; 112];
    compound_write[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut compound_write, 4, 64);
    p16(&mut compound_write, 12, 9);
    p16(&mut compound_write, 14, 1);
    p32(&mut compound_write, 16, 12);
    p64(&mut compound_write, 24, c.id);
    c.id += 1;
    p32(&mut compound_write, 36, u32::MAX);
    p64(&mut compound_write, 40, u64::MAX);
    p16(&mut compound_write, 64, 49);
    p16(&mut compound_write, 66, 112);
    p32(&mut compound_write, 68, 4);
    p64(&mut compound_write, 80, u64::MAX);
    p64(&mut compound_write, 88, u64::MAX);
    compound_write.extend_from_slice(b"test");
    signature(&mut compound_write, &c.key.unwrap());
    compound_create.extend(compound_write);
    let n = compound_create.len();
    c.stream
        .write_all(&[0, (n >> 16) as u8, (n >> 8) as u8, n as u8])
        .unwrap();
    c.stream.write_all(&compound_create).unwrap();
    let mut frame = [0; 4];
    c.stream.read_exact(&mut frame).unwrap();
    let n = (frame[1] as usize) << 16 | (frame[2] as usize) << 8 | frame[3] as usize;
    let mut reply = vec![0; n];
    c.stream.read_exact(&mut reply).unwrap();
    let next = u32at(&reply, 20) as usize;
    assert_eq!(u32at(&reply, 8), 0);
    assert_eq!(u32at(&reply[next..], 8), 0);
    for segment in [&reply[..next], &reply[next..]] {
        let sig = segment[48..64].to_vec();
        let mut checked = segment.to_vec();
        signature(&mut checked, &c.key.unwrap());
        assert_eq!(sig, checked[48..64]);
    }
    let mut invalid = vec![0u8; 68];
    invalid[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut invalid, 4, 64);
    p16(&mut invalid, 12, 13);
    p16(&mut invalid, 14, 1);
    p32(&mut invalid, 16, 8);
    p64(&mut invalid, 24, c.id);
    p32(&mut invalid, 36, c.tree);
    p64(&mut invalid, 40, c.session);
    p16(&mut invalid, 64, 4);
    signature(&mut invalid, &c.key.unwrap());
    invalid[48] ^= 1;
    c.stream.write_all(&[0, 0, 0, invalid.len() as u8]).unwrap();
    c.stream.write_all(&invalid).unwrap();
    let mut h = [0; 4];
    assert_eq!(c.stream.read(&mut h).unwrap(), 0);
    assert!(host
        .listed_with_attributes
        .load(std::sync::atomic::Ordering::SeqCst));
    assert_eq!(fs::read(host.root.join("final.txt")).unwrap(), b"hello");
    assert_eq!(fs::read(host.root.join("chain.txt")).unwrap(), b"test");
    let mut idle = new_client();
    let mut negotiate = vec![0; 38];
    p16(&mut negotiate, 0, 36);
    p16(&mut negotiate, 2, 1);
    p16(&mut negotiate, 36, 0x0210);
    assert_eq!(u32at(&idle.call(0, &negotiate), 8), 0);
    let (done, recv) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = done.send(server.shutdown());
    });
    recv.recv_timeout(std::time::Duration::from_secs(5))
        .unwrap()
        .unwrap();
    drop(idle);
    drop(c);
}

#[test]
fn shared_open_and_delete_pending() {
    let host = Arc::new(TempHost::new());
    let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let connect = || {
        let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut client = Client {
            stream,
            session: 0,
            tree: 0,
            key: None,
            id: 0,
        };
        assert!(client.setup(&endpoint.secret));
        let path = utf16("\\\\localhost\\ovnfs");
        let mut tree = vec![0; 8];
        p16(&mut tree, 0, 9);
        p16(&mut tree, 4, 72);
        p16(&mut tree, 6, path.len() as u16);
        tree.extend(path);
        let reply = client.call(3, &tree);
        assert_eq!(u32at(&reply, 8), 0);
        client.tree = u32at(&reply, 36);
        client
    };
    let mut a = connect();
    let mut b = connect();
    let name = utf16("shared.txt");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 3);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    let first = a.call(5, &create);
    assert_eq!(u32at(&first, 8), 0);
    let first_id = u64at(&first, 128);
    let mut conflicting = create.clone();
    p32(&mut conflicting, 32, 0);
    p32(&mut conflicting, 36, 4);
    assert_eq!(u32at(&b.call(5, &conflicting), 8), 0xc0000043);
    let second = b.call(5, &create);
    assert_eq!(u32at(&second, 8), 0);
    let second_id = u64at(&second, 128);
    let mut lock = vec![0; 48];
    p16(&mut lock, 0, 48);
    p16(&mut lock, 2, 1);
    p64(&mut lock, 8, first_id);
    p64(&mut lock, 16, first_id);
    p64(&mut lock, 32, 10);
    p32(&mut lock, 40, 0x12);
    assert_eq!(u32at(&a.call(10, &lock), 8), 0);
    let mut waiting = lock.clone();
    p64(&mut waiting, 8, second_id);
    p64(&mut waiting, 16, second_id);
    p32(&mut waiting, 40, 2);
    let pending = b.call(10, &waiting);
    assert_eq!(u32at(&pending, 8), 0x103);
    let message = b.id - 1;
    let async_id = u64at(&pending, 32);
    cancel(&mut b, message, async_id ^ 1);
    b.stream
        .set_read_timeout(Some(std::time::Duration::from_millis(150)))
        .unwrap();
    let mut unexpected = [0u8; 1];
    assert!(
        matches!(&b.stream.read(&mut unexpected), Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut))
    );
    b.stream.set_read_timeout(None).unwrap();
    cancel(&mut b, message, async_id);
    assert_eq!(u32at(&receive_async(&mut b), 8), 0xc0000120);
    let pending = b.call(10, &waiting);
    assert_eq!(u32at(&pending, 8), 0x103);
    p32(&mut lock, 40, 4);
    assert_eq!(u32at(&a.call(10, &lock), 8), 0);
    assert_eq!(u32at(&receive_async(&mut b), 8), 0);
    p32(&mut waiting, 40, 4);
    assert_eq!(u32at(&b.call(10, &waiting), 8), 0);
    let mut root_open = vec![0; 56];
    p16(&mut root_open, 0, 57);
    p32(&mut root_open, 24, 0x001f01ff);
    p32(&mut root_open, 32, 7);
    p32(&mut root_open, 36, 1);
    p32(&mut root_open, 40, 1);
    let root = a.call(5, &root_open);
    assert_eq!(u32at(&root, 8), 0);
    let root_id = u64at(&root, 128);
    let mut notify = vec![0; 32];
    p16(&mut notify, 0, 32);
    p32(&mut notify, 4, 4096);
    p64(&mut notify, 8, root_id);
    p64(&mut notify, 16, root_id);
    p32(&mut notify, 24, 0x1f);
    let pending = a.call(15, &notify);
    assert_eq!(u32at(&pending, 8), 0x103);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 1);
    p64(&mut write, 16, second_id);
    p64(&mut write, 24, second_id);
    write.push(42);
    assert_eq!(u32at(&b.call(9, &write), 8), 0);
    assert_eq!(u32at(&receive_async(&mut a), 8), 0x10c);
    let pending = a.call(15, &notify);
    assert_eq!(u32at(&pending, 8), 0x103);
    let message = a.id - 1;
    cancel(&mut a, message, u64at(&pending, 32));
    assert_eq!(u32at(&receive_async(&mut a), 8), 0xc0000120);
    p32(&mut notify, 24, 1);
    let pending = a.call(15, &notify);
    assert_eq!(u32at(&pending, 8), 0x103);
    assert_eq!(u32at(&b.call(9, &write), 8), 0);
    a.stream
        .set_read_timeout(Some(std::time::Duration::from_millis(100)))
        .unwrap();
    let mut probe = [0; 1];
    assert!(matches!(
        a.stream.read(&mut probe).unwrap_err().kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    ));
    a.stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let message = a.id - 1;
    cancel(&mut a, message, u64at(&pending, 32));
    assert_eq!(u32at(&receive_async(&mut a), 8), 0xc0000120);
    let mut disposition_ex = vec![0; 32];
    p16(&mut disposition_ex, 0, 33);
    disposition_ex[2] = 1;
    disposition_ex[3] = 64;
    p32(&mut disposition_ex, 4, 4);
    p16(&mut disposition_ex, 8, 96);
    p64(&mut disposition_ex, 16, first_id);
    p64(&mut disposition_ex, 24, first_id);
    disposition_ex.extend_from_slice(&1u32.to_le_bytes());
    assert_eq!(u32at(&a.call(17, &disposition_ex), 8), 0);
    assert_eq!(u32at(&a.call(5, &create), 8), 0xc0000056);
    disposition_ex[32..36].fill(0);
    assert_eq!(u32at(&a.call(17, &disposition_ex), 8), 0);
    let mut disposition = vec![0; 32];
    p16(&mut disposition, 0, 33);
    disposition[2] = 1;
    disposition[3] = 13;
    p32(&mut disposition, 4, 1);
    p16(&mut disposition, 8, 96);
    p64(&mut disposition, 16, first_id);
    p64(&mut disposition, 24, first_id);
    disposition.push(1);
    assert_eq!(u32at(&a.call(17, &disposition), 8), 0);
    assert_eq!(u32at(&a.call(5, &create), 8), 0xc0000056);
    let mut close = vec![0; 24];
    p16(&mut close, 0, 24);
    p64(&mut close, 8, first_id);
    p64(&mut close, 16, first_id);
    assert_eq!(u32at(&a.call(6, &close), 8), 0);
    assert!(host.root.join("shared.txt").exists());
    p64(&mut close, 8, second_id);
    p64(&mut close, 16, second_id);
    assert_eq!(u32at(&b.call(6, &close), 8), 0);
    assert!(!host.root.join("shared.txt").exists());
    let held = b.call(5, &create);
    assert_eq!(u32at(&held, 8), 0);
    let held_id = u64at(&held, 128);
    let mut delete_on_close = create.clone();
    p32(&mut delete_on_close, 40, 0x1040);
    let delete = a.call(5, &delete_on_close);
    assert_eq!(u32at(&delete, 8), 0);
    let delete_id = u64at(&delete, 128);
    assert_eq!(u32at(&a.call(5, &create), 8), 0xc0000056);
    p64(&mut close, 8, delete_id);
    p64(&mut close, 16, delete_id);
    assert_eq!(u32at(&a.call(6, &close), 8), 0);
    assert!(host.root.join("shared.txt").exists());
    p64(&mut close, 8, held_id);
    p64(&mut close, 16, held_id);
    assert_eq!(u32at(&b.call(6, &close), 8), 0);
    assert!(!host.root.join("shared.txt").exists());
    let stale_name = utf16("stale.txt");
    let mut stale_create = create[..56].to_vec();
    p16(&mut stale_create, 46, stale_name.len() as u16);
    stale_create.extend(stale_name);
    let stale = a.call(5, &stale_create);
    assert_eq!(u32at(&stale, 8), 0);
    let stale_id = u64at(&stale, 128);
    let mut disposition = vec![0; 32];
    p16(&mut disposition, 0, 33);
    disposition[2] = 1;
    disposition[3] = 13;
    p32(&mut disposition, 4, 1);
    p16(&mut disposition, 8, 96);
    p64(&mut disposition, 16, stale_id);
    p64(&mut disposition, 24, stale_id);
    disposition.push(1);
    assert_eq!(u32at(&a.call(17, &disposition), 8), 0);
    let stale_node = host
        .entries
        .lock()
        .unwrap()
        .iter()
        .find(|(_, p)| **p == host.root.join("stale.txt"))
        .map(|(id, _)| *id)
        .unwrap();
    fs::rename(host.root.join("stale.txt"), host.root.join("old-stale.txt")).unwrap();
    *host.entries.lock().unwrap().get_mut(&stale_node).unwrap() = host.root.join("old-stale.txt");
    fs::write(host.root.join("stale.txt"), b"replacement").unwrap();
    p64(&mut close, 8, stale_id);
    p64(&mut close, 16, stale_id);
    assert_eq!(u32at(&a.call(6, &close), 8), 0);
    assert_eq!(
        fs::read(host.root.join("stale.txt")).unwrap(),
        b"replacement"
    );
    let replay_id = b.id;
    assert_eq!(u32at(&b.call(13, &[4, 0, 0, 0]), 8), 0);
    let mut replay = vec![0u8; 68];
    replay[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut replay, 4, 64);
    p16(&mut replay, 12, 13);
    p16(&mut replay, 14, 4);
    p32(&mut replay, 16, 8);
    p64(&mut replay, 24, replay_id);
    p32(&mut replay, 36, b.tree);
    p64(&mut replay, 40, b.session);
    p16(&mut replay, 64, 4);
    signature(&mut replay, &b.key.unwrap());
    b.stream.write_all(&[0, 0, 0, 68]).unwrap();
    b.stream.write_all(&replay).unwrap();
    let mut closed = [0];
    assert_eq!(b.stream.read(&mut closed).unwrap(), 0);
    server.shutdown().unwrap();
}

#[test]
fn explicit_loopback_bind_uses_requested_address() {
    let host = Arc::new(TempHost::new());
    let address = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
    let mut server = SmbServer::start(host, Bind::Address(address)).unwrap();
    let Bind::Address(actual) = server.endpoint().bind else {
        panic!("wrong bind kind");
    };
    assert_eq!(actual.ip(), address.ip());
    assert_ne!(actual.port(), 0);
    let _stream = TcpStream::connect(actual).unwrap();
    server.shutdown().unwrap();
}
#[test]
fn prebound_listener_requires_loopback_and_reports_its_address() {
    let host = Arc::new(TempHost::new());
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = listener.local_addr().unwrap();
    let mut server = SmbServer::start_with_listener(host.clone(), listener).unwrap();
    assert!(matches!(server.endpoint().bind, Bind::Address(actual) if actual == address));
    assert_eq!(server.endpoint().port, Some(address.port()));
    let _client = TcpStream::connect(address).unwrap();
    server.shutdown().unwrap();

    let listener = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
    let error = SmbServer::start_with_listener(host, listener)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

fn open_named(c: &mut Client, name: &str, disposition: u32) -> (u32, u64) {
    let name = utf16(name);
    let mut body = vec![0; 56];
    p16(&mut body, 0, 57);
    body[3] = 9;
    p32(&mut body, 24, 0x001f01ff);
    p32(&mut body, 32, 7);
    p32(&mut body, 36, disposition);
    p32(&mut body, 40, 0x40);
    p16(&mut body, 44, 120);
    p16(&mut body, 46, name.len() as u16);
    body.extend(name);
    let reply = c.call(5, &body);
    let status = u32at(&reply, 8);
    (status, if status == 0 { u64at(&reply, 128) } else { 0 })
}
fn close_named(c: &mut Client, id: u64) -> u32 {
    let mut close = vec![0; 24];
    p16(&mut close, 0, 24);
    p64(&mut close, 8, id);
    p64(&mut close, 16, id);
    u32at(&c.call(6, &close), 8)
}
fn rename_named(c: &mut Client, id: u64, target: &str) -> u32 {
    let target = utf16(target);
    let mut set = vec![0u8; 32];
    p16(&mut set, 0, 33);
    set[2] = 1;
    set[3] = 10;
    p16(&mut set, 8, 96);
    p64(&mut set, 16, id);
    p64(&mut set, 24, id);
    let mut body = vec![0u8; 20];
    p32(&mut body, 16, target.len() as u32);
    body.extend(target);
    p32(&mut set, 4, body.len() as u32);
    set.extend(body);
    u32at(&c.call(17, &set), 8)
}
fn delete_on_close_named(c: &mut Client, id: u64) -> u32 {
    let mut set = vec![0u8; 32];
    p16(&mut set, 0, 33);
    set[2] = 1;
    set[3] = 13;
    p32(&mut set, 4, 1);
    p16(&mut set, 8, 96);
    p64(&mut set, 16, id);
    p64(&mut set, 24, id);
    set.push(1);
    u32at(&c.call(17, &set), 8)
}

#[test]
fn rename_updates_every_open_handle_on_the_node() {
    let host = Arc::new(TempHost::new());
    let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let connect = || {
        let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut client = Client {
            stream,
            session: 0,
            tree: 0,
            key: None,
            id: 0,
        };
        assert!(client.setup(&endpoint.secret));
        let path = utf16("\\\\localhost\\ovnfs");
        let mut tree = vec![0; 8];
        p16(&mut tree, 0, 9);
        p16(&mut tree, 4, 72);
        p16(&mut tree, 6, path.len() as u16);
        tree.extend(path);
        let reply = client.call(3, &tree);
        assert_eq!(u32at(&reply, 8), 0);
        client.tree = u32at(&reply, 36);
        client
    };
    let mut a = connect();
    let mut b = connect();
    let (status, a_id) = open_named(&mut a, "old.txt", 5);
    assert_eq!(status, 0);
    let (status, b_id) = open_named(&mut b, "old.txt", 1);
    assert_eq!(status, 0);
    assert_eq!(rename_named(&mut b, b_id, "new.txt"), 0);
    // A still holds the node that is now new.txt. Its delete-on-close must follow the node, and
    // must not reach the unrelated file that now occupies the old name.
    assert_eq!(delete_on_close_named(&mut a, a_id), 0);
    fs::write(host.root.join("old.txt"), b"other").unwrap();
    assert_eq!(close_named(&mut a, a_id), 0);
    assert_eq!(close_named(&mut b, b_id), 0);
    assert!(!host.root.join("new.txt").exists());
    assert_eq!(fs::read(host.root.join("old.txt")).unwrap(), b"other");
    server.shutdown().unwrap();
}

#[test]
fn smb_security_rejects_large_unauthenticated_frame_before_body() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", server.endpoint().port.unwrap())).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_millis(500)))
        .unwrap();
    stream.write_all(&[0, 0x0f, 0xff, 0xff]).unwrap();
    let mut byte = [0];
    match stream.read(&mut byte) {
        Ok(0) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        result => panic!("unauthenticated oversized frame was not rejected: {result:?}"),
    }
}

#[test]
fn smb_security_rejects_replayed_signed_message() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut client = Client {
        stream,
        session: 0,
        tree: 0,
        key: None,
        id: 0,
    };
    assert!(client.setup(&endpoint.secret));
    let message = client.id;
    assert_eq!(u32at(&client.call(13, &[4, 0, 0, 0]), 8), 0);
    let mut packet = vec![0; 68];
    packet[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut packet, 4, 64);
    p16(&mut packet, 12, 13);
    p16(&mut packet, 14, 4);
    p32(&mut packet, 16, 8);
    p64(&mut packet, 24, message);
    p64(&mut packet, 40, client.session);
    p16(&mut packet, 64, 4);
    signature(&mut packet, &client.key.unwrap());
    client.stream.write_all(&[0, 0, 0, 68]).unwrap();
    client.stream.write_all(&packet).unwrap();
    let mut byte = [0];
    assert_eq!(client.stream.read(&mut byte).unwrap(), 0);
}

fn security_client(endpoint: &crate::overlay::Endpoint) -> Client {
    let stream = TcpStream::connect(("127.0.0.1", endpoint.port.unwrap())).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut client = Client {
        stream,
        session: 0,
        tree: 0,
        key: None,
        id: 0,
    };
    assert!(client.setup(&endpoint.secret));
    let path = utf16("\\\\localhost\\ovnfs");
    let mut tree = vec![0; 8];
    p16(&mut tree, 0, 9);
    p16(&mut tree, 4, 72);
    p16(&mut tree, 6, path.len() as u16);
    tree.extend(path);
    let reply = client.call(3, &tree);
    assert_eq!(u32at(&reply, 8), 0);
    client.tree = u32at(&reply, 36);
    client
}

fn security_root(client: &mut Client) -> u64 {
    let mut body = vec![0; 56];
    p16(&mut body, 0, 57);
    p32(&mut body, 24, 0x001f01ff);
    p32(&mut body, 32, 7);
    p32(&mut body, 36, 1);
    p32(&mut body, 40, 1);
    let reply = client.call(5, &body);
    assert_eq!(u32at(&reply, 8), 0);
    u64at(&reply, 128)
}

fn security_query(client: &mut Client, handle: u64, flags: u8, limit: u32) -> Vec<u8> {
    let mut body = vec![0; 32];
    p16(&mut body, 0, 33);
    body[2] = 12;
    body[3] = flags;
    p64(&mut body, 8, handle);
    p64(&mut body, 16, handle);
    p32(&mut body, 28, limit);
    client.call(14, &body)
}

fn security_query_pattern(
    client: &mut Client,
    handle: u64,
    pattern: &str,
    flags: u8,
    limit: u32,
) -> Vec<u8> {
    let name = utf16(pattern);
    let mut body = vec![0; 32];
    p16(&mut body, 0, 33);
    body[2] = 12;
    body[3] = flags;
    p64(&mut body, 8, handle);
    p64(&mut body, 16, handle);
    p16(&mut body, 24, 96);
    p16(&mut body, 26, name.len() as u16);
    p32(&mut body, 28, limit);
    body.extend(name);
    client.call(14, &body)
}

fn read_frame(client: &mut Client) -> Vec<u8> {
    let mut header = [0u8; 4];
    client.stream.read_exact(&mut header).unwrap();
    let len = (header[1] as usize) << 16 | (header[2] as usize) << 8 | header[3] as usize;
    let mut packet = vec![0; len];
    client.stream.read_exact(&mut packet).unwrap();
    packet
}

fn echo_with_id(client: &mut Client, id: u64) {
    let mut packet = vec![0u8; 68];
    packet[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut packet, 4, 64);
    p16(&mut packet, 12, 13);
    p16(&mut packet, 14, 4);
    p32(&mut packet, 16, 8);
    p64(&mut packet, 24, id);
    p64(&mut packet, 40, client.session);
    p16(&mut packet, 64, 4);
    signature(&mut packet, &client.key.unwrap());
    client.stream.write_all(&[0, 0, 0, 68]).unwrap();
    client.stream.write_all(&packet).unwrap();
}

fn security_entry_count(reply: &[u8]) -> usize {
    assert_eq!(u32at(reply, 8), 0);
    let mut pos = 72;
    let mut count = 0;
    loop {
        count += 1;
        let next = u32at(reply, pos) as usize;
        if next == 0 {
            return count;
        }
        pos += next;
    }
}

#[test]
fn smb_limits_compound_before_any_read() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("large.bin"), vec![1; 65536]).unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, handle) = open_named(&mut client, "large.bin", 1);
    assert_eq!(status, 0);
    for _ in 0..40 {
        assert_eq!(u32at(&client.call(13, &[4, 0, 0, 0]), 8), 0);
    }
    let mut compound = Vec::new();
    for i in 0..64 {
        let mut read = vec![0; 112];
        read[..4].copy_from_slice(b"\xfeSMB");
        p16(&mut read, 4, 64);
        p16(&mut read, 12, 8);
        p16(&mut read, 14, 1);
        p32(&mut read, 16, 8);
        if i != 63 {
            p32(&mut read, 20, 112);
        }
        p64(&mut read, 24, client.id);
        client.id += 1;
        p32(&mut read, 36, client.tree);
        p64(&mut read, 40, client.session);
        p16(&mut read, 64, 49);
        p32(&mut read, 68, 65536);
        p64(&mut read, 80, handle);
        p64(&mut read, 88, handle);
        signature(&mut read, &client.key.unwrap());
        compound.extend(read);
    }
    let n = compound.len();
    client
        .stream
        .write_all(&[0, (n >> 16) as u8, (n >> 8) as u8, n as u8])
        .unwrap();
    client.stream.write_all(&compound).unwrap();
    let mut byte = [0];
    assert_eq!(client.stream.read(&mut byte).unwrap(), 0);
    assert_eq!(host.read_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn smb_pages_directory_and_reuses_snapshot_on_restart() {
    let host = Arc::new(TempHost::new());
    for i in 0..140 {
        fs::write(host.root.join(format!("item-{i:03}")), b"").unwrap();
    }
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let root = security_root(&mut client);
    let first = security_query(&mut client, root, 0, 65536);
    assert_eq!(security_entry_count(&first), 128);
    let second = security_query(&mut client, root, 0, 65536);
    assert_eq!(security_entry_count(&second), 12);
    let restarted = security_query(&mut client, root, 1, 65536);
    assert_eq!(security_entry_count(&restarted), 128);
    assert_eq!(host.list_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    let tiny = security_query(&mut client, root, 1, 16);
    assert!(tiny.len() <= 72 + 16 || u32at(&tiny, 8) == 0xc0000023);
}

#[test]
fn smb_limits_cached_snapshots_and_releases_on_close() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("entry"), b"").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let mut handles = Vec::new();
    for _ in 0..16 {
        let root = security_root(&mut client);
        assert_eq!(u32at(&security_query(&mut client, root, 0, 1024), 8), 0);
        handles.push(root);
    }
    let extra = security_root(&mut client);
    assert_eq!(
        u32at(&security_query(&mut client, extra, 0, 1024), 8),
        0xc000009a
    );
    assert_eq!(close_named(&mut client, handles[0]), 0);
    assert_eq!(u32at(&security_query(&mut client, extra, 0, 1024), 8), 0);
}

#[test]
fn smb_limits_pending_workers_across_connections() {
    let host = Arc::new(TempHost::new());
    let mut server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let mut clients = Vec::new();
    for _ in 0..9 {
        let mut client = security_client(&endpoint);
        let root = security_root(&mut client);
        let mut notify = vec![0; 32];
        p16(&mut notify, 0, 32);
        p32(&mut notify, 4, 1024);
        p64(&mut notify, 8, root);
        p64(&mut notify, 16, root);
        p32(&mut notify, 24, 1);
        for i in 0..8 {
            let status = u32at(&client.call(15, &notify), 8);
            if clients.len() == 8 {
                assert_eq!(status, 0xc000009a);
                break;
            }
            assert_eq!(status, 0x103, "client {}, request {i}", clients.len());
        }
        clients.push(client);
    }
    drop(clients);
    server.shutdown().unwrap();
}

#[test]
fn smb_reuses_snapshot_when_search_restarts() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("entry"), b"").unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let root = security_root(&mut client);
    assert_eq!(u32at(&security_query(&mut client, root, 0, 1024), 8), 0);
    assert_eq!(u32at(&security_query(&mut client, root, 1, 1024), 8), 0);
    assert_eq!(host.list_calls.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn smb_security_caps_unauthenticated_connections() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let port = server.endpoint().port.unwrap();
    let idle: Vec<TcpStream> = (0..8)
        .map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap())
        .collect();
    let mut refused = TcpStream::connect(("127.0.0.1", port)).unwrap();
    refused
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut byte = [0];
    assert_eq!(refused.read(&mut byte).unwrap(), 0);
    drop(idle);
}

#[test]
fn smb_security_bounds_idle_preauth_by_absolute_handshake_deadline() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let stream = TcpStream::connect(("127.0.0.1", server.endpoint().port.unwrap())).unwrap();
    let mut client = Client {
        stream,
        session: 0,
        tree: 0,
        key: None,
        id: 0,
    };
    std::thread::sleep(std::time::Duration::from_millis(9_500));
    let mut negotiate = vec![0u8; 38];
    p16(&mut negotiate, 0, 36);
    p16(&mut negotiate, 2, 1);
    p16(&mut negotiate, 36, 0x0210);
    assert_eq!(u32at(&client.call(0, &negotiate), 8), 0);
    client
        .stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let mut byte = [0];
    assert_eq!(client.stream.read(&mut byte).unwrap(), 0);
}

#[test]
fn smb_security_rejects_in_window_replay() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let mut client = security_client(&endpoint);
    let first = client.id + 1;
    let second = client.id;
    echo_with_id(&mut client, first);
    assert_eq!(u32at(&read_frame(&mut client), 8), 0);
    echo_with_id(&mut client, second);
    assert_eq!(u32at(&read_frame(&mut client), 8), 0);
    echo_with_id(&mut client, first);
    let mut byte = [0];
    assert_eq!(client.stream.read(&mut byte).unwrap(), 0);
}

#[test]
fn smb_directory_wildcard_budget_in_process() {
    use super::files::{Files, ListingBudget};
    use super::locks::Locks;

    let host = Arc::new(TempHost::new());
    for name in ["a.txt", "b.txt", "c.txt"] {
        fs::write(host.root.join(name), b"").unwrap();
    }
    let open = |limit| {
        let mut files = Files::new_with_wildcard_work_limit(
            Arc::new(Locks::new()),
            host.clone(),
            Arc::new(Mutex::new(ListingBudget::default())),
            limit,
        );
        let mut raw = vec![0; 64 + 56];
        let body = &mut raw[64..];
        p16(body, 0, 57);
        p32(body, 24, 0x001f01ff);
        p32(body, 32, 7);
        p32(body, 36, 1);
        p32(body, 40, 1);
        let (status, reply) = files.dispatch(5, &raw, 0, host.as_ref()).unwrap();
        assert_eq!(status, 0);
        let handle = u64at(&reply, 64);
        (files, handle)
    };
    let query = |files: &mut Files, handle, pattern: Option<&str>| {
        let mut raw = vec![0; 64 + 32];
        let body = &mut raw[64..];
        p16(body, 0, 33);
        body[2] = 12;
        p64(body, 8, handle);
        p64(body, 16, handle);
        p32(body, 28, 65536);
        if let Some(pattern) = pattern {
            let name = utf16(pattern);
            p16(body, 24, 96);
            p16(body, 26, name.len() as u16);
            raw.extend(name);
        }
        files.dispatch(14, &raw, 0, host.as_ref())
    };
    let entries = |reply: &[u8]| {
        let mut names = Vec::new();
        let mut pos = 8;
        loop {
            let next = u32at(reply, pos) as usize;
            let len = u32at(reply, pos + 8) as usize;
            let name = reply[pos + 12..pos + 12 + len]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|bytes| u16::from_le_bytes(*bytes))
                .collect::<Vec<_>>();
            names.push(String::from_utf16(&name).unwrap());
            if next == 0 {
                return names;
            }
            pos += next;
        }
    };

    // Each five-byte pattern costs 25 units per five-byte name.
    let (mut exact, handle) = open(75);
    let (status, reply) = query(&mut exact, handle, Some("*.txt")).unwrap();
    assert_eq!(status, 0);
    let mut names = entries(&reply);
    names.sort();
    assert_eq!(names, ["a.txt", "b.txt", "c.txt"]);
    assert_eq!(query(&mut exact, handle, None), Err(0x80000006));

    let (mut limited, handle) = open(50);
    let (status, first) = query(&mut limited, handle, Some("*.txt")).unwrap();
    assert_eq!(status, 0);
    let mut names = entries(&first);
    assert_eq!(names.len(), 2);
    let (status, second) = query(&mut limited, handle, None).unwrap();
    assert_eq!(status, 0);
    names.extend(entries(&second));
    names.sort();
    assert_eq!(names, ["a.txt", "b.txt", "c.txt"]);
    assert_eq!(query(&mut limited, handle, None), Err(0x80000006));

    let (mut unmatched, handle) = open(50);
    assert_eq!(
        query(&mut unmatched, handle, Some("*.log")),
        Err(0xc000009a)
    );
    assert_eq!(query(&mut unmatched, handle, None), Err(0x80000006));

    let (mut below_entry, handle) = open(24);
    assert_eq!(
        query(&mut below_entry, handle, Some("*.txt")),
        Err(0xc000009a)
    );
}

#[test]
fn smb_serves_selective_wildcard_beyond_scan_window() {
    let host = Arc::new(TempHost::new());
    for i in 0..1100 {
        fs::write(host.root.join(format!("plain-{i:04}")), b"").unwrap();
    }
    fs::write(host.root.join("match.txt"), b"").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let root = security_root(&mut client);
    let reply = security_query_pattern(&mut client, root, "*.txt", 0, 65536);
    assert_eq!(security_entry_count(&reply), 1);
}

#[test]
fn query_info_requires_read_attributes_for_metadata_classes() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("metadata.txt"), b"data").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let open = |client: &mut Client, access| {
        let name = utf16("metadata.txt");
        let mut body = vec![0; 56];
        p16(&mut body, 0, 57);
        p32(&mut body, 24, access);
        p32(&mut body, 32, 7);
        p32(&mut body, 36, 1);
        p32(&mut body, 40, 0x40);
        p16(&mut body, 44, 120);
        p16(&mut body, 46, name.len() as u16);
        body.extend(name);
        let reply = client.call(5, &body);
        assert_eq!(u32at(&reply, 8), 0);
        u64at(&reply, 128)
    };
    let denied = open(&mut client, 1);
    let allowed = open(&mut client, 0x80);
    for class in [4, 18, 34, 35] {
        let mut query = vec![0; 40];
        p16(&mut query, 0, 41);
        query[2] = 1;
        query[3] = class;
        p32(&mut query, 4, 1024);
        p64(&mut query, 24, denied);
        p64(&mut query, 32, denied);
        assert_eq!(
            u32at(&client.call(16, &query), 8),
            0xc0000022,
            "class {class} without FILE_READ_ATTRIBUTES"
        );
        p64(&mut query, 24, allowed);
        p64(&mut query, 32, allowed);
        assert_eq!(u32at(&client.call(16, &query), 8), 0, "class {class}");
    }
}

#[test]
fn aggregate_receive_budget_rejects_excess_and_releases_on_disconnect() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let endpoint = server.endpoint().clone();
    let mut clients: Vec<_> = (0..17).map(|_| security_client(&endpoint)).collect();
    for client in clients.iter_mut().take(16) {
        client.stream.write_all(&[0, 0x10, 0, 0, 0xfe]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let rejected = &mut clients[16];
    rejected.stream.write_all(&[0, 0x10, 0, 0, 0xfe]).unwrap();
    let mut byte = [0];
    let result = rejected.stream.read(&mut byte);
    assert!(
        matches!(result, Ok(0))
            || matches!(&result, Err(error) if error.kind() == io::ErrorKind::ConnectionReset),
        "frame over the aggregate receive budget was accepted: {result:?}"
    );
    drop(clients.remove(0));
    std::thread::sleep(std::time::Duration::from_millis(150));
    let mut resumed = security_client(&endpoint);
    assert_eq!(u32at(&resumed.call(13, &[4, 0, 0, 0]), 8), 0);
}

#[test]
fn notify_completes_when_its_handle_or_tree_closes() {
    for disconnect_tree in [false, true] {
        let host = Arc::new(TempHost::new());
        let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
        let mut client = security_client(server.endpoint());
        let handle = security_root(&mut client);
        let mut notify = vec![0; 32];
        p16(&mut notify, 0, 32);
        p32(&mut notify, 4, 1024);
        p64(&mut notify, 8, handle);
        p64(&mut notify, 16, handle);
        p32(&mut notify, 24, 1);
        assert_eq!(u32at(&client.call(15, &notify), 8), 0x103);

        let command = if disconnect_tree { 4 } else { 6 };
        let mut body = if disconnect_tree {
            vec![4, 0, 0, 0]
        } else {
            let mut close = vec![0; 24];
            p16(&mut close, 0, 24);
            p64(&mut close, 8, handle);
            p64(&mut close, 16, handle);
            close
        };
        let mut packet = vec![0; 64];
        packet[..4].copy_from_slice(b"\xfeSMB");
        p16(&mut packet, 4, 64);
        p16(&mut packet, 12, command);
        p16(&mut packet, 14, 4);
        p32(&mut packet, 16, 8);
        p64(&mut packet, 24, client.id);
        p32(&mut packet, 36, client.tree);
        p64(&mut packet, 40, client.session);
        packet.append(&mut body);
        signature(&mut packet, &client.key.unwrap());
        let n = packet.len();
        client
            .stream
            .write_all(&[0, (n >> 16) as u8, (n >> 8) as u8, n as u8])
            .unwrap();
        client.stream.write_all(&packet).unwrap();
        let mut statuses = HashMap::new();
        for _ in 0..2 {
            let reply = read_frame(&mut client);
            let command = u16::from_le_bytes(reply[12..14].try_into().unwrap());
            statuses.insert(command, u32at(&reply, 8));
        }
        assert_eq!(statuses.get(&command), Some(&0));
        assert_eq!(statuses.get(&15), Some(&0x10b));
    }
}

#[test]
fn per_tree_open_limit_rejects_before_creation_and_releases_on_close() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let handles: Vec<_> = (0..1024).map(|_| security_root(&mut client)).collect();
    let name = utf16("after-limit.txt");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 3);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    assert_eq!(u32at(&client.call(5, &create), 8), 0xc000009a);
    assert!(!host.root.join("after-limit.txt").exists());
    assert_eq!(close_named(&mut client, handles[0]), 0);
    assert_eq!(u32at(&client.call(5, &create), 8), 0);
    assert!(host.root.join("after-limit.txt").exists());
}

fn hard_link_host() -> Arc<TempHost> {
    let host = Arc::new(TempHost::new());
    let first = host.root.join("first.txt");
    let second = host.root.join("second.txt");
    fs::write(&first, b"shared").unwrap();
    fs::hard_link(&first, &second).unwrap();
    let node = host.intern(first.clone());
    host.aliases
        .lock()
        .unwrap()
        .extend([(first, node), (second, node)]);
    host
}

#[test]
fn pending_delete_and_rename_follow_the_selected_hard_link() {
    let host = hard_link_host();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut first = security_client(server.endpoint());
    let mut second = security_client(server.endpoint());
    let (status, first_id) = open_named(&mut first, "first.txt", 1);
    assert_eq!(status, 0);
    let (status, second_id) = open_named(&mut second, "second.txt", 1);
    assert_eq!(status, 0);
    assert_eq!(delete_on_close_named(&mut first, first_id), 0);
    let (status, extra_id) = open_named(&mut second, "second.txt", 1);
    assert_eq!(status, 0, "another hard link must remain openable");
    assert_eq!(rename_named(&mut second, second_id, "renamed.txt"), 0);
    assert_eq!(close_named(&mut first, first_id), 0);
    assert_eq!(close_named(&mut second, second_id), 0);
    assert_eq!(close_named(&mut second, extra_id), 0);
    assert!(!host.root.join("first.txt").exists());
    assert_eq!(fs::read(host.root.join("renamed.txt")).unwrap(), b"shared");
}

#[test]
fn independent_hard_link_delete_intents_are_preserved() {
    let host = hard_link_host();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut first = security_client(server.endpoint());
    let mut second = security_client(server.endpoint());
    let (status, first_id) = open_named(&mut first, "first.txt", 1);
    assert_eq!(status, 0);
    let (status, second_id) = open_named(&mut second, "second.txt", 1);
    assert_eq!(status, 0);
    assert_eq!(delete_on_close_named(&mut first, first_id), 0);
    assert_eq!(delete_on_close_named(&mut second, second_id), 0);
    assert_eq!(close_named(&mut first, first_id), 0);
    assert_eq!(close_named(&mut second, second_id), 0);
    assert!(!host.root.join("first.txt").exists());
    assert!(!host.root.join("second.txt").exists());
}

#[test]
fn clearing_one_disposition_preserves_other_open_delete_intents() {
    for use_delete_on_close in [false, true] {
        let host = Arc::new(TempHost::new());
        fs::write(host.root.join("shared.txt"), b"data").unwrap();
        let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let mut first = security_client(server.endpoint());
        let mut second = security_client(server.endpoint());
        let (status, first_id) = open_named(&mut first, "shared.txt", 1);
        assert_eq!(status, 0);
        let second_id = if use_delete_on_close {
            let name = utf16("shared.txt");
            let mut create = vec![0; 56];
            p16(&mut create, 0, 57);
            p32(&mut create, 24, 0x001f01ff);
            p32(&mut create, 32, 7);
            p32(&mut create, 36, 1);
            p32(&mut create, 40, 0x1040);
            p16(&mut create, 44, 120);
            p16(&mut create, 46, name.len() as u16);
            create.extend(name);
            let reply = second.call(5, &create);
            assert_eq!(u32at(&reply, 8), 0);
            u64at(&reply, 128)
        } else {
            let (status, id) = open_named(&mut second, "shared.txt", 1);
            assert_eq!(status, 0);
            assert_eq!(delete_on_close_named(&mut second, id), 0);
            id
        };
        let mut clear = vec![0; 32];
        p16(&mut clear, 0, 33);
        clear[2] = 1;
        clear[3] = 13;
        p32(&mut clear, 4, 1);
        p16(&mut clear, 8, 96);
        p64(&mut clear, 16, first_id);
        p64(&mut clear, 24, first_id);
        clear.push(0);
        assert_eq!(u32at(&first.call(17, &clear), 8), 0);
        assert_eq!(close_named(&mut second, second_id), 0);
        assert_eq!(close_named(&mut first, first_id), 0);
        assert!(!host.root.join("shared.txt").exists());
    }
}

#[test]
fn mixed_file_id_halves_cannot_close_an_open_handle() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("id.txt"), b"data").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, handle) = open_named(&mut client, "id.txt", 1);
    assert_eq!(status, 0);
    let mut close = vec![0; 24];
    p16(&mut close, 0, 24);
    p64(&mut close, 8, handle);
    p64(&mut close, 16, handle ^ 1);
    assert_eq!(u32at(&client.call(6, &close), 8), 0xc0000008);
    assert_eq!(close_named(&mut client, handle), 0);
}

#[test]
fn owner_cannot_write_through_its_own_shared_range_lock() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("locked.txt"), b"old").unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, handle) = open_named(&mut client, "locked.txt", 1);
    assert_eq!(status, 0);
    let mut lock = vec![0; 48];
    p16(&mut lock, 0, 48);
    p16(&mut lock, 2, 1);
    p64(&mut lock, 8, handle);
    p64(&mut lock, 16, handle);
    p64(&mut lock, 32, 1);
    p32(&mut lock, 40, 0x11);
    assert_eq!(u32at(&client.call(10, &lock), 8), 0);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 1);
    p64(&mut write, 16, handle);
    p64(&mut write, 24, handle);
    write.push(b'X');
    assert_eq!(u32at(&client.call(9, &write), 8), 0xc0000054);
    assert_eq!(fs::read(host.root.join("locked.txt")).unwrap(), b"old");
    p32(&mut lock, 40, 4);
    assert_eq!(u32at(&client.call(10, &lock), 8), 0);
    assert_eq!(u32at(&client.call(9, &write), 8), 0);
}

#[test]
fn rename_replacement_respects_destination_deny_delete() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("source.txt"), b"source").unwrap();
    fs::write(host.root.join("destination.txt"), b"destination").unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut source = security_client(server.endpoint());
    let mut protected = security_client(server.endpoint());
    let name = utf16("destination.txt");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 1);
    p32(&mut create, 32, 3);
    p32(&mut create, 36, 1);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend_from_slice(&name);
    let reply = protected.call(5, &create);
    assert_eq!(u32at(&reply, 8), 0);
    let destination_id = u64at(&reply, 128);
    let (status, source_id) = open_named(&mut source, "source.txt", 1);
    assert_eq!(status, 0);
    let mut set = vec![0; 32];
    p16(&mut set, 0, 33);
    set[2] = 1;
    set[3] = 10;
    p16(&mut set, 8, 96);
    p64(&mut set, 16, source_id);
    p64(&mut set, 24, source_id);
    let mut body = vec![0; 20];
    body[0] = 1;
    p32(&mut body, 16, name.len() as u32);
    body.extend(name);
    p32(&mut set, 4, body.len() as u32);
    set.extend(body);
    assert_eq!(u32at(&source.call(17, &set), 8), 0xc0000043);
    assert_eq!(
        fs::read(host.root.join("destination.txt")).unwrap(),
        b"destination"
    );
    assert_eq!(close_named(&mut protected, destination_id), 0);
    assert_eq!(u32at(&source.call(17, &set), 8), 0);
    assert_eq!(
        fs::read(host.root.join("destination.txt")).unwrap(),
        b"source"
    );
}

#[cfg(unix)]
#[test]
fn absolute_symlink_cannot_switch_exports() {
    let host = Arc::new(TempHost::new());
    fs::write(host.second.join("outside.txt"), b"outside").unwrap();
    std::os::unix::fs::symlink(host.second.join("outside.txt"), host.root.join("cross")).unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, _) = open_named(&mut client, "cross", 1);
    assert_eq!(status, 0xc000003a);
    assert_eq!(
        fs::read(host.second.join("outside.txt")).unwrap(),
        b"outside"
    );
}

#[test]
fn directory_query_honors_exact_output_buffer_length() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("x"), b"").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let root = security_root(&mut client);
    let exact = security_query(&mut client, root, 0, 14);
    assert_eq!(u32at(&exact, 8), 0);
    assert_eq!(u32at(&exact, 68), 14);
    assert_eq!(exact.len(), 72 + 14);
    let small = security_query(&mut client, root, 1, 13);
    assert_eq!(u32at(&small, 8), 0xc0000023);
}

#[test]
fn global_open_limit_rejects_before_creating_file() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut clients: Vec<_> = (0..5).map(|_| security_client(server.endpoint())).collect();
    let mut slowest = std::time::Duration::ZERO;
    for (client_index, client) in clients.iter_mut().take(4).enumerate() {
        for open_index in 0..1024 {
            let started = std::time::Instant::now();
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| security_root(client)));
            slowest = slowest.max(started.elapsed());
            if let Err(error) = result {
                eprintln!(
                    "open-limit setup failed: client={client_index} root_open={open_index} slowest={slowest:?}"
                );
                std::panic::resume_unwind(error);
            }
        }
    }
    eprintln!("open-limit setup complete: 4096 root opens, slowest={slowest:?}");
    let name = utf16("must-not-exist");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 3);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    assert_eq!(u32at(&clients[4].call(5, &create), 8), 0xc000009a);
    assert!(!host.root.join("must-not-exist").exists());
}

#[test]
fn rename_waits_for_namespace_before_using_open_location() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut first = security_client(server.endpoint());
    let mut second = security_client(server.endpoint());
    let (status, first_id) = open_named(&mut first, "before.txt", 3);
    assert_eq!(status, 0);
    let (status, second_id) = open_named(&mut second, "before.txt", 1);
    assert_eq!(status, 0);
    let (entered, blocked) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    *host.root_block.lock().unwrap() = Some((entered, resume));
    let (first_done, first_result) = std::sync::mpsc::channel();
    let first_worker = std::thread::spawn(move || {
        let _ = first_done.send(rename_named(&mut first, first_id, "middle.txt"));
    });
    blocked
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let (second_done, second_result) = std::sync::mpsc::channel();
    let second_worker = std::thread::spawn(move || {
        let _ = second_done.send(rename_named(&mut second, second_id, "after.txt"));
    });
    std::thread::sleep(std::time::Duration::from_millis(200));
    release.send(()).unwrap();
    assert_eq!(
        first_result
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap(),
        0
    );
    assert_eq!(
        second_result
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap(),
        0
    );
    first_worker.join().unwrap();
    second_worker.join().unwrap();
    assert!(host.root.join("after.txt").exists());
    assert!(!host.root.join("middle.txt").exists());
}

#[test]
fn conflicting_lock_waits_for_inflight_write() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("concurrent.txt"), b"old").unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut writer = security_client(server.endpoint());
    let mut locker = security_client(server.endpoint());
    let (status, writer_id) = open_named(&mut writer, "concurrent.txt", 1);
    assert_eq!(status, 0);
    let (status, locker_id) = open_named(&mut locker, "concurrent.txt", 1);
    assert_eq!(status, 0);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 1);
    p64(&mut write, 16, writer_id);
    p64(&mut write, 24, writer_id);
    write.push(b'X');
    let (entered, blocked) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    *host.write_block.lock().unwrap() = Some((entered, resume));
    let writer_thread = std::thread::spawn(move || u32at(&writer.call(9, &write), 8));
    blocked
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let mut lock = vec![0; 48];
    p16(&mut lock, 0, 48);
    p16(&mut lock, 2, 1);
    p64(&mut lock, 8, locker_id);
    p64(&mut lock, 16, locker_id);
    p64(&mut lock, 32, 1);
    p32(&mut lock, 40, 0x12);
    let (finished, done) = std::sync::mpsc::channel();
    let lock_thread = std::thread::spawn(move || {
        let _ = finished.send(u32at(&locker.call(10, &lock), 8));
    });
    let early = done.recv_timeout(std::time::Duration::from_millis(250));
    release.send(()).unwrap();
    assert_eq!(writer_thread.join().unwrap(), 0);
    let result = if early.is_err() {
        done.recv_timeout(std::time::Duration::from_secs(2))
    } else {
        early
    };
    lock_thread.join().unwrap();
    assert_eq!(result.unwrap(), 0);
    assert!(early.is_err(), "lock was granted while write was in flight");
}

#[test]
fn concurrent_appenders_do_not_overwrite_successful_writes() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("append.txt"), b"base").unwrap();
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut first = security_client(server.endpoint());
    let mut second = security_client(server.endpoint());
    let (status, first_id) = open_named(&mut first, "append.txt", 1);
    assert_eq!(status, 0);
    let (status, second_id) = open_named(&mut second, "append.txt", 1);
    assert_eq!(status, 0);
    let write_body = |handle, byte| {
        let mut body = vec![0; 48];
        p16(&mut body, 0, 49);
        p16(&mut body, 2, 112);
        p32(&mut body, 4, 1);
        p64(&mut body, 8, u64::MAX);
        p64(&mut body, 16, handle);
        p64(&mut body, 24, handle);
        body.push(byte);
        body
    };
    let (entered, blocked) = std::sync::mpsc::channel();
    let (release, resume) = std::sync::mpsc::channel();
    *host.write_block.lock().unwrap() = Some((entered, resume));
    let first_thread =
        std::thread::spawn(move || u32at(&first.call(9, &write_body(first_id, b'A')), 8));
    blocked
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap();
    let (sent, done) = std::sync::mpsc::channel();
    let second_thread = std::thread::spawn(move || {
        let _ = sent.send(u32at(&second.call(9, &write_body(second_id, b'B')), 8));
    });
    let early = done.recv_timeout(std::time::Duration::from_millis(250));
    release.send(()).unwrap();
    assert_eq!(first_thread.join().unwrap(), 0);
    let second_result = early.or_else(|_| done.recv_timeout(std::time::Duration::from_secs(2)));
    second_thread.join().unwrap();
    assert_eq!(second_result.unwrap(), 0);
    let contents = fs::read(host.root.join("append.txt")).unwrap();
    assert!(
        contents == b"baseAB" || contents == b"baseBA",
        "{contents:?}"
    );
}

#[cfg(unix)]
#[test]
fn reparse_open_refuses_read_write_and_truncate() {
    let host = Arc::new(TempHost::new());
    let target = host.second.join("target.txt");
    fs::write(&target, b"outside").unwrap();
    std::os::unix::fs::symlink(&target, host.root.join("reparse")).unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let name = utf16("reparse");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 1);
    p32(&mut create, 40, 0x00200040);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    let reply = client.call(5, &create);
    assert_eq!(u32at(&reply, 8), 0);
    let id = u64at(&reply, 128);
    let mut read = vec![0; 48];
    p16(&mut read, 0, 49);
    p32(&mut read, 4, 1);
    p64(&mut read, 16, id);
    p64(&mut read, 24, id);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 1);
    p64(&mut write, 16, id);
    p64(&mut write, 24, id);
    write.push(b'X');
    let mut truncate = vec![0; 32];
    p16(&mut truncate, 0, 33);
    truncate[2] = 1;
    truncate[3] = 20;
    p32(&mut truncate, 4, 8);
    p16(&mut truncate, 8, 96);
    p64(&mut truncate, 16, id);
    p64(&mut truncate, 24, id);
    truncate.extend_from_slice(&0u64.to_le_bytes());
    let statuses = [
        u32at(&client.call(8, &read), 8),
        u32at(&client.call(9, &write), 8),
        u32at(&client.call(17, &truncate), 8),
    ];
    assert_eq!(statuses, [0xc0000010; 3]);
    assert_eq!(fs::read(target).unwrap(), b"outside");
}

#[test]
fn disconnect_and_shutdown_preserve_replaced_delete_target() {
    for disconnect in [true, false] {
        let host = Arc::new(TempHost::new());
        let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let mut client = security_client(server.endpoint());
        let (status, handle) = open_named(&mut client, "stale.txt", 3);
        assert_eq!(status, 0);
        assert_eq!(delete_on_close_named(&mut client, handle), 0);
        let old_path = host.root.join("stale.txt");
        let moved_path = host.root.join("original.txt");
        let node = host
            .entries
            .lock()
            .unwrap()
            .iter()
            .find_map(|(node, path)| (*path == old_path).then_some(*node))
            .unwrap();
        fs::rename(&old_path, &moved_path).unwrap();
        *host.entries.lock().unwrap().get_mut(&node).unwrap() = moved_path;
        fs::write(&old_path, b"replacement").unwrap();
        if disconnect {
            let (seen, observed) = std::sync::mpsc::channel();
            *host.lookup_probe.lock().unwrap() = Some((old_path.clone(), seen));
            drop(client);
            observed
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            server.shutdown().unwrap();
        } else {
            server.shutdown().unwrap();
            drop(client);
        }
        assert_eq!(fs::read(old_path).unwrap(), b"replacement");
    }
}

#[test]
fn synchronous_cancel_only_cancels_matching_message() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let root = security_root(&mut client);
    let mut notify = vec![0; 32];
    p16(&mut notify, 0, 32);
    p32(&mut notify, 4, 1024);
    p64(&mut notify, 8, root);
    p64(&mut notify, 16, root);
    p32(&mut notify, 24, 1);
    assert_eq!(u32at(&client.call(15, &notify), 8), 0x103);
    let first_message = client.id - 1;
    let second = client.call(15, &notify);
    assert_eq!(u32at(&second, 8), 0x103);
    let second_message = client.id - 1;
    let send_sync = |client: &mut Client, message| {
        let mut packet = vec![0; 68];
        packet[..4].copy_from_slice(b"\xfeSMB");
        p16(&mut packet, 4, 64);
        p16(&mut packet, 12, 12);
        p32(&mut packet, 16, 8);
        p64(&mut packet, 24, message);
        p32(&mut packet, 36, client.tree);
        p64(&mut packet, 40, client.session);
        p16(&mut packet, 64, 4);
        signature(&mut packet, &client.key.unwrap());
        client.stream.write_all(&[0, 0, 0, 68]).unwrap();
        client.stream.write_all(&packet).unwrap();
    };
    client
        .stream
        .set_read_timeout(Some(std::time::Duration::from_millis(250)))
        .unwrap();
    send_sync(&mut client, second_message + 100);
    let mut byte = [0];
    assert!(matches!(
        client.stream.read(&mut byte),
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    ));
    send_sync(&mut client, first_message);
    client
        .stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let canceled = receive_async(&mut client);
    assert_eq!(u64at(&canceled, 24), first_message);
    assert_eq!(u32at(&canceled, 8), 0xc0000120);
    client
        .stream
        .set_read_timeout(Some(std::time::Duration::from_millis(250)))
        .unwrap();
    assert!(matches!(
        client.stream.read(&mut byte),
        Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
    ));
    client
        .stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    cancel(&mut client, second_message, u64at(&second, 32));
    let canceled = receive_async(&mut client);
    assert_eq!(u64at(&canceled, 24), second_message);
    assert_eq!(u32at(&canceled, 8), 0xc0000120);
    assert_eq!(u32at(&client.call(13, &[4, 0, 0, 0]), 8), 0);
}

fn query_file_info(client: &mut Client, id: u64, class: u8, length: u32) -> Vec<u8> {
    let mut query = vec![0; 40];
    p16(&mut query, 0, 41);
    query[2] = 1;
    query[3] = class;
    p32(&mut query, 4, length);
    p64(&mut query, 24, id);
    p64(&mut query, 32, id);
    client.call(16, &query)
}

#[test]
fn fixed_file_info_classes_enforce_their_exact_buffer_size() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("info.txt"), b"hello").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, id) = open_named(&mut client, "info.txt", 1);
    assert_eq!(status, 0);
    for (class, size) in [
        (4, 40),
        (5, 24),
        (6, 8),
        (7, 4),
        (8, 4),
        (14, 8),
        (16, 4),
        (17, 4),
        (22, 38),
        (34, 56),
        (35, 8),
    ] {
        let reply = query_file_info(&mut client, id, class, size);
        assert_eq!(u32at(&reply, 8), 0, "class {class}, size {size}");
        assert_eq!(u16::from_le_bytes(reply[64..66].try_into().unwrap()), 9);
        assert_eq!(u16::from_le_bytes(reply[66..68].try_into().unwrap()), 72);
        assert_eq!(u32at(&reply, 68), size);
        assert_eq!(reply.len(), 72 + size as usize);
        let short = query_file_info(&mut client, id, class, size - 1);
        assert_eq!(u32at(&short, 8), 0xc0000004, "short class {class}");
    }
    assert_eq!(
        u32at(&query_file_info(&mut client, id, 59, 24), 8),
        0xc00000bb
    );
}

#[test]
fn file_name_overflow_returns_truncated_utf16_and_full_name_length() {
    let host = Arc::new(TempHost::new());
    fs::write(host.root.join("long-name.txt"), b"").unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, id) = open_named(&mut client, "long-name.txt", 1);
    assert_eq!(status, 0);
    let name = utf16("\\long-name.txt");
    let overflow = query_file_info(&mut client, id, 9, 9);
    assert_eq!(u32at(&overflow, 8), 0x80000005);
    assert_eq!(u16::from_le_bytes(overflow[64..66].try_into().unwrap()), 9);
    assert_eq!(u16::from_le_bytes(overflow[66..68].try_into().unwrap()), 72);
    assert_eq!(u32at(&overflow, 68), 8);
    assert_eq!(u32at(&overflow, 72), name.len() as u32);
    assert_eq!(&overflow[76..], &name[..4]);
    assert_eq!(
        u32at(&query_file_info(&mut client, id, 9, 7), 8),
        0xc0000004
    );
    let full = query_file_info(&mut client, id, 9, 4 + name.len() as u32);
    assert_eq!(u32at(&full, 8), 0);
    assert_eq!(u32at(&full, 68), 4 + name.len() as u32);
    assert_eq!(&full[76..], name);
}

#[test]
fn file_all_information_omits_name_per_smb_and_returns_fixed_fields() {
    let host = Arc::new(TempHost::new());
    fs::write(
        host.root
            .join("a-long-name-that-exceeds-the-metadata-buffer.txt"),
        b"hello",
    )
    .unwrap();
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let (status, id) = open_named(
        &mut client,
        "a-long-name-that-exceeds-the-metadata-buffer.txt",
        1,
    );
    assert_eq!(status, 0);
    let reply = query_file_info(&mut client, id, 18, 104);
    assert_eq!(u32at(&reply, 8), 0);
    assert_eq!(u16::from_le_bytes(reply[66..68].try_into().unwrap()), 72);
    assert_eq!(u32at(&reply, 68), 100);
    assert_eq!(reply.len(), 172);
    assert_eq!(u64at(&reply, 72 + 48), 5);
    assert_eq!(u32at(&reply, 72 + 96), 0);
    assert_eq!(
        u32at(&query_file_info(&mut client, id, 18, 99), 8),
        0xc0000004
    );
}

#[test]
fn filesystem_queries_return_variable_data_on_overflow() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let id = security_root(&mut client);
    let query = |client: &mut Client, class, length| {
        let mut request = vec![0; 40];
        p16(&mut request, 0, 41);
        request[2] = 2;
        request[3] = class;
        p32(&mut request, 4, length);
        p64(&mut request, 24, id);
        p64(&mut request, 32, id);
        client.call(16, &request)
    };
    let volume = query(&mut client, 1, 24);
    assert_eq!(u32at(&volume, 8), 0x80000005);
    assert_eq!(u16::from_le_bytes(volume[66..68].try_into().unwrap()), 72);
    assert_eq!(u32at(&volume, 68), 24);
    assert_eq!(u32at(&volume, 72 + 12), 10);
    assert_eq!(&volume[72 + 18..], &utf16("sto"));
    assert_eq!(u32at(&query(&mut client, 1, 23), 8), 0xc0000004);
    let full = query(&mut client, 1, 28);
    assert_eq!(u32at(&full, 8), 0);
    assert_eq!(u32at(&full, 68), 28);
    assert_eq!(&full[72 + 18..], &utf16("stoop"));
    let attributes = query(&mut client, 5, 16);
    assert_eq!(u32at(&attributes, 8), 0x80000005);
    assert_eq!(u32at(&attributes, 68), 16);
    assert_eq!(u32at(&attributes, 72 + 8), 8);
    assert_eq!(&attributes[72 + 12..], &utf16("NT"));
    assert_eq!(u32at(&query(&mut client, 5, 11), 8), 0xc0000004);
    assert_eq!(u32at(&query(&mut client, 5, 20), 8), 0);
}

fn with_reparse_handle(test: impl FnOnce(&mut Client, u64, &TempHost)) {
    let host = Arc::new(TempHost::new());
    let path = host.root.join("reparse");
    fs::write(&path, b"original").unwrap();
    *host.reparse_node.lock().unwrap() = Some(host.intern(path));
    let server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
    let mut client = security_client(server.endpoint());
    let name = utf16("reparse");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 1);
    p32(&mut create, 40, 0x00200040);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    let reply = client.call(5, &create);
    assert_eq!(u32at(&reply, 8), 0);
    test(&mut client, u64at(&reply, 128), &host);
    assert_eq!(fs::read(host.root.join("reparse")).unwrap(), b"original");
}

#[test]
fn reparse_handle_refuses_read() {
    with_reparse_handle(|client, id, host| {
        let mut read = vec![0; 48];
        p16(&mut read, 0, 49);
        p32(&mut read, 4, 1);
        p64(&mut read, 16, id);
        p64(&mut read, 24, id);
        assert_eq!(u32at(&client.call(8, &read), 8), 0xc0000010);
        assert_eq!(host.read_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    });
}

#[test]
fn reparse_handle_refuses_write() {
    with_reparse_handle(|client, id, _| {
        let mut write = vec![0; 48];
        p16(&mut write, 0, 49);
        p16(&mut write, 2, 112);
        p32(&mut write, 4, 1);
        p64(&mut write, 16, id);
        p64(&mut write, 24, id);
        write.push(b'X');
        assert_eq!(u32at(&client.call(9, &write), 8), 0xc0000010);
    });
}

fn assert_reparse_handle_refuses_truncate(info_class: u8) {
    with_reparse_handle(|client, id, _| {
        let mut truncate = vec![0; 32];
        p16(&mut truncate, 0, 33);
        truncate[2] = 1;
        truncate[3] = info_class;
        p32(&mut truncate, 4, 8);
        p16(&mut truncate, 8, 96);
        p64(&mut truncate, 16, id);
        p64(&mut truncate, 24, id);
        truncate.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(u32at(&client.call(17, &truncate), 8), 0xc0000010);
    });
}

#[test]
fn reparse_handle_refuses_allocation_size_truncate() {
    assert_reparse_handle_refuses_truncate(19);
}

#[test]
fn reparse_handle_refuses_end_of_file_truncate() {
    assert_reparse_handle_refuses_truncate(20);
}

#[test]
fn disconnect_and_shutdown_delete_unchanged_target() {
    for disconnect in [true, false] {
        let host = Arc::new(TempHost::new());
        let mut server = SmbServer::start(host.clone(), Bind::Loopback { port: None }).unwrap();
        let mut client = security_client(server.endpoint());
        let (status, handle) = open_named(&mut client, "delete.txt", 3);
        assert_eq!(status, 0);
        assert_eq!(delete_on_close_named(&mut client, handle), 0);
        let path = host.root.join("delete.txt");
        assert!(path.exists());
        if disconnect {
            let (seen, observed) = std::sync::mpsc::channel();
            *host.lookup_probe.lock().unwrap() = Some((path.clone(), seen));
            drop(client);
            observed
                .recv_timeout(std::time::Duration::from_secs(2))
                .unwrap();
            server.shutdown().unwrap();
        } else {
            server.shutdown().unwrap();
            drop(client);
        }
        assert!(!path.exists(), "disconnect={disconnect}");
    }
}

#[test]
fn synchronous_cancel_refuses_other_sessions_request() {
    let host = Arc::new(TempHost::new());
    let server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
    let mut owner = security_client(server.endpoint());
    let mut other = security_client(server.endpoint());
    let root = security_root(&mut owner);
    let mut notify = vec![0; 32];
    p16(&mut notify, 0, 32);
    p32(&mut notify, 4, 1024);
    p64(&mut notify, 8, root);
    p64(&mut notify, 16, root);
    p32(&mut notify, 24, 1);
    let pending = owner.call(15, &notify);
    assert_eq!(u32at(&pending, 8), 0x103);
    let message = owner.id - 1;

    let mut packet = vec![0; 68];
    packet[..4].copy_from_slice(b"\xfeSMB");
    p16(&mut packet, 4, 64);
    p16(&mut packet, 12, 12);
    p32(&mut packet, 16, 8);
    p64(&mut packet, 24, message);
    p32(&mut packet, 36, other.tree);
    p64(&mut packet, 40, other.session);
    p16(&mut packet, 64, 4);
    signature(&mut packet, &other.key.unwrap());
    other.stream.write_all(&[0, 0, 0, 68]).unwrap();
    other.stream.write_all(&packet).unwrap();

    let timeout = Some(std::time::Duration::from_millis(250));
    owner.stream.set_read_timeout(timeout).unwrap();
    other.stream.set_read_timeout(timeout).unwrap();
    let mut byte = [0];
    for client in [&mut owner, &mut other] {
        assert!(matches!(
            client.stream.read(&mut byte),
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ));
    }
    owner
        .stream
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    cancel(&mut owner, message, u64at(&pending, 32));
    let canceled = receive_async(&mut owner);
    assert_eq!(u64at(&canceled, 24), message);
    assert_eq!(u32at(&canceled, 8), 0xc0000120);
    other.stream.set_read_timeout(None).unwrap();
    assert_eq!(u32at(&other.call(13, &[4, 0, 0, 0]), 8), 0);
}

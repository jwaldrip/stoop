use super::{digest::*, server::SmbServer};
use crate::overlay::{
    Attr, Bind, DirEntry, Host, Kind, Listing, NewKind, Node, Server, SetAttr, Statfs,
};
use ring::hmac;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

struct Memory {
    entries: Mutex<HashMap<String, (u64, Vec<u8>)>>,
}
impl Memory {
    fn attr(kind: Kind, size: u64, id: u64) -> Attr {
        Attr {
            kind,
            mode: 0o666,
            nlink: 1,
            uid: 0,
            gid: 0,
            size,
            used: size,
            rdev: (0, 0),
            atime: SystemTime::UNIX_EPOCH,
            mtime: SystemTime::UNIX_EPOCH,
            ctime: SystemTime::UNIX_EPOCH,
            birthtime: None,
            fileid: id,
        }
    }
}
impl Host for Memory {
    fn root(&self, _: u32) -> Node {
        Node(1)
    }
    fn lookup(&self, _: Node, name: &OsStr) -> io::Result<(Node, Attr)> {
        let m = self.entries.lock().unwrap();
        let (id, v) = m
            .get(&name.to_string_lossy().to_string())
            .ok_or(io::ErrorKind::NotFound)?;
        Ok((Node(*id), Self::attr(Kind::File, v.len() as u64, *id)))
    }
    fn getattr(&self, n: Node) -> io::Result<Attr> {
        if n.0 == 1 {
            return Ok(Self::attr(Kind::Dir, 0, 1));
        }
        let m = self.entries.lock().unwrap();
        let (_, v) = m
            .values()
            .find(|(id, _)| *id == n.0)
            .ok_or(io::ErrorKind::NotFound)?;
        Ok(Self::attr(Kind::File, v.len() as u64, n.0))
    }
    fn setattr(&self, n: Node, s: &SetAttr) -> io::Result<Attr> {
        let mut m = self.entries.lock().unwrap();
        let (_, v) = m
            .values_mut()
            .find(|(id, _)| *id == n.0)
            .ok_or(io::ErrorKind::NotFound)?;
        if let Some(size) = s.size {
            v.resize(size as usize, 0)
        }
        Ok(Self::attr(Kind::File, v.len() as u64, n.0))
    }
    fn readlink(&self, _: Node) -> io::Result<OsString> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn read(&self, n: Node, off: u64, b: &mut [u8]) -> io::Result<(usize, bool)> {
        let m = self.entries.lock().unwrap();
        let (_, v) = m
            .values()
            .find(|(id, _)| *id == n.0)
            .ok_or(io::ErrorKind::NotFound)?;
        let start = (off as usize).min(v.len());
        let count = b.len().min(v.len() - start);
        b[..count].copy_from_slice(&v[start..start + count]);
        Ok((count, start + count == v.len()))
    }
    fn write(&self, n: Node, off: u64, b: &[u8]) -> io::Result<Attr> {
        let mut m = self.entries.lock().unwrap();
        let (_, v) = m
            .values_mut()
            .find(|(id, _)| *id == n.0)
            .ok_or(io::ErrorKind::NotFound)?;
        let off = off as usize;
        v.resize(v.len().max(off + b.len()), 0);
        v[off..off + b.len()].copy_from_slice(b);
        Ok(Self::attr(Kind::File, v.len() as u64, n.0))
    }
    fn create(&self, _: Node, name: &OsStr, _: NewKind, _: bool) -> io::Result<(Node, Attr)> {
        let mut m = self.entries.lock().unwrap();
        let id = m.len() as u64 + 2;
        m.insert(name.to_string_lossy().into(), (id, Vec::new()));
        Ok((Node(id), Self::attr(Kind::File, 0, id)))
    }
    fn remove(&self, _: Node, name: &OsStr, _: bool) -> io::Result<()> {
        self.entries
            .lock()
            .unwrap()
            .remove(&name.to_string_lossy().to_string())
            .ok_or(io::ErrorKind::NotFound)?;
        Ok(())
    }
    fn rename(&self, _: Node, _: &OsStr, _: Node, _: &OsStr) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn link(&self, _: Node, _: Node, _: &OsStr) -> io::Result<Attr> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn list(&self, _: Node, _: bool) -> io::Result<Arc<Listing>> {
        let m = self.entries.lock().unwrap();
        Ok(Arc::new(Listing {
            entries: m
                .iter()
                .map(|(name, (id, v))| DirEntry {
                    name: name.into(),
                    node: Node(*id),
                    kind: Kind::File,
                    attr: Some(Self::attr(Kind::File, v.len() as u64, *id)),
                })
                .collect(),
        }))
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
#[test]
fn loopback_session_and_io() {
    let host = Arc::new(Memory {
        entries: Mutex::new(HashMap::new()),
    });
    let mut server = SmbServer::start(host, Bind::Loopback { port: None }).unwrap();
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
    let name = utf16("\\\\localhost\\ovnfs");
    let mut tree = vec![0; 8];
    p16(&mut tree, 0, 9);
    p16(&mut tree, 4, 72);
    p16(&mut tree, 6, name.len() as u16);
    tree.extend(name);
    let r = c.call(3, &tree);
    assert_eq!(u32at(&r, 8), 0);
    c.tree = u32at(&r, 36);
    let name = utf16("sample.txt");
    let mut create = vec![0; 56];
    p16(&mut create, 0, 57);
    p32(&mut create, 24, 0x001f01ff);
    p32(&mut create, 32, 7);
    p32(&mut create, 36, 3);
    p32(&mut create, 40, 0x40);
    p16(&mut create, 44, 120);
    p16(&mut create, 46, name.len() as u16);
    create.extend(name);
    let r = c.call(5, &create);
    assert_eq!(u32at(&r, 8), 0);
    let id = u64at(&r, 128);
    let mut write = vec![0; 48];
    p16(&mut write, 0, 49);
    p16(&mut write, 2, 112);
    p32(&mut write, 4, 5);
    p64(&mut write, 16, id);
    p64(&mut write, 24, id);
    write.extend_from_slice(b"hello");
    assert_eq!(u32at(&c.call(9, &write), 8), 0);
    let mut read = vec![0; 48];
    p16(&mut read, 0, 49);
    p32(&mut read, 4, 5);
    p64(&mut read, 16, id);
    p64(&mut read, 24, id);
    let r = c.call(8, &read);
    assert_eq!(u32at(&r, 8), 0);
    assert_eq!(&r[80..], b"hello");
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
    assert_eq!(&r[84..104], utf16("sample.txt"));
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
    server.shutdown().unwrap();
    drop(c);
}

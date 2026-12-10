use super::auth::{self, Exchange};
use crate::overlay::{Bind, Endpoint, Host, Running, Server};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_FRAME: usize = 1024 * 1024;
const MAX_PREAUTH_FRAME: usize = 64 * 1024;
const MAX_RECEIVE_BYTES: usize = 16 * MAX_FRAME;
const MAX_CLIENTS: usize = 64;
const MAX_PREAUTH_CLIENTS: usize = 8;
const MAX_PENDING_WORKERS: usize = 64;
const MAX_COMPOUND_RESPONSE: usize = 4 * 1024 * 1024;
const INVALID: u32 = 0xc000000d;
const LOGON_FAILURE: u32 = 0xc000006d;
const MORE: u32 = 0xc0000016;
const NOT_SUPPORTED: u32 = 0xc00000bb;
const SESSION_DELETED: u32 = 0xc0000203;

pub struct SmbServer;
struct Shared {
    stop: AtomicBool,
    probe_logoff: AtomicBool,
    host: Arc<dyn Host>,
    secret: String,
    clients: Mutex<HashMap<u64, TcpStream>>,
    guid: [u8; 16],
    next_client: std::sync::atomic::AtomicU64,
    locks: Arc<super::locks::Locks>,
    pending_workers: Arc<std::sync::atomic::AtomicUsize>,
    preauth: Arc<std::sync::atomic::AtomicUsize>,
    receive_bytes: Arc<std::sync::atomic::AtomicUsize>,
}
struct SmbRunning {
    endpoint: Endpoint,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}
impl Server for SmbServer {
    fn start(host: Arc<dyn Host>, bind: Bind) -> io::Result<Box<dyn Running>> {
        let address = match bind {
            Bind::Loopback { port } => SocketAddr::from(([127, 0, 0, 1], port.unwrap_or(0))),
            Bind::Address(address) if address.ip().is_loopback() => address,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SMB requires TCP loopback",
                ))
            }
        };
        Self::start_with_listener(host, TcpListener::bind(address)?)
    }
}
impl SmbServer {
    pub(crate) fn start_with_listener(
        host: Arc<dyn Host>,
        listener: TcpListener,
    ) -> io::Result<Box<dyn Running>> {
        let address = listener.local_addr()?;
        if !address.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SMB requires TCP loopback",
            ));
        }
        listener.set_nonblocking(true)?;
        let port = address.port();
        let mut random = [0u8; 32];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random generator failed"))?;
        let secret: String = std::env::var("STOOP_PROBE_SECRET")
            .unwrap_or_else(|_| random.iter().map(|b| format!("{b:02x}")).collect());
        let mut guid = [0u8; 16];
        SystemRandom::new()
            .fill(&mut guid)
            .map_err(|_| io::Error::other("random generator failed"))?;
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            probe_logoff: AtomicBool::new(false),
            host,
            secret: secret.clone(),
            clients: Mutex::new(HashMap::new()),
            guid,
            next_client: std::sync::atomic::AtomicU64::new(1),
            locks: Arc::new(super::locks::Locks::new()),
            pending_workers: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            preauth: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            receive_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
        let state = Arc::clone(&shared);
        let thread = thread::Builder::new().spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !state.stop.load(Ordering::Acquire) {
                let mut index = 0;
                while index < workers.len() {
                    if workers[index].is_finished() {
                        let _ = workers.swap_remove(index).join();
                    } else {
                        index += 1;
                    }
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(false).is_err() {
                            continue;
                        }
                        let Ok(handle) = clone_private(&stream) else {
                            continue;
                        };
                        let mut clients = state.clients.lock().unwrap();
                        if state.stop.load(Ordering::Acquire) {
                            let _ = handle.shutdown(Shutdown::Both);
                            break;
                        }
                        if clients.len() >= MAX_CLIENTS {
                            let _ = handle.shutdown(Shutdown::Both);
                            continue;
                        }
                        let Some(slot) = Slot::acquire(&state.preauth, MAX_PREAUTH_CLIENTS) else {
                            let _ = handle.shutdown(Shutdown::Both);
                            continue;
                        };
                        let id = state.next_client.fetch_add(1, Ordering::Relaxed);
                        clients.insert(id, handle);
                        drop(clients);
                        let shared = Arc::clone(&state);
                        match thread::Builder::new().spawn(move || {
                            serve(stream, Arc::clone(&shared), slot);
                            if let Some(handle) = shared.clients.lock().unwrap().remove(&id) {
                                let _ = handle.shutdown(Shutdown::Both);
                            }
                        }) {
                            Ok(worker) => workers.push(worker),
                            Err(_) => {
                                if let Some(handle) = state.clients.lock().unwrap().remove(&id) {
                                    let _ = handle.shutdown(Shutdown::Both);
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
            for worker in workers {
                let _ = worker.join();
            }
        })?;
        Ok(Box::new(SmbRunning {
            endpoint: Endpoint {
                bind: Bind::Address(address),
                port: Some(port),
                secret,
            },
            shared,
            thread: Some(thread),
        }))
    }
}
impl Running for SmbRunning {
    fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }
    fn shutdown(&mut self) -> io::Result<()> {
        if std::env::var_os("STOOP_PROBE_WAIT_LOGOFF").is_some() {
            let start = std::time::Instant::now();
            while !self.shared.probe_logoff.load(Ordering::Acquire)
                && start.elapsed() < Duration::from_secs(2)
            {
                thread::sleep(Duration::from_millis(10));
            }
            eprintln!(
                "SMB_PROBE_WAIT_LOGOFF observed={} elapsed_ms={}",
                self.shared.probe_logoff.load(Ordering::Acquire),
                start.elapsed().as_millis()
            );
        }
        self.shared.stop.store(true, Ordering::Release);
        for (_, client) in self.shared.clients.lock().unwrap().drain() {
            let _ = client.shutdown(Shutdown::Both);
        }
        if let Some(thread) = self.thread.as_ref() {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while !thread.is_finished() {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "SMB listener did not stop",
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| io::Error::other("SMB listener panicked"))?;
        }
        Ok(())
    }
}
impl Drop for SmbRunning {
    fn drop(&mut self) {
        if !self.shared.stop.load(Ordering::Acquire) {
            let _ = self.shutdown();
        }
    }
}

fn le16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(p.get(at..at + 2)?.try_into().ok()?))
}
fn le32(p: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(p.get(at..at + 4)?.try_into().ok()?))
}
fn le64(p: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(p.get(at..at + 8)?.try_into().ok()?))
}
fn put16(p: &mut [u8], at: usize, n: u16) {
    p[at..at + 2].copy_from_slice(&n.to_le_bytes());
}
fn put32(p: &mut [u8], at: usize, n: u32) {
    p[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
fn put64(p: &mut [u8], at: usize, n: u64) {
    p[at..at + 8].copy_from_slice(&n.to_le_bytes());
}
fn error_body() -> Vec<u8> {
    vec![9, 0, 0, 0, 0, 0, 0, 0]
}
fn sign(packet: &mut [u8], key: &[u8]) {
    packet[48..64].fill(0);
    let digest = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), packet);
    packet[48..64].copy_from_slice(&digest.as_ref()[..16]);
}
fn signed(packet: &[u8], key: &[u8]) -> bool {
    if packet.len() < 64 || le32(packet, 16).unwrap_or(0) & 8 == 0 {
        return false;
    }
    let mut copy = packet.to_vec();
    sign(&mut copy, key);
    #[allow(deprecated)]
    ring::constant_time::verify_slices_are_equal(&copy[48..64], &packet[48..64]).is_ok()
}

fn response_bound(request: &[u8]) -> usize {
    let command = le16(request, 12).unwrap();
    let variable = match command {
        // An NTLM challenge inside SESSION_SETUP is a few hundred bytes.
        1 => return 1024,
        8 => le32(request, 68).unwrap_or(0).min(MAX_FRAME as u32) as usize,
        11 => le32(request, 108).unwrap_or(0).min(65536) as usize,
        14 => le32(request, 92).unwrap_or(0).min(65536) as usize,
        16 => le32(request, 68).unwrap_or(0).min(65536) as usize,
        _ => 0,
    };
    256 + variable
}
struct Tree {
    export: Option<u32>,
    files: super::files::Files,
}

struct Connection {
    negotiated: bool,
    pending: Option<Exchange>,
    session: u64,
    client_guid: [u8; 16],
    client_caps: u32,
    client_security: u16,
    client_dialects: Vec<u16>,
    key: Option<[u8; 16]>,
    trees: HashMap<u32, Tree>,
    next_tree: u32,
    locks: Arc<super::locks::Locks>,
    listing_budget: Arc<Mutex<super::files::ListingBudget>>,
    credits: u32,
    credit_start: u64,
    credit_end: u64,
    consumed: BTreeSet<u64>,
}
impl Connection {
    fn new(locks: Arc<super::locks::Locks>) -> Self {
        Self {
            negotiated: false,
            pending: None,
            session: 0,
            client_guid: [0; 16],
            client_caps: 0,
            client_security: 0,
            client_dialects: Vec::new(),
            key: None,
            trees: HashMap::new(),
            next_tree: 1,
            locks,
            listing_budget: Arc::new(Mutex::new(super::files::ListingBudget::default())),
            credits: 1,
            credit_start: 0,
            credit_end: 1,
            consumed: BTreeSet::new(),
        }
    }
    fn request(&mut self, raw: &[u8], shared: &Shared) -> io::Result<Vec<u8>> {
        if raw.len() < 64 || &raw[..4] != b"\xfeSMB" || le16(raw, 4) != Some(64) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid SMB header",
            ));
        }
        let command = le16(raw, 12).unwrap();
        let flags = le32(raw, 16).unwrap();
        if flags & 1 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected SMB response",
            ));
        }
        let session = le64(raw, 40).unwrap();
        if (command != 0 && command != 1) || self.key.is_some() {
            let Some(key) = self.key else {
                return Ok(response(
                    raw,
                    SESSION_DELETED,
                    &error_body(),
                    session,
                    le32(raw, 36).unwrap(),
                    None,
                    0,
                ));
            };
            if session != self.session || !signed(raw, &key) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "invalid SMB signature",
                ));
            }
        }
        let charge = u32::from(le16(raw, 6).unwrap_or(0).max(1));
        let length = if matches!(command, 8 | 9) {
            le32(raw, 68).unwrap_or(0)
        } else {
            0
        };
        if length > 65536 {
            return Ok(response(
                raw,
                INVALID,
                &error_body(),
                session,
                le32(raw, 36).unwrap(),
                self.key.as_ref(),
                0,
            ));
        }
        if length > charge.saturating_mul(65536) {
            return Ok(response(
                raw,
                INVALID,
                &error_body(),
                le64(raw, 40).unwrap(),
                le32(raw, 36).unwrap(),
                self.key.as_ref(),
                0,
            ));
        }
        // Compound credits and message identifiers were consumed before any dispatch.
        let grant = u32::from(le16(raw, 14).unwrap_or(1))
            .min(512u32.saturating_sub(self.credits))
            .max(1);
        self.credits += grant;
        self.credit_end = self.credit_end.saturating_add(u64::from(grant));
        let body = &raw[64..];
        let mut out_session = session;
        let mut out_tree = le32(raw, 36).unwrap();
        let (status, data) = match command {
            0 => {
                if self.negotiated || body.len() < 36 || le16(body, 0) != Some(36) {
                    (INVALID, error_body())
                } else {
                    let count = le16(body, 2).unwrap() as usize;
                    if count == 0
                        || 36 + 2 * count > body.len()
                        || !(0..count).any(|i| le16(body, 36 + 2 * i) == Some(0x0210))
                    {
                        (NOT_SUPPORTED, error_body())
                    } else {
                        self.negotiated = true;
                        self.client_security = le16(body, 4).unwrap();
                        self.client_caps = le32(body, 8).unwrap();
                        self.client_guid.copy_from_slice(&body[12..28]);
                        self.client_dialects = (0..count)
                            .map(|i| le16(body, 36 + 2 * i).unwrap())
                            .collect();
                        let hint = auth::hint();
                        let mut b = vec![0u8; 64];
                        put16(&mut b, 0, 65);
                        put16(&mut b, 2, 3);
                        put16(&mut b, 4, 0x0210);
                        b[8..24].copy_from_slice(&shared.guid);
                        put32(&mut b, 28, 65536);
                        put32(&mut b, 32, 65536);
                        put32(&mut b, 36, 65536);
                        put16(&mut b, 56, 128);
                        put16(&mut b, 58, hint.len() as u16);
                        b.extend(hint);
                        (0, b)
                    }
                }
            }
            1 => {
                if !self.negotiated || body.len() < 24 || le16(body, 0) != Some(25) || body[2] != 0
                {
                    (INVALID, error_body())
                } else {
                    let off = le16(body, 12).unwrap() as usize;
                    let n = le16(body, 14).unwrap() as usize;
                    if off < 88 || off.checked_add(n).is_none_or(|end| end > raw.len()) {
                        (INVALID, error_body())
                    } else if session == 0 && self.pending.is_none() && self.key.is_none() {
                        match Exchange::start(&raw[off..off + n]) {
                            Ok((exchange, token)) => {
                                let mut bytes = [0u8; 8];
                                SystemRandom::new()
                                    .fill(&mut bytes)
                                    .map_err(|_| io::Error::other("random generator failed"))?;
                                self.session = u64::from_le_bytes(bytes).max(1);
                                out_session = self.session;
                                self.pending = Some(exchange);
                                (MORE, session_reply(&token))
                            }
                            Err(_) => (LOGON_FAILURE, error_body()),
                        }
                    } else if session == self.session
                        && self.pending.is_some()
                        && self.key.is_none()
                    {
                        match self
                            .pending
                            .take()
                            .unwrap()
                            .finish(&raw[off..off + n], &shared.secret)
                        {
                            Ok((key, token)) => {
                                self.key = Some(key);
                                (0, session_reply(&token))
                            }
                            Err(_) => (LOGON_FAILURE, error_body()),
                        }
                    } else {
                        (LOGON_FAILURE, error_body())
                    }
                }
            }
            2 => {
                if body.len() != 4 || le16(body, 0) != Some(4) || le16(body, 2) != Some(0) {
                    (INVALID, error_body())
                } else {
                    (0, vec![4, 0, 0, 0])
                }
            }
            3 => {
                if body.len() < 8 || le16(body, 0) != Some(9) {
                    (INVALID, error_body())
                } else {
                    let off = le16(body, 4).unwrap() as usize;
                    let n = le16(body, 6).unwrap() as usize;
                    if off < 72
                        || off.checked_add(n).is_none_or(|end| end > raw.len())
                        || !n.is_multiple_of(2)
                    {
                        (INVALID, error_body())
                    } else {
                        let words: Vec<u16> = raw[off..off + n]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|b| u16::from_le_bytes(*b))
                            .collect();
                        let Ok(path) = String::from_utf16(&words) else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "invalid share name",
                            ));
                        };
                        let parts: Vec<_> = path.split('\\').collect();
                        let share = parts.last().copied().unwrap_or("");
                        let lower = share.to_ascii_lowercase();
                        let export = if lower == "ovnfs" {
                            Some(0)
                        } else {
                            lower
                                .strip_prefix("ovnfs-")
                                .and_then(|n| n.parse::<u32>().ok())
                                .filter(|&n| n > 0 && super::share_name(n) == lower)
                        };
                        let ipc = share.eq_ignore_ascii_case("IPC$");
                        if parts.len() != 4
                            || !parts[0].is_empty()
                            || !parts[1].is_empty()
                            || parts[2].is_empty()
                            || (!ipc && export.is_none_or(|n| n >= shared.host.export_count()))
                        {
                            (0xc00000cc, error_body())
                        } else {
                            if self.trees.len() >= 128 {
                                return Ok(response(
                                    raw,
                                    0xc000009a,
                                    &error_body(),
                                    out_session,
                                    out_tree,
                                    self.key.as_ref(),
                                    grant as u16,
                                ));
                            }
                            let Some(next) = self.next_tree.checked_add(1) else {
                                return Err(io::Error::other("SMB tree identifier exhausted"));
                            };
                            out_tree = self.next_tree;
                            self.next_tree = next;
                            self.trees.insert(
                                out_tree,
                                Tree {
                                    export: if ipc { None } else { export },
                                    files: super::files::Files::new(
                                        Arc::clone(&self.locks),
                                        Arc::clone(&shared.host),
                                        Arc::clone(&self.listing_budget),
                                    ),
                                },
                            );
                            let mut b = vec![0; 16];
                            put16(&mut b, 0, 16);
                            b[2] = if ipc { 2 } else { 1 };
                            put32(&mut b, 12, 0x001f01ff);
                            (0, b)
                        }
                    }
                }
            }
            4 => {
                if body.len() < 4 || le16(body, 0) != Some(4) {
                    (INVALID, error_body())
                } else if self.trees.remove(&out_tree).is_some() {
                    (0, vec![4, 0, 0, 0])
                } else {
                    (0xc00000c9, error_body())
                }
            }
            11 if matches!(
                le32(body, 4),
                Some(0x00140204 | 0x001401fc | 0x00060194 | 0x000601b0)
            ) =>
            {
                if !self.trees.contains_key(&out_tree) {
                    (0xc00000c9, error_body())
                } else if body.len() < 56 || le16(body, 0) != Some(57) || le32(body, 48) != Some(1)
                {
                    (INVALID, error_body())
                } else {
                    let code = le32(body, 4).unwrap();
                    if le64(body, 8) != Some(u64::MAX) || le64(body, 16) != Some(u64::MAX) {
                        (INVALID, error_body())
                    } else if code == 0x001401fc {
                        (NOT_SUPPORTED, error_body())
                    } else if code == 0x00060194 || code == 0x000601b0 {
                        (0xc000019c, error_body())
                    } else {
                        let offset = le32(body, 24).unwrap() as usize;
                        let count = le32(body, 28).unwrap() as usize;
                        let max = le32(body, 44).unwrap() as usize;
                        if offset < 120
                            || offset.checked_add(count).is_none_or(|end| end > raw.len())
                            || count < 24
                        {
                            (INVALID, error_body())
                        } else {
                            let input = &raw[offset..offset + count];
                            let dialects = le16(input, 22).unwrap() as usize;
                            let valid = count == 24 + 2 * dialects
                                && le32(input, 0) == Some(self.client_caps)
                                && input[4..20] == self.client_guid
                                && le16(input, 20) == Some(self.client_security)
                                && dialects == self.client_dialects.len()
                                && (0..dialects).all(|i| {
                                    le16(input, 24 + 2 * i) == Some(self.client_dialects[i])
                                });
                            if !valid {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "negotiate validation mismatch",
                                ));
                            }
                            if max < 24 {
                                (0xc0000023, error_body())
                            } else {
                                let mut b = vec![0; 72];
                                put16(&mut b, 0, 49);
                                put32(&mut b, 4, code);
                                put64(&mut b, 8, u64::MAX);
                                put64(&mut b, 16, u64::MAX);
                                put32(&mut b, 32, 112);
                                put32(&mut b, 36, 24);
                                b[52..68].copy_from_slice(&shared.guid);
                                put16(&mut b, 68, 3);
                                put16(&mut b, 70, 0x0210);
                                (0, b)
                            }
                        }
                    }
                }
            }
            5..=11 | 14 | 16 | 17 => match self.trees.get_mut(&out_tree) {
                Some(Tree {
                    export: Some(export),
                    files,
                }) => match files.dispatch(command, raw, *export, shared.host.as_ref()) {
                    Ok((status, body)) => (status, body),
                    Err(status) => (status, error_body()),
                },
                Some(_) => (NOT_SUPPORTED, error_body()),
                None => (0xc00000c9, error_body()),
            },
            13 => (0, vec![4, 0, 0, 0]),
            15 => (NOT_SUPPORTED, error_body()),
            _ => (NOT_SUPPORTED, error_body()),
        };
        Ok(response(
            raw,
            status,
            &data,
            out_session,
            out_tree,
            if status == 0 || command != 1 {
                self.key.as_ref()
            } else {
                None
            },
            grant as u16,
        ))
    }
}
fn session_reply(token: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 8];
    put16(&mut b, 0, 9);
    if !token.is_empty() {
        put16(&mut b, 4, 72);
        put16(&mut b, 6, token.len() as u16);
        b.extend_from_slice(token);
    }
    b
}
fn response(
    request: &[u8],
    status: u32,
    data: &[u8],
    session: u64,
    tree: u32,
    key: Option<&[u8; 16]>,
    credits: u16,
) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[..4].copy_from_slice(b"\xfeSMB");
    put16(&mut out, 4, 64);
    put16(&mut out, 6, le16(request, 6).unwrap_or(1));
    put32(&mut out, 8, status);
    put16(&mut out, 12, le16(request, 12).unwrap());
    put16(&mut out, 14, credits);
    put32(&mut out, 16, 1 | if key.is_some() { 8 } else { 0 });
    put64(&mut out, 24, le64(request, 24).unwrap());
    put32(&mut out, 36, tree);
    put64(&mut out, 40, session);
    out.extend_from_slice(data);
    if let Some(k) = key {
        sign(&mut out, k);
    }
    out
}
enum WaitKind {
    Lock {
        node: crate::overlay::Node,
        owner: u64,
        elements: Vec<super::locks::Element>,
    },
    Notify {
        node: crate::overlay::Node,
        owner: u64,
        generation: u64,
        export: u32,
        directory: String,
        filter: u32,
        tree: bool,
    },
}
struct Slot(Arc<std::sync::atomic::AtomicUsize>, usize);

impl Slot {
    fn acquire(count: &Arc<std::sync::atomic::AtomicUsize>, limit: usize) -> Option<Self> {
        Self::acquire_amount(count, limit, 1)
    }

    fn acquire_amount(
        count: &Arc<std::sync::atomic::AtomicUsize>,
        limit: usize,
        amount: usize,
    ) -> Option<Self> {
        let mut current = count.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(amount).filter(|next| *next <= limit)?;
            match count.compare_exchange_weak(current, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(Arc::clone(count), amount)),
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(self.1, Ordering::AcqRel);
    }
}

struct WaitRequest {
    message: u64,
    async_id: u64,
    request: Vec<u8>,
    key: [u8; 16],
    kind: WaitKind,
    canceled: Arc<AtomicBool>,
    _slot: Slot,
}
type PendingEntries = Arc<Mutex<HashMap<u64, (u64, Arc<AtomicBool>)>>>;
struct PendingSet {
    entries: PendingEntries,
    workers: Vec<JoinHandle<()>>,
    closed: Arc<AtomicBool>,
    shutdown_stream: TcpStream,
}
impl Drop for PendingSet {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_stream.shutdown(Shutdown::Both);
        for (_, value) in self.entries.lock().unwrap().values() {
            value.store(true, Ordering::Release);
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}
fn mark_async(packet: &mut [u8], async_id: u64, key: &[u8; 16]) {
    put32(packet, 16, 1 | 2 | 8);
    put64(packet, 32, async_id);
    sign(packet, key);
}
fn write_interruptible(
    stream: &mut TcpStream,
    mut data: &[u8],
    stop: &AtomicBool,
    closed: &AtomicBool,
) -> io::Result<()> {
    let mut deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !data.is_empty() {
        if stop.load(Ordering::Acquire) || closed.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        match stream.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                data = &data[count..];
                deadline = std::time::Instant::now() + Duration::from_secs(5);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
fn send_frame(
    stream: &mut TcpStream,
    data: &[u8],
    stop: &AtomicBool,
    closed: &AtomicBool,
) -> io::Result<()> {
    let n = data.len();
    if n > 0xffffff {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SMB response too large",
        ));
    }
    write_interruptible(
        stream,
        &[0, (n >> 16) as u8, (n >> 8) as u8, n as u8],
        stop,
        closed,
    )?;
    write_interruptible(stream, data, stop, closed)
}
fn read_deadline(
    stream: &mut TcpStream,
    mut buffer: &mut [u8],
    deadline: Option<std::time::Instant>,
    stop: &AtomicBool,
) -> io::Result<()> {
    while !buffer.is_empty() {
        if stop.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let interval = Duration::from_millis(100);
        let timeout = match deadline {
            Some(deadline) => deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|left| !left.is_zero())
                .ok_or(io::ErrorKind::TimedOut)?
                .min(interval),
            None => interval,
        };
        stream.set_read_timeout(Some(timeout))?;
        match stream.read(buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => buffer = &mut buffer[count..],
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
fn wait_request(
    wait: WaitRequest,
    shared: Arc<Shared>,
    output: Arc<Mutex<TcpStream>>,
    entries: PendingEntries,
    closed: Arc<AtomicBool>,
) {
    let (status, body) = loop {
        if wait.canceled.load(Ordering::Acquire) || shared.stop.load(Ordering::Acquire) {
            break (0xc0000120, error_body());
        }
        match &wait.kind {
            WaitKind::Notify {
                node,
                owner,
                generation,
                export,
                directory,
                filter,
                tree,
            } => {
                let _guard = shared.locks.namespace.lock().unwrap();
                if wait.canceled.load(Ordering::Acquire) || shared.stop.load(Ordering::Acquire) {
                    break (0xc0000120, error_body());
                }
                if !shared.locks.owns(*node, *owner) {
                    break (0x0000010b, error_body());
                }
                if shared
                    .locks
                    .matches(*generation, *export, directory, *filter, *tree)
                {
                    break (0x0000010c, vec![9, 0, 0, 0, 0, 0, 0, 0]);
                }
            }
            WaitKind::Lock {
                node,
                owner,
                elements,
            } => {
                let _guard = shared.locks.namespace.lock().unwrap();
                if wait.canceled.load(Ordering::Acquire) || shared.stop.load(Ordering::Acquire) {
                    break (0xc0000120, error_body());
                }
                if !shared.locks.owns(*node, *owner) {
                    break (0xc0000128, error_body());
                }
                match shared.locks.apply(*node, *owner, elements) {
                    Ok(()) => {
                        break (0, vec![4, 0, 0, 0]);
                    }
                    Err(0xc0000055) => {}
                    Err(status) => break (status, error_body()),
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    };
    let session = le64(&wait.request, 40).unwrap();
    let mut reply = response(&wait.request, status, &body, session, 0, Some(&wait.key), 0);
    mark_async(&mut reply, wait.async_id, &wait.key);
    let _ = send_frame(&mut output.lock().unwrap(), &reply, &shared.stop, &closed);
    entries.lock().unwrap().remove(&wait.message);
}
struct WireTrace {
    peer: Option<SocketAddr>,
    direction: &'static str,
    last_header: Vec<u8>,
    last_len: usize,
    negotiate_logged: bool,
}

impl WireTrace {
    fn new(stream: &TcpStream) -> Option<Self> {
        std::env::var_os("STOOP_SMB_TRACE")?;
        let peer = stream.peer_addr().ok();
        eprintln!("stoop: SMB {peer:?} connected");
        Some(Self {
            peer,
            direction: "none",
            last_header: Vec::new(),
            last_len: 0,
            negotiate_logged: false,
        })
    }

    fn frame(&mut self, direction: &'static str, frame: &[u8]) {
        self.direction = direction;
        self.last_header.clear();
        self.last_header
            .extend_from_slice(&frame[..frame.len().min(64)]);
        self.last_len = frame.len();
    }

    fn exchange(&mut self, request: &[u8], reply: &[u8]) {
        let command = le16(request, 12);
        eprintln!(
            "stoop: SMB {:?} command={command:?} message={:?} status={:?} request_body={} response_body={}",
            self.peer,
            le64(request, 24),
            le32(reply, 8),
            request.len().saturating_sub(64),
            reply.len().saturating_sub(64),
        );
        if command == Some(5) && request.len() >= 120 {
            let name = le16(request, 108)
                .zip(le16(request, 110))
                .and_then(|(offset, length)| {
                    request.get(offset as usize..offset as usize + length as usize)
                })
                .map(|bytes| {
                    String::from_utf16_lossy(
                        &bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect::<Vec<_>>(),
                    )
                });
            if le32(reply, 8) == Some(0) {
                eprintln!(
                    "SMB_PROBE_OPEN peer={:?} id={:?} name={:?} action={:?} ms={}",
                    self.peer,
                    le64(reply, 128),
                    name,
                    le32(reply, 68),
                    std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis()
                );
            }
            eprintln!(
                "stoop: SMB create name={name:?} desired={:?} attributes={:?} share={:?} disposition={:?} options={:?} status={:?} action={:?}",
                le32(request, 88), le32(request, 92), le32(request, 96),
                le32(request, 100), le32(request, 104), le32(reply, 8), le32(reply, 68)
            );
        }
        if command == Some(6) && le32(reply, 8) == Some(0) {
            eprintln!(
                "SMB_PROBE_CLOSE peer={:?} id={:?} ms={}",
                self.peer,
                le64(request, 72),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            );
        }
        if matches!(command, Some(9 | 17)) && le32(reply, 8) == Some(0) {
            eprintln!(
                "SMB_PROBE_MODIFY peer={:?} command={command:?} info_class={:?} ms={}",
                self.peer,
                request.get(67),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis()
            );
        }
        if command == Some(17) && request.len() >= 96 {
            let offset = le16(request, 72).unwrap_or(0) as usize;
            let length = le32(request, 68).unwrap_or(0) as usize;
            let data = offset
                .checked_add(length)
                .and_then(|end| request.get(offset..end));
            let class = request[67];
            let target = data
                .filter(|data| matches!(class, 10 | 65) && data.len() >= 20)
                .and_then(|data| {
                    let len = le32(data, 16)? as usize;
                    let bytes = data.get(20..20usize.checked_add(len)?)?;
                    Some(String::from_utf16_lossy(
                        &bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                            .collect::<Vec<_>>(),
                    ))
                });
            eprintln!(
                "stoop: SMB set info type={} class={} length={} flags={:?} root={:?} target={target:?} status={:?}",
                request[66], class, length,
                data.and_then(|data| le32(data, 0)),
                data.and_then(|data| le64(data, 8)),
                le32(reply, 8)
            );
        }
        if command == Some(16) && request.len() >= 72 {
            eprintln!(
                "stoop: SMB query info type={} class={} output_length={:?} status={:?} response_body={}",
                request[66],
                request[67],
                le32(request, 68),
                le32(reply, 8),
                reply.len().saturating_sub(64)
            );
        } else if command == Some(14) && request.len() >= 96 {
            eprintln!(
                "stoop: SMB query directory class={} output_length={:?} status={:?} response_body={}",
                request[66],
                le32(request, 92),
                le32(reply, 8),
                reply.len().saturating_sub(64)
            );
        }
        if command == Some(0) && !self.negotiate_logged {
            self.negotiate_logged = true;
            eprintln!("stoop: SMB negotiate request {:02x?}", request);
            eprintln!("stoop: SMB negotiate response {:02x?}", reply);
        }
    }
}

impl Drop for WireTrace {
    fn drop(&mut self) {
        eprintln!(
            "stoop: SMB {:?} closed, last {} frame {} bytes, header {:02x?}; body redacted",
            self.peer, self.direction, self.last_len, self.last_header
        );
    }
}

/// Answer only the SMB1 multiprotocol bootstrap, never an SMB1 session.
fn smb1_bootstrap(packet: &[u8], guid: &[u8; 16]) -> Option<Vec<u8>> {
    if packet.len() < 35 || &packet[..5] != b"\xffSMBr" || packet[32] != 0 {
        return None;
    }
    let end = 35usize.checked_add(le16(packet, 33)? as usize)?;
    let mut dialects = packet.get(35..end)?;
    let mut offered = false;
    while !dialects.is_empty() {
        if dialects[0] != 2 {
            return None;
        }
        let length = dialects[1..].iter().position(|byte| *byte == 0)?;
        let dialect = &dialects[1..1 + length];
        offered |= dialect == b"SMB 2.002" || dialect == b"SMB 2.???";
        dialects = &dialects[length + 2..];
    }
    if !offered {
        return None;
    }
    let hint = auth::hint();
    let mut body = vec![0u8; 64];
    put16(&mut body, 0, 65);
    put16(&mut body, 2, 3);
    put16(&mut body, 4, 0x02ff);
    body[8..24].copy_from_slice(guid);
    put32(&mut body, 28, 65536);
    put32(&mut body, 32, 65536);
    put32(&mut body, 36, 65536);
    put16(&mut body, 56, 128);
    put16(&mut body, 58, hint.len() as u16);
    body.extend(hint);
    let mut request = [0u8; 64];
    put16(&mut request, 6, 1);
    Some(response(&request, 0, &body, 0, 0, None, 1))
}

#[cfg(test)]
mod smb1_bootstrap_tests {
    use super::smb1_bootstrap;

    fn captured_request() -> Vec<u8> {
        let mut packet = vec![
            0xff, 0x53, 0x4d, 0x42, 0x72, 0, 0, 0, 0, 0x18, 0x53, 0xc8, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0xff, 0xff, 0xff, 0xfe, 0, 0, 0, 0, 0, 0x22, 0,
        ];
        packet.extend_from_slice(b"\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0");
        packet
    }

    #[test]
    fn windows_negotiate_gets_smb2_wildcard() {
        let packet = captured_request();
        assert_eq!(packet.len(), 69);
        let reply = smb1_bootstrap(&packet, &[7; 16]).unwrap();
        assert_eq!(&reply[..4], b"\xfeSMB");
        assert_eq!(u16::from_le_bytes([reply[68], reply[69]]), 0x02ff);
    }

    #[test]
    fn smb1_session_setup_is_refused() {
        let mut packet = captured_request();
        packet[4] = 0x73;
        assert!(smb1_bootstrap(&packet, &[0; 16]).is_none());
    }

    #[test]
    fn smb1_only_dialects_are_refused() {
        let mut packet = captured_request();
        packet.truncate(47);
        packet[33..35].copy_from_slice(&12u16.to_le_bytes());
        assert!(smb1_bootstrap(&packet, &[0; 16]).is_none());
    }
}

/// Clear inheritance on a socket handle. Measured on Rust 1.97.1 (windows-2025): `accept`
/// returns a non-inheritable socket, while `try_clone` returns an inheritable one.
#[cfg(windows)]
pub(crate) fn make_non_inheritable(socket: &TcpStream) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetHandleInformation(object: *mut std::ffi::c_void, mask: u32, flags: u32) -> i32;
    }
    const HANDLE_FLAG_INHERIT: u32 = 0x1;
    let handle = socket.as_raw_socket() as usize as *mut std::ffi::c_void;
    if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn make_non_inheritable(_socket: &TcpStream) -> io::Result<()> {
    Ok(())
}

/// Clone a socket for a server thread. On Windows (Rust 1.97.1, windows-2025), `accept` returns
/// a non-inheritable socket but `try_clone` returns an inheritable one, and a child spawned while
/// that clone exists inherits it. The inherited copy keeps the TCP connection open after the
/// server process is killed, so the peer sees no close.
fn clone_private(stream: &TcpStream) -> io::Result<TcpStream> {
    let clone = stream.try_clone()?;
    make_non_inheritable(&clone)?;
    Ok(clone)
}

fn serve(mut stream: TcpStream, shared: Arc<Shared>, preauth: Slot) {
    let mut wire_trace = WireTrace::new(&stream);
    let handshake_deadline = std::time::Instant::now() + Duration::from_secs(10);
    let mut preauth = Some(preauth);
    let mut connection = Connection::new(Arc::clone(&shared.locks));
    let Ok(shutdown_stream) = clone_private(&stream) else {
        return;
    };
    let Ok(output_stream) = clone_private(&stream) else {
        return;
    };
    if output_stream
        .set_write_timeout(Some(Duration::from_millis(100)))
        .is_err()
    {
        return;
    }
    let output = Arc::new(Mutex::new(output_stream));
    let mut pending = PendingSet {
        entries: Arc::new(Mutex::new(HashMap::new())),
        workers: Vec::new(),
        closed: Arc::new(AtomicBool::new(false)),
        shutdown_stream,
    };
    let mut first_packet = true;
    while !shared.stop.load(Ordering::Acquire) {
        if connection.key.is_some() {
            drop(preauth.take());
        }
        let mut i = 0;
        while i < pending.workers.len() {
            if pending.workers[i].is_finished() {
                let _ = pending.workers.swap_remove(i).join();
            } else {
                i += 1;
            }
        }
        let mut frame = [0u8; 4];
        let deadline = if connection.key.is_none() {
            handshake_deadline
        } else {
            if read_deadline(&mut stream, &mut frame[..1], None, &shared.stop).is_err() {
                break;
            }
            std::time::Instant::now() + Duration::from_secs(10)
        };
        let header = if connection.key.is_none() {
            &mut frame[..]
        } else {
            &mut frame[1..]
        };
        if read_deadline(&mut stream, header, Some(deadline), &shared.stop).is_err()
            || frame[0] != 0
        {
            break;
        }
        let len = ((frame[1] as usize) << 16) | ((frame[2] as usize) << 8) | frame[3] as usize;
        let max_frame = if connection.key.is_none() {
            MAX_PREAUTH_FRAME
        } else {
            MAX_FRAME
        };
        if !(64..=max_frame).contains(&len) {
            break;
        }
        let Some(_receive_slot) =
            Slot::acquire_amount(&shared.receive_bytes, MAX_RECEIVE_BYTES, len)
        else {
            return;
        };
        let mut packet = Vec::new();
        if packet.try_reserve_exact(len).is_err() {
            return;
        }
        packet.resize(len, 0);
        if read_deadline(&mut stream, &mut packet, Some(deadline), &shared.stop).is_err() {
            break;
        }
        if let Some(trace) = &mut wire_trace {
            trace.frame("received", &packet);
        }
        if first_packet && packet.starts_with(b"\xffSMB") {
            let Some(reply) = smb1_bootstrap(&packet, &shared.guid) else {
                return;
            };
            if let Some(trace) = &mut wire_trace {
                eprintln!("stoop: SMB bootstrap request {:02x?}", packet);
                eprintln!("stoop: SMB bootstrap response {:02x?}", reply);
                trace.frame("sent", &reply);
            }
            if send_frame(
                &mut output.lock().unwrap(),
                &reply,
                &shared.stop,
                &pending.closed,
            )
            .is_err()
            {
                return;
            }
            // The wildcard reply consumed message zero and granted one new credit.
            connection.credit_start = 1;
            connection.credit_end = 2;
            first_packet = false;
            continue;
        }
        first_packet = false;
        let mut spans = Vec::new();
        let mut pos = 0usize;
        loop {
            let Some(header) = packet.get(pos..pos.saturating_add(64)) else {
                return;
            };
            if &header[..4] != b"\xfeSMB"
                || le16(header, 4) != Some(64)
                || le32(header, 16).unwrap_or(1) & 1 != 0
            {
                return;
            }
            let next = le32(header, 20).unwrap() as usize;
            let end = if next == 0 {
                len
            } else if next >= 64
                && next.is_multiple_of(8)
                && pos
                    .checked_add(next)
                    .and_then(|n| n.checked_add(64))
                    .is_some_and(|n| n <= len)
            {
                pos + next
            } else {
                return;
            };
            spans.push((pos, end));
            if next == 0 {
                break;
            }
            pos = end;
        }
        if spans.len() == 1 && le16(&packet, 12) == Some(12) {
            if packet.len() != 68 || le16(&packet, 64) != Some(4) || le16(&packet, 66) != Some(0) {
                return;
            }
            let Some(key) = connection.key else {
                return;
            };
            if le64(&packet, 40) != Some(connection.session) || !signed(&packet, &key) {
                return;
            }
            let _guard = shared.locks.namespace.lock().unwrap();
            if let Some((async_id, cancel)) = pending
                .entries
                .lock()
                .unwrap()
                .get(&le64(&packet, 24).unwrap())
            {
                if le32(&packet, 16).unwrap_or(0) & 2 == 0 || le64(&packet, 32) == Some(*async_id) {
                    cancel.store(true, Ordering::Release);
                }
            }
            continue;
        }
        if spans.len() > 64 {
            return;
        }
        if spans.len() != 1
            && spans
                .iter()
                .any(|(start, _)| le16(&packet[*start..], 12) == Some(2))
        {
            return;
        }
        let mut staged = BTreeSet::new();
        let mut total = 0u32;
        let mut response_budget = 0usize;
        for &(start, end) in &spans {
            let part = &packet[start..end];
            if let Some(key) = connection.key {
                if !signed(part, &key) {
                    return;
                }
            }
            response_budget = match response_budget.checked_add(response_bound(part)) {
                Some(n) if n <= MAX_COMPOUND_RESPONSE => n,
                _ => return,
            };
            let charge = u32::from(le16(part, 6).unwrap_or(0).max(1));
            total = match total.checked_add(charge) {
                Some(n) => n,
                None => return,
            };
            let id = le64(part, 24).unwrap();
            let Some(end) = id.checked_add(u64::from(charge)) else {
                return;
            };
            if id < connection.credit_start || end > connection.credit_end {
                return;
            }
            for number in id..end {
                if connection.consumed.contains(&number) || !staged.insert(number) {
                    return;
                }
            }
        }
        if total > connection.credits {
            return;
        }
        connection.credits -= total;
        connection.consumed.extend(staged);
        while connection.consumed.remove(&connection.credit_start) {
            connection.credit_start += 1;
        }
        let standalone = spans.len() == 1;
        let mut waits = Vec::new();
        let mut out = Vec::new();
        let members = spans.len();
        let mut chain_session = 0;
        let mut chain_tree = 0;
        let mut chain_handle = None;
        let mut chain_failed = false;
        for (index, (start, end)) in spans.into_iter().enumerate() {
            let original = &packet[start..end];
            let generation = shared.locks.generation();
            let related = le32(original, 16).unwrap() & 4 != 0;
            let mut resolved = original.to_vec();
            if related {
                if index == 0 {
                    return;
                }
                if let Some(key) = connection.key {
                    if !signed(original, &key) {
                        return;
                    }
                    put64(&mut resolved, 40, chain_session);
                    put32(&mut resolved, 36, chain_tree);
                    let at = match le16(&resolved, 12).unwrap() {
                        6 | 7 | 10 | 11 | 14 => Some(72),
                        8 | 9 | 17 => Some(80),
                        16 => Some(88),
                        _ => None,
                    };
                    if let (Some(at), Some(handle)) = (at, chain_handle) {
                        if le64(&resolved, at) == Some(u64::MAX)
                            && le64(&resolved, at + 8) == Some(u64::MAX)
                        {
                            put64(&mut resolved, at, handle);
                            put64(&mut resolved, at + 8, handle);
                        }
                    }
                    sign(&mut resolved, &key);
                } else {
                    return;
                }
            } else {
                chain_failed = false;
                chain_handle = None;
            }
            let mut reply = if related && chain_failed {
                response(
                    &resolved,
                    INVALID,
                    &error_body(),
                    chain_session,
                    chain_tree,
                    connection.key.as_ref(),
                    1,
                )
            } else {
                let Ok(reply) = connection.request(&resolved, &shared) else {
                    return;
                };
                reply
            };
            if standalone {
                let command = le16(&resolved, 12).unwrap();
                let status = le32(&reply, 8).unwrap();
                let tree = le32(&resolved, 36).unwrap();
                let kind = match (command, status, connection.trees.get(&tree)) {
                    (
                        10,
                        0xc0000055,
                        Some(Tree {
                            export: Some(_),
                            files,
                        }),
                    ) => match files.lock_plan(&resolved[64..]) {
                        Ok((node, owner, elements, false)) => Some(WaitKind::Lock {
                            node,
                            owner,
                            elements,
                        }),
                        _ => None,
                    },
                    (
                        15,
                        NOT_SUPPORTED,
                        Some(Tree {
                            export: Some(_),
                            files,
                        }),
                    ) => match files.notify_node(&resolved[64..]) {
                        Ok((node, owner, export, directory, filter, tree)) => {
                            Some(WaitKind::Notify {
                                node,
                                owner,
                                generation,
                                export,
                                directory,
                                filter,
                                tree,
                            })
                        }
                        Err(error) => {
                            let credits = le16(&reply, 14).unwrap();
                            reply = response(
                                &resolved,
                                error,
                                &error_body(),
                                connection.session,
                                tree,
                                connection.key.as_ref(),
                                credits,
                            );
                            None
                        }
                    },
                    _ => None,
                };
                if let (Some(kind), Some(key)) = (kind, connection.key) {
                    let message = le64(&resolved, 24).unwrap();
                    let canceled = Arc::new(AtomicBool::new(false));
                    let mut entries = pending.entries.lock().unwrap();
                    if entries.contains_key(&message) {
                        return;
                    }
                    let permit = if entries.len() < 8 {
                        Slot::acquire(&shared.pending_workers, MAX_PENDING_WORKERS)
                    } else {
                        None
                    };
                    match permit {
                        None => {
                            let credits = le16(&reply, 14).unwrap();
                            reply = response(
                                &resolved,
                                0xc000009a,
                                &error_body(),
                                connection.session,
                                tree,
                                Some(&key),
                                credits,
                            );
                        }
                        Some(permit) => {
                            let async_id = shared.locks.allocate();
                            entries.insert(message, (async_id, Arc::clone(&canceled)));
                            drop(entries);
                            put32(&mut reply, 8, 0x103);
                            mark_async(&mut reply, async_id, &key);
                            waits.push(WaitRequest {
                                message,
                                async_id,
                                request: resolved[..64].to_vec(),
                                key,
                                kind,
                                canceled,
                                _slot: permit,
                            });
                        }
                    }
                }
            }
            if let Some(trace) = &mut wire_trace {
                trace.exchange(&resolved, &reply);
            }
            chain_session = le64(&reply, 40).unwrap();
            chain_tree = le32(&reply, 36).unwrap();
            let status = le32(&reply, 8).unwrap();
            if status & 0xc0000000 == 0xc0000000 && status != MORE {
                chain_failed = true;
            }
            if status == 0 && le16(&resolved, 12) == Some(5) && reply.len() >= 144 {
                chain_handle = le64(&reply, 128);
            }
            if index + 1 < members {
                let padded = (reply.len() + 7) & !7;
                reply.resize(padded, 0);
                put32(&mut reply, 20, padded as u32);
                if let Some(key) = connection.key {
                    if le32(&reply, 16).unwrap() & 8 != 0 {
                        sign(&mut reply, &key);
                    }
                }
            }
            if out
                .len()
                .checked_add(reply.len())
                .is_none_or(|n| n > response_budget)
            {
                return;
            }
            out.extend(reply);
        }
        if let Some(trace) = &mut wire_trace {
            trace.frame("sent", &out);
        }
        if send_frame(
            &mut output.lock().unwrap(),
            &out,
            &shared.stop,
            &pending.closed,
        )
        .is_err()
        {
            break;
        }
        if le16(&out, 12) == Some(2) && le32(&out, 8) == Some(0) {
            shared.probe_logoff.store(true, Ordering::Release);
            break;
        }
        for wait in waits {
            let state = Arc::clone(&shared);
            let writer = Arc::clone(&output);
            let entries = Arc::clone(&pending.entries);
            let closed = Arc::clone(&pending.closed);
            match thread::Builder::new()
                .spawn(move || wait_request(wait, state, writer, entries, closed))
            {
                Ok(worker) => pending.workers.push(worker),
                Err(_) => return,
            }
        }
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;
    use std::sync::mpsc;

    fn socket_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, _) = listener.accept().unwrap();
        (stream, peer)
    }

    #[test]
    fn read_response_budget_covers_full_supported_read() {
        let mut request = vec![0; 112];
        put16(&mut request, 12, 8);
        put32(&mut request, 68, MAX_FRAME as u32);
        assert!(response_bound(&request) >= MAX_FRAME + 80);
    }

    #[test]
    fn pending_cleanup_interrupts_a_blocked_writer() {
        let (stream, peer) = socket_pair();
        stream
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let shutdown_stream = stream.try_clone().unwrap();
        let output = Arc::new(Mutex::new(stream));
        let writer_output = Arc::clone(&output);
        let closed = Arc::new(AtomicBool::new(false));
        let writer_closed = Arc::clone(&closed);
        let (started, ready) = mpsc::channel();
        let writer = thread::spawn(move || {
            let mut stream = writer_output.lock().unwrap();
            let block = [0; 64 * 1024];
            started.send(()).unwrap();
            let stop = AtomicBool::new(false);
            while write_interruptible(&mut stream, &block, &stop, &writer_closed).is_ok() {}
        });
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(350));
        assert!(!writer.is_finished());

        let pending = PendingSet {
            entries: Arc::new(Mutex::new(HashMap::new())),
            workers: vec![writer],
            closed,
            shutdown_stream,
        };
        let (finished, done) = mpsc::channel();
        let cleanup = thread::spawn(move || {
            drop(pending);
            let _ = finished.send(());
        });
        let result = done.recv_timeout(Duration::from_secs(1));
        drop(peer);
        cleanup.join().unwrap();
        assert!(
            result.is_ok(),
            "pending cleanup waited for a blocked writer"
        );
    }

    #[test]
    fn blocked_write_checks_stop_without_socket_shutdown() {
        let (mut stream, peer) = socket_pair();
        stream
            .set_write_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (started, ready) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let worker = thread::spawn(move || {
            let block = [0; 64 * 1024];
            let closed = AtomicBool::new(false);
            started.send(()).unwrap();
            while write_interruptible(&mut stream, &block, &worker_stop, &closed).is_ok() {}
            let _ = finished.send(());
        });
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(350));
        assert!(matches!(done.try_recv(), Err(mpsc::TryRecvError::Empty)));
        stop.store(true, Ordering::Release);
        let result = done.recv_timeout(Duration::from_secs(1));
        drop(peer);
        worker.join().unwrap();
        assert!(result.is_ok(), "write ignored the server stop flag");
    }

    #[test]
    fn read_checks_stop_without_socket_shutdown() {
        let (mut stream, peer) = socket_pair();
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let (started, ready) = mpsc::channel();
        let (finished, done) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut header = [0; 4];
            started.send(()).unwrap();
            if !worker_stop.load(Ordering::Acquire) {
                let _ = read_deadline(
                    &mut stream,
                    &mut header,
                    Some(std::time::Instant::now() + Duration::from_secs(10)),
                    &worker_stop,
                );
            }
            let _ = finished.send(());
        });
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Release);
        let result = done.recv_timeout(Duration::from_secs(1));
        drop(peer);
        worker.join().unwrap();
        assert!(result.is_ok(), "read ignored the server stop flag");
    }
}

#[cfg(all(test, windows))]
mod inheritance_tests {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetHandleInformation(object: *mut std::ffi::c_void, flags: *mut u32) -> i32;
    }

    fn inherits(socket: &TcpStream) -> bool {
        use std::os::windows::io::AsRawSocket;
        let mut flags = 0u32;
        let handle = socket.as_raw_socket() as usize as *mut std::ffi::c_void;
        assert_ne!(unsafe { GetHandleInformation(handle, &mut flags) }, 0);
        flags & 0x1 != 0
    }

    /// Kills and reaps the child on every exit path, including a failed assertion.
    struct KillOnDrop(std::process::Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Measured on Rust 1.97.1, windows-2025: `accept` returns a non-inheritable socket.
    #[test]
    fn accepted_socket_is_not_inheritable() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        assert!(!inherits(&accepted), "accepted socket is inheritable");
    }

    /// `clone_private` returns a socket that children do not inherit.
    #[test]
    fn private_clone_is_not_inheritable() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let clone = clone_private(&accepted).unwrap();
        assert!(!inherits(&clone), "private clone is inheritable");
    }

    /// A child spawned while the server holds clones must not keep the peer's connection open
    /// after the server drops its sockets.
    #[test]
    fn peer_sees_close_when_child_inherits_no_clone() {
        use std::process::{Command, Stdio};

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        // Can-fail control: with plain `try_clone`, the child inherits both copies and the peer
        // sees no close. The probe runs this test with STOOP_TEST_PLAIN_SMB_CLONE=1 and expects
        // it to fail with the message below.
        let plain = std::env::var_os("STOOP_TEST_PLAIN_SMB_CLONE").is_some();
        let copy = |socket: &TcpStream| {
            if plain {
                socket.try_clone().unwrap()
            } else {
                clone_private(socket).unwrap()
            }
        };
        let (first, second) = (copy(&accepted), copy(&accepted));
        let child = Command::new("cmd")
            .args(["/c", "ping", "-n", "9", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let _child = KillOnDrop(child);
        drop(accepted);
        drop(first);
        drop(second);
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut byte = [0u8; 1];
        match peer.read(&mut byte) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
                ) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                panic!("peer saw no close within 2 s: {error}")
            }
            other => panic!("peer read unexpected data or error: {other:?}"),
        }
    }
}

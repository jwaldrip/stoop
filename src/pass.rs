//! The framed protocol between a stoop command and its per-job pass relay.
//!
//! Every connection carries one request and one response. Frames are a four-byte
//! big-endian length followed by UTF-8 JSON. Blob payloads are unpadded base64url;
//! chunking keeps large output objects within the frame limit.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};

pub(crate) const MAX_FRAME: usize = 8 * 1024 * 1024;
pub(crate) const MAX_BLOB_CHUNK: usize = 2 * 1024 * 1024;
pub(crate) const MAX_BLOB_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PathEntry {
    pub path: String,
    pub listed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Pathset {
    pub id: String,
    pub paths: Vec<PathEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Probe {
    pub pathset: String,
    pub content: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Origin {
    pub run_id: String,
    pub run_attempt: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Envelope {
    pub key: String,
    pub signature: String,
    pub pathset: Pathset,
    pub content: String,
    /// Lowercase BLAKE3 hex of the serialized proof blob.
    pub proof_hash: String,
    pub created: u64,
    pub duration_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Pass {
    pub signature: String,
    pub proof_hash: String,
    pub origin: Origin,
    /// A contested pass must never be used, even if the index returned it.
    pub contested_by: Option<Origin>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Request {
    Pathsets {
        key: String,
    },
    Find {
        key: String,
        probes: Vec<Probe>,
    },
    Publish {
        envelope: Envelope,
    },
    Contradict {
        key: String,
        signature: String,
    },
    BlobGet {
        hash: String,
        offset: u64,
        length: u32,
    },
    /// Chunks for one hash are sent sequentially, from offset zero. The relay
    /// verifies the complete object's BLAKE3 before exposing it to the service.
    BlobPut {
        hash: String,
        offset: u64,
        total: u64,
        data: String,
    },
    Watch {
        key: String,
    },
    Unwatch {
        key: String,
    },
    /// Milliseconds from receipt, not an absolute wall-clock timestamp.
    Flush {
        deadline_ms: u64,
    },
    Stop,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Response {
    Pathsets {
        pathsets: Vec<Pathset>,
    },
    Found {
        passes: Vec<Pass>,
    },
    /// Accepted into the relay's bounded queue; flush reports delivery failures.
    Queued,
    Blob {
        hash: String,
        offset: u64,
        total: u64,
        data: String,
    },
    Flushed {
        published: u64,
        failed: u64,
    },
    Ok,
    Error {
        code: String,
        message: String,
    },
}

pub(crate) fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    let mut prefix = [0; 4];
    reader.read_exact(&mut prefix)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub(crate) fn write_frame<T: Serialize>(writer: &mut impl Write, value: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)
}

/// Encode one chunk using the unpadded URL-safe alphabet.
pub(crate) fn encode_chunk(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut text = String::with_capacity((bytes.len() * 4).div_ceil(3));
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        text.push(ALPHABET[((n >> 18) & 63) as usize] as char);
        text.push(ALPHABET[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            text.push(ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            text.push(ALPHABET[(n & 63) as usize] as char);
        }
    }
    text
}

/// Reject padding, noncanonical trailing bits and oversized chunks.
pub(crate) fn decode_chunk(text: &str) -> io::Result<Vec<u8>> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid blob chunk encoding");
    if text.len() % 4 == 1 || text.len() > (MAX_BLOB_CHUNK * 4).div_ceil(3) {
        return Err(invalid());
    }
    let mut result = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(invalid()),
        };
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            result.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 || result.len() > MAX_BLOB_CHUNK {
        return Err(invalid());
    }
    Ok(result)
}

#[cfg(unix)]
#[derive(Clone)]
pub(crate) struct Client {
    socket: std::path::PathBuf,
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) struct CallError {
    pub code: String,
    pub message: String,
}

#[cfg(unix)]
impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

#[cfg(unix)]
impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self {
            code: "unavailable".into(),
            message: error.to_string(),
        }
    }
}

#[cfg(unix)]
impl Client {
    pub(crate) fn configured() -> Option<Self> {
        if std::env::var("STOOP_PASS_MODE").as_deref() != Ok("on") {
            return None;
        }
        std::env::var_os("STOOP_PASS")
            .filter(|path| !path.is_empty())
            .map(|socket| Self {
                socket: socket.into(),
            })
    }

    fn call(
        &self,
        request: &Request,
        overall: Option<std::time::Instant>,
    ) -> Result<Response, CallError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let deadline = overall.map_or(deadline, |end| end.min(deadline));
        let response = exchange(&self.socket, request, deadline)?;
        match response {
            Response::Error { code, message } => Err(CallError { code, message }),
            other => Ok(other),
        }
    }

    pub(crate) fn pathsets(
        &self,
        key: &str,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<Pathset>, CallError> {
        match self.call(&Request::Pathsets { key: key.into() }, deadline)? {
            Response::Pathsets { pathsets } if pathsets.len() <= 16 => Ok(pathsets),
            _ => Err(invalid_response()),
        }
    }

    pub(crate) fn find(
        &self,
        key: &str,
        probes: Vec<Probe>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<Pass>, CallError> {
        match self.call(
            &Request::Find {
                key: key.into(),
                probes,
            },
            deadline,
        )? {
            Response::Found { passes } => Ok(passes),
            _ => Err(invalid_response()),
        }
    }

    pub(crate) fn publish(&self, envelope: Envelope) -> Result<(), CallError> {
        match self.call(&Request::Publish { envelope }, None)? {
            Response::Queued => Ok(()),
            _ => Err(invalid_response()),
        }
    }

    pub(crate) fn contradict(&self, key: &str, signature: &str) -> Result<(), CallError> {
        match self.call(
            &Request::Contradict {
                key: key.into(),
                signature: signature.into(),
            },
            None,
        )? {
            Response::Queued => Ok(()),
            _ => Err(invalid_response()),
        }
    }

    /// Transfer and validate an entire object without trusting the relay's bytes.
    pub(crate) fn get_blob(
        &self,
        hash: &str,
        out: &mut impl Write,
        deadline: Option<std::time::Instant>,
    ) -> Result<(), CallError> {
        if !valid_hash(hash) {
            return Err(invalid_response());
        }
        let mut offset = 0u64;
        let mut expected_total = None;
        let mut hasher = blake3::Hasher::new();
        loop {
            let response = self.call(
                &Request::BlobGet {
                    hash: hash.into(),
                    offset,
                    length: MAX_BLOB_CHUNK as u32,
                },
                deadline,
            )?;
            let Response::Blob {
                hash: got,
                offset: start,
                total,
                data,
            } = response
            else {
                return Err(invalid_response());
            };
            if got != hash
                || start != offset
                || total > MAX_BLOB_SIZE
                || expected_total.is_some_and(|old| old != total)
            {
                return Err(invalid_response());
            }
            expected_total = Some(total);
            let bytes = decode_chunk(&data)?;
            let end = offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(invalid_response)?;
            if end > total || (bytes.is_empty() && end != total) {
                return Err(invalid_response());
            }
            hasher.update(&bytes);
            out.write_all(&bytes)?;
            offset = end;
            if offset == total {
                if hasher.finalize().to_hex().as_str() != hash {
                    return Err(CallError {
                        code: "damaged".into(),
                        message: "blob hash mismatch".into(),
                    });
                }
                return Ok(());
            }
        }
    }

    /// The relay verifies the hash before it publishes the completed object.
    pub(crate) fn put_blob(
        &self,
        hash: &str,
        size: u64,
        input: &mut impl Read,
    ) -> Result<(), CallError> {
        if !valid_hash(hash) || size > MAX_BLOB_SIZE {
            return Err(CallError {
                code: "too_large".into(),
                message: "invalid or oversized blob".into(),
            });
        }
        let mut offset = 0u64;
        let mut buffer = vec![0; MAX_BLOB_CHUNK];
        loop {
            let count = (size - offset).min(MAX_BLOB_CHUNK as u64) as usize;
            input.read_exact(&mut buffer[..count])?;
            let request = Request::BlobPut {
                hash: hash.into(),
                offset,
                total: size,
                data: encode_chunk(&buffer[..count]),
            };
            if !matches!(self.call(&request, None)?, Response::Ok) {
                return Err(invalid_response());
            }
            offset += count as u64;
            if offset == size {
                return Ok(());
            }
        }
    }
}

#[cfg(unix)]
fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[cfg(unix)]
fn invalid_response() -> CallError {
    CallError {
        code: "invalid".into(),
        message: "invalid relay response".into(),
    }
}

#[cfg(unix)]
pub(crate) fn exchange(
    socket: &std::path::Path,
    request: &Request,
    deadline: std::time::Instant,
) -> io::Result<Response> {
    let stream = connect(socket, deadline)?;
    let mut stream = DeadlineStream { stream, deadline };
    write_frame(&mut stream, request)?;
    read_frame(&mut stream)
}

#[cfg(unix)]
struct DeadlineStream {
    stream: std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
}

#[cfg(unix)]
impl DeadlineStream {
    fn remaining(&self) -> io::Result<std::time::Duration> {
        self.deadline
            .checked_duration_since(std::time::Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "relay deadline elapsed"))
    }

    fn wait(&self, events: libc::c_short) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        let mut fd = libc::pollfd {
            fd: self.stream.as_raw_fd(),
            events,
            revents: 0,
        };
        loop {
            let millis = self
                .remaining()?
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            // SAFETY: fd points to one initialized poll descriptor.
            let ready = unsafe { libc::poll(&mut fd, 1, millis) };
            if ready > 0 {
                return Ok(());
            }
            if ready == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay deadline elapsed",
                ));
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

#[cfg(unix)]
impl Read for DeadlineStream {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            self.remaining()?;
            match self.stream.read(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(libc::POLLIN)?
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
    }
}

#[cfg(unix)]
impl Write for DeadlineStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        loop {
            self.remaining()?;
            match self.stream.write(bytes) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.wait(libc::POLLOUT)?
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                result => return result,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(unix)]
fn connect(
    path: &std::path::Path,
    deadline: std::time::Instant,
) -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: zero is a valid initial representation of sockaddr_un.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid relay socket path",
        ));
    }
    addr.sun_family = libc::AF_UNIX as _;
    for (slot, byte) in addr.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as _;
    }
    let length = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        addr.sun_len = length as _;
    }
    // SAFETY: socket returns a fresh descriptor or an error.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is fresh and now owned by the UnixStream.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: fcntl only changes descriptor flags on this owned descriptor.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    stream.set_nonblocking(true)?;
    // SAFETY: addr is initialized, length describes it, and fd is an open Unix socket.
    let result =
        unsafe { libc::connect(fd, (&addr as *const libc::sockaddr_un).cast(), length as _) };
    if result < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        let mut pollfd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "relay deadline elapsed"))?;
            let millis = remaining
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32;
            // SAFETY: pollfd points to a valid single-element pollfd array.
            let ready = unsafe { libc::poll(&mut pollfd, 1, millis) };
            if ready == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "relay deadline elapsed",
                ));
            }
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if let Some(error) = stream.take_error()? {
                return Err(error);
            }
            break;
        }
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_round_trip_and_reject_noncanonical_input() {
        for bytes in [b"".as_slice(), b"f", b"fo", b"foo", b"\0\xff\x80"] {
            assert_eq!(decode_chunk(&encode_chunk(bytes)).unwrap(), bytes);
        }
        for invalid in ["A", "Zg=", "Zh", "Zg==", "+/8"] {
            assert!(decode_chunk(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn framed_messages_reject_invalid_lengths_and_json() {
        let mut frame = Vec::new();
        write_frame(&mut frame, &Request::Pathsets { key: "k".into() }).unwrap();
        assert!(
            matches!(read_frame::<Request>(&mut frame.as_slice()).unwrap(), Request::Pathsets { key } if key == "k")
        );
        assert!(read_frame::<Request>(&mut [0, 0, 0, 0].as_slice()).is_err());
        assert!(read_frame::<Request>(&mut u32::MAX.to_be_bytes().as_slice()).is_err());
        assert!(read_frame::<Request>(&mut [0, 0, 0, 1, b'{'].as_slice()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn exchange_round_trips_over_unix_socket() {
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, Instant};
        let root = std::env::temp_dir().join(format!("stoop-relay-e2e-{}-0", std::process::id()));
        let dir = root.join("stoop");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(2);
            let (mut stream, _) = loop {
                match listener.accept() {
                    Ok(client) => break client,
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("relay accept: {error}"),
                }
            };
            assert!(matches!(
                read_frame::<Request>(&mut stream).unwrap(),
                Request::Stop
            ));
            write_frame(&mut stream, &Response::Ok).unwrap();
        });
        let response = exchange(
            &path,
            &Request::Stop,
            Instant::now() + Duration::from_secs(5),
        );
        server.join().unwrap();
        assert!(matches!(response, Ok(Response::Ok)), "{response:?}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn reads_buffered_reply_after_peer_has_closed() {
        use std::os::unix::net::UnixListener;
        use std::sync::mpsc;
        use std::time::{Duration, Instant};
        let root = std::env::temp_dir().join(format!("stoop-closed-peer-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let (send, receive) = mpsc::sync_channel(1);
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            write_frame(&mut peer, &Response::Ok).unwrap();
            drop(peer);
            send.send(()).unwrap();
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let stream = connect(&path, deadline).unwrap();
        receive.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut stream = DeadlineStream { stream, deadline };
        let reply = read_frame::<Response>(&mut stream);
        server.join().unwrap();
        assert!(matches!(reply, Ok(Response::Ok)), "{reply:?}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn response_read_stops_at_absolute_deadline() {
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};
        let (client, _peer) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let mut stream = DeadlineStream {
            stream: client,
            deadline: start + Duration::from_millis(30),
        };
        let error = read_frame::<Response>(&mut stream).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }
}

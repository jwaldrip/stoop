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
    let mut text = String::with_capacity((bytes.len() * 4 + 2) / 3);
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
    if text.len() % 4 == 1 || text.len() > (MAX_BLOB_CHUNK * 4 + 2) / 3 {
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

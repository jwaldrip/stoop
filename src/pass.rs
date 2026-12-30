//! The framed protocol between a stoop command and its per-job pass relay.
//!
//! Every connection carries one request and one response. Frames are a four-byte
//! big-endian length followed by UTF-8 JSON. Blob payloads are unpadded base64url;
//! chunking keeps large output objects within the frame limit.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::time::{Duration, Instant};

// The integration runner also includes this module directly by path.
#[cfg(unix)]
#[path = "pass/receipt.rs"]
mod receipt;
#[cfg(unix)]
pub(crate) use receipt::*;

pub(crate) const MAX_RECEIPT_BYTES: usize = 16 * 1024;

pub(crate) const MAX_FRAME: usize = 8 * 1024 * 1024;
pub(crate) const MAX_BLOB_CHUNK: usize = 2 * 1024 * 1024;
pub(crate) const MAX_BLOB_SIZE: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_PUBLISH_HASHES_PER_PAGE: usize = 8192;
pub(crate) const MAX_PUBLISH_PAGES: usize = 64;
pub(crate) const MAX_PATHSETS_PER_PAGE: usize = 16;
pub(crate) const MAX_PATHSET_PAGES: usize = 64;
pub(crate) const MAX_CANDIDATES_PER_PAGE: usize = 16;
pub(crate) const MAX_CANDIDATE_PAGES: usize = 64;
pub(crate) const MAX_FIND_CANDIDATES: usize = 256;
pub(crate) const MAX_BATCH_KEYS: usize = 16;
pub(crate) const BATCH_UNSUPPORTED: &str = "pass service does not support batch lookups";
pub(crate) const UNSUPPORTED_REQUEST: &str = "relay does not support this request";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PathEntry {
    pub path: String,
    pub listed: bool,
    // Omit false to preserve the canonical bytes of pre-presence pathsets.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub presence: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Pathset {
    pub id: String,
    pub paths: Vec<PathEntry>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct PathsetRef {
    pub id: String,
    pub blob_hash: String,
}

#[cfg(unix)]
impl PathsetRef {
    pub(crate) fn valid(&self) -> bool {
        valid_hash(&self.blob_hash) && self.id.strip_prefix("ps-") == Some(self.blob_hash.as_str())
    }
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

#[cfg(unix)]
impl Origin {
    fn valid(&self) -> bool {
        let id = self.run_id.as_bytes();
        let decimal = !id.is_empty()
            && id.len() <= 20
            && id.iter().all(u8::is_ascii_digit)
            && id.iter().any(|byte| *byte != b'0');
        let uuid = id.len() == 36
            && id.iter().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    *byte == b'-'
                } else {
                    byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
                }
            });
        (decimal || uuid) && self.run_attempt > 0
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Envelope {
    pub key: String,
    pub signature: String,
    pub pathset: PathsetRef,
    pub content: String,
    /// Lowercase BLAKE3 hex of the serialized proof blob.
    pub proof_hash: String,
    pub created: u64,
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repair_logless: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Pass {
    pub signature: String,
    pub proof_hash: String,
    pub origin: Origin,
    /// A contested pass must never be used, even if the index returned it.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub contested_by: Option<Origin>,
}

#[cfg(unix)]
impl Pass {
    pub(crate) fn valid(&self) -> bool {
        self.signature.strip_prefix("s-").is_some_and(valid_hash)
            && valid_hash(&self.proof_hash)
            && self.origin.valid()
            && self.contested_by.as_ref().is_none_or(Origin::valid)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrCheckout {
    pub sha: String,
    pub job_id: String,
}

#[cfg(unix)]
impl PrCheckout {
    fn valid(&self) -> bool {
        self.sha.len() == 40
            && self
                .sha
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && !self.job_id.starts_with('0')
            && self.job_id.bytes().all(|byte| byte.is_ascii_digit())
            && self.job_id.parse::<u64>().is_ok_and(|id| id > 0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Producer {
    origin: Origin,
    proof_hash: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pr_checkout: Option<PrCheckout>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reuse {
    pub origin: Origin,
    pub proof_hash: String,
    pub checkout: PrCheckout,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Witness {
    pub run_id: String,
    pub run_attempt: u64,
    pub sha: String,
    pub job_id: String,
}

#[cfg(unix)]
impl Witness {
    pub(crate) fn valid(&self) -> bool {
        Origin {
            run_id: self.run_id.clone(),
            run_attempt: self.run_attempt,
        }
        .valid()
            && !self.run_id.starts_with('0')
            && self.run_id.bytes().all(|b| b.is_ascii_digit())
            && self.run_id.parse::<u64>().is_ok_and(|id| id > 0)
            && self.sha.len() == 40
            && self
                .sha
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && !self.job_id.starts_with('0')
            && self.job_id.bytes().all(|b| b.is_ascii_digit())
            && self.job_id.parse::<u64>().is_ok_and(|id| id > 0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct Candidate {
    #[serde(flatten)]
    pub pass: Pass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness: Option<Witness>,
    pub pathset: PathsetRef,
    pub content: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub pr_checkout: Option<PrCheckout>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub recorded_checkout: Option<PrCheckout>,
    // A planner receipt must match the producer, even when it finished after
    // another runner published the same signature. All share the same veto.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub producers: Vec<Producer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reuses: Vec<Reuse>,
}

#[cfg(unix)]
impl Candidate {
    #[cfg(test)]
    pub(crate) fn evidence_for<'a>(
        &'a self,
        run_id: &'a str,
        run_attempt: u64,
    ) -> impl Iterator<Item = (&'a str, Option<&'a PrCheckout>)> {
        std::iter::once((
            &self.pass.origin,
            self.pass.proof_hash.as_str(),
            self.pr_checkout.as_ref(),
        ))
        .chain(
            self.producers
                .iter()
                .map(|p| (&p.origin, p.proof_hash.as_str(), p.pr_checkout.as_ref())),
        )
        .filter_map(move |(origin, hash, checkout)| {
            (self.pass.contested_by.is_none()
                && origin.run_id == run_id
                && origin.run_attempt == run_attempt)
                .then_some((hash, checkout))
        })
    }
}

#[derive(Deserialize)]
pub(crate) struct CandidatePage {
    pub candidates: Vec<Candidate>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CandidateQuery {
    pub key: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum KeyRefusal {
    Invalid,
    Unavailable,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BatchPage {
    pub candidates: Vec<Candidate>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub next_cursor: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BatchResult {
    pub key: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub cursor: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub page: Option<BatchPage>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_option"
    )]
    pub refusal: Option<KeyRefusal>,
}

#[cfg(unix)]
pub(crate) fn valid_queries(queries: &[CandidateQuery]) -> bool {
    (1..=MAX_BATCH_KEYS).contains(&queries.len())
        && queries.iter().enumerate().all(|(i, query)| {
            !query.key.is_empty()
                && query
                    .environment
                    .as_deref()
                    .is_none_or(|s| s.strip_prefix("je-").is_some_and(valid_hash))
                && query.cursor.as_deref().is_none_or(valid_candidate_cursor)
                && !queries[..i].iter().any(|other| other.key == query.key)
        })
}

#[cfg(unix)]
pub(crate) fn valid_batch(queries: &[CandidateQuery], results: &[BatchResult]) -> bool {
    results.len() == queries.len()
        && queries.iter().zip(results).all(|(query, result)| {
            result.key == query.key
                && result.cursor == query.cursor
                && match (&result.page, result.refusal) {
                    (Some(page), None) => valid_candidate_page(
                        &page.candidates,
                        query.cursor.as_deref(),
                        page.next_cursor.as_deref(),
                    ),
                    (None, Some(_)) => true,
                    _ => false,
                }
        })
}

fn deserialize_present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[cfg(unix)]
pub(crate) fn valid_candidate_cursor(cursor: &str) -> bool {
    cursor.strip_prefix("s-").is_some_and(valid_hash)
}

#[cfg(unix)]
pub(crate) fn valid_candidate_page(
    candidates: &[Candidate],
    cursor: Option<&str>,
    next_cursor: Option<&str>,
) -> bool {
    candidates.len() <= MAX_CANDIDATES_PER_PAGE
        && cursor.is_none_or(valid_candidate_cursor)
        && candidates.iter().all(|candidate| {
            candidate.pass.valid()
                && candidate.witness.as_ref().is_none_or(Witness::valid)
                && candidate.pr_checkout.as_ref().is_none_or(PrCheckout::valid)
                && candidate.recorded_checkout.as_ref().is_none_or(|recorded| {
                    recorded.valid()
                        && candidate
                            .pr_checkout
                            .as_ref()
                            .is_none_or(|pr| pr == recorded)
                })
                && (candidate.reuses.is_empty() || candidate.recorded_checkout.is_some())
                && candidate.producers.len() <= 7
                && candidate.producers.iter().all(|p| {
                    p.origin.valid()
                        && valid_hash(&p.proof_hash)
                        && p.pr_checkout.as_ref().is_none_or(PrCheckout::valid)
                })
                && candidate.reuses.len() <= 16
                && candidate.reuses.iter().enumerate().all(|(i, reuse)| {
                    reuse.origin.valid()
                        && reuse.origin.run_id.bytes().all(|b| b.is_ascii_digit())
                        && reuse.origin.run_id.parse::<u64>().is_ok_and(|id| id > 0)
                        && reuse.checkout.valid()
                        && reuse.proof_hash == candidate.pass.proof_hash
                        && !candidate.reuses[..i].iter().any(|other| {
                            other.origin == reuse.origin
                                && other.checkout.job_id == reuse.checkout.job_id
                        })
                })
                && candidate.pathset.valid()
                && candidate.content.strip_prefix("c-").is_some_and(valid_hash)
                && cursor.is_none_or(|before| candidate.pass.signature.as_str() > before)
        })
        && candidates
            .windows(2)
            .all(|pair| pair[0].pass.signature < pair[1].pass.signature)
        && next_cursor.is_none_or(|next| {
            valid_candidate_cursor(next)
                && cursor.is_none_or(|before| next > before)
                && candidates
                    .last()
                    .is_none_or(|last| last.pass.signature.as_str() <= next)
        })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FailureReason {
    Quota,
    TooLarge,
    Refused,
    Unavailable,
}

impl FailureReason {
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Quota => "pass service rate limit or pass store quota reached",
            Self::TooLarge => "pass blob exceeds 64 MiB",
            Self::Refused => "pass service refused a delivery",
            Self::Unavailable => "pass service unavailable",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct StageCount {
    pub retried: u64,
    pub failed: u64,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default)]
pub(crate) struct Stages {
    pub missing: StageCount,
    pub upload: StageCount,
    pub finalize: StageCount,
    pub publish: StageCount,
    pub contradict: StageCount,
}

impl Stages {
    pub(crate) fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    pub(crate) fn counts(&self) -> [(&'static str, &StageCount); 5] {
        [
            ("missing", &self.missing),
            ("upload", &self.upload),
            ("finalize", &self.finalize),
            ("publish", &self.publish),
            ("contradict", &self.contradict),
        ]
    }

    // Snapshots from the same instance take maxima; independent work adds.
    pub(crate) fn merge(&mut self, other: &Self, combine: fn(u64, u64) -> u64) {
        for (current, incoming) in [
            (&mut self.missing, &other.missing),
            (&mut self.upload, &other.upload),
            (&mut self.finalize, &other.finalize),
            (&mut self.publish, &other.publish),
            (&mut self.contradict, &other.contradict),
        ] {
            current.retried = combine(current.retried, incoming.retried);
            current.failed = combine(current.failed, incoming.failed);
        }
    }
}

/// Cumulative delivery counts from one relay process.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct FlushSnapshot {
    pub instance_id: String,
    pub publish_queued: u64,
    pub published: u64,
    pub publish_failed: u64,
    pub failed: u64,
    pub pending: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<FailureReason>,
    #[serde(default, skip_serializing_if = "Stages::is_zero")]
    pub stages: Stages,
}

impl FlushSnapshot {
    pub(crate) fn valid(&self) -> bool {
        valid_instance(&self.instance_id)
            && self
                .published
                .checked_add(self.publish_failed)
                .is_some_and(|done| {
                    done <= self.publish_queued && self.publish_queued - done <= self.pending
                })
            && self.publish_failed <= self.failed
            && self.stages.publish.failed <= self.publish_failed
            && self
                .stages
                .counts()
                .iter()
                .map(|(_, count)| u128::from(count.failed))
                .sum::<u128>()
                <= u128::from(self.failed)
            && (self.failure_reason.is_none() || self.failed > 0)
    }
}

pub(crate) fn valid_instance(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(crate) enum Request {
    #[cfg(unix)]
    Receipt {
        receipt: JobReceipt,
        deadline_ms: u64,
    },
    #[cfg(unix)]
    Receipts {
        jobs: Vec<ReceiptId>,
        deadline_ms: u64,
    },
    Pathsets {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    Candidates {
        key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cursor: Option<String>,
    },
    BatchCandidates {
        queries: Vec<CandidateQuery>,
        deadline_ms: u64,
    },
    Find {
        key: String,
        probes: Vec<Probe>,
    },
    Use {
        key: String,
        signature: String,
        proof_hash: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        replay: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        environment: Option<String>,
    },
    Publish {
        publication_id: String,
        envelope: Envelope,
        offset: u32,
        total: u32,
        required_blobs: Vec<String>,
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
    /// The public key signed passes are encrypted to.
    SignedRecipient,
    /// Decrypt one signed pass record. The relay holds the only secret.
    OpenSigned {
        repository: String,
        reference: String,
        sealed: String,
    },
    /// Milliseconds from receipt, not an absolute wall-clock timestamp.
    Flush {
        deadline_ms: u64,
    },
    Stop,
    #[serde(other)]
    Unsupported,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Response {
    #[cfg(unix)]
    Receipts {
        results: Vec<ReceiptRecord>,
    },
    Pathsets {
        pathsets: Vec<PathsetRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_cursor: Option<String>,
    },
    Candidates {
        candidates: Vec<Candidate>,
        #[serde(deserialize_with = "deserialize_required_option")]
        next_cursor: Option<String>,
    },
    BatchCandidates {
        results: Vec<BatchResult>,
    },
    Found {
        passes: Vec<Pass>,
    },
    /// Accepted into the relay's bounded queue; flush reports delivery failures.
    Queued {
        instance_id: String,
    },
    ReplayQueued {
        instance_id: String,
    },
    Blob {
        hash: String,
        offset: u64,
        total: u64,
        data: String,
    },
    Flushed {
        #[serde(flatten)]
        snapshot: FlushSnapshot,
    },
    SignedRecipient {
        recipient: String,
    },
    Opened {
        plaintext: String,
    },
    Ok,
    Error {
        code: String,
        message: String,
    },
}

pub(crate) fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<T> {
    read_frame_or_eof(reader)?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
}

// A legacy relay closes on an unknown operation. Only an EOF before the
// first byte is that compatibility signal; a truncated frame is an error.
fn read_frame_or_eof<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<Option<T>> {
    let mut prefix = [0; 4];
    let read = loop {
        match reader.read(&mut prefix) {
            Ok(0) => return Ok(None),
            Ok(n) => break n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    };
    reader.read_exact(&mut prefix[read..])?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid frame length",
        ));
    }
    let mut bytes = vec![0; len];
    reader.read_exact(&mut bytes)?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Unsupported {
    // Only the planner knows whether a previous batch already succeeded.
    LegacyEof,
    Relay,
    Service,
}

#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum BatchError {
    Unsupported(Unsupported),
    Call(CallError),
}

#[cfg(unix)]
impl From<io::Error> for BatchError {
    fn from(error: io::Error) -> Self {
        Self::Call(if error.kind() == io::ErrorKind::InvalidData {
            invalid_response()
        } else {
            CallError::from(error)
        })
    }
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
const CALL_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(unix)]
#[derive(Clone, Copy)]
enum CandidateRead {
    Lookup,
    #[cfg(any(target_os = "linux", test))]
    Watch,
}

// Spread competing jobs across the next second of refills (30/s). Leave
// enough of the original call budget for another round trip at the same cost.
#[cfg(unix)]
pub(crate) fn pause_for_batch_retry(start: Instant, end: Instant) -> bool {
    use ring::rand::SecureRandom;

    let end = end.min(start + CALL_TIMEOUT);
    if Instant::now() >= end {
        return false;
    }
    let mut bytes = [0; 4];
    if ring::rand::SystemRandom::new().fill(&mut bytes).is_err() {
        return false;
    }
    let wait = Duration::from_micros(100_000 + u64::from(u32::from_ne_bytes(bytes)) % 900_000);
    let now = Instant::now();
    let expected = now.duration_since(start);
    if end.saturating_duration_since(now) <= wait + expected {
        return false;
    }
    std::thread::sleep(wait);
    Instant::now() < end
}

#[cfg(unix)]
impl CandidateRead {
    fn page<T>(
        self,
        overall: Option<Instant>,
        mut read: impl FnMut(Instant) -> Result<T, CallError>,
    ) -> Result<T, CallError> {
        let start = Instant::now();
        let end = overall.map_or(start + CALL_TIMEOUT, |d| d.min(start + CALL_TIMEOUT));
        let mut refused = match read(end) {
            Err(err) if matches!(self, Self::Lookup) && err.code == "rate_limited" => err,
            result => return result,
        };

        if !pause_for_batch_retry(start, end) {
            return Err(refused);
        }
        match read(end) {
            // An authentication failure must still prevent publication.
            Err(err) if err.code == "unauthenticated" => Err(err),
            Err(err) => {
                // Preserve the throttle for the planner's circuit breaker.
                refused.message = if err.code == "rate_limited" {
                    "pass service rate limit exceeded after one retry".into()
                } else {
                    "pass service rate limit exceeded; retry failed".into()
                };
                Err(refused)
            }
            ok => ok,
        }
    }
}

/// The socket of the relay stoop attached to by itself, set by the commands that share passes.
/// A function, so this protocol module depends on nothing else in the program.
#[cfg(unix)]
pub(crate) static ATTACHED_RELAY: std::sync::OnceLock<fn() -> Option<std::path::PathBuf>> =
    std::sync::OnceLock::new();

/// Set when this process gave up on optional sharing: no relay is configured after that.
#[cfg(unix)]
pub(crate) static SHARING_DROPPED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
impl Client {
    /// The relay `STOOP_PASS_MODE=on` names, or the one stoop attached to by itself.
    pub(crate) fn configured() -> Option<Self> {
        if SHARING_DROPPED.load(std::sync::atomic::Ordering::Acquire) {
            return None;
        }
        let socket = if std::env::var("STOOP_PASS_MODE").as_deref() == Ok("on") {
            std::env::var_os("STOOP_PASS")
                .filter(|path| !path.is_empty())
                .map(std::path::PathBuf::from)
        } else {
            ATTACHED_RELAY.get().and_then(|attached| attached())
        };
        socket.map(|socket| Self { socket })
    }

    #[cfg(test)]
    pub(crate) fn for_test(socket: std::path::PathBuf) -> Self {
        Self { socket }
    }

    fn call<T: Serialize>(
        &self,
        request: &T,
        overall: Option<std::time::Instant>,
    ) -> Result<Response, CallError> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        self.call_until(request, overall.map_or(deadline, |end| end.min(deadline)))
    }

    fn call_until<T: Serialize>(
        &self,
        request: &T,
        deadline: Instant,
    ) -> Result<Response, CallError> {
        let response = exchange(&self.socket, request, deadline)?;
        match response {
            Response::Error { code, message } => Err(CallError { code, message }),
            other => Ok(other),
        }
    }

    fn candidate_page(
        &self,
        key: &str,
        cursor: Option<&str>,
        deadline: Instant,
    ) -> Result<CandidatePage, CallError> {
        #[derive(Serialize)]
        struct CandidateRequest<'a> {
            op: &'static str,
            key: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            cursor: Option<&'a str>,
        }
        let response = self.call_until(
            &CandidateRequest {
                op: "candidates",
                key,
                cursor,
            },
            deadline,
        )?;
        let Response::Candidates {
            candidates,
            next_cursor,
        } = response
        else {
            return Err(invalid_response());
        };
        if !valid_candidate_page(&candidates, cursor, next_cursor.as_deref()) {
            return Err(invalid_response());
        }
        Ok(CandidatePage {
            candidates,
            next_cursor,
        })
    }

    pub(crate) fn signed_recipient(&self, deadline: Instant) -> Option<String> {
        match self.call_until(&Request::SignedRecipient, deadline) {
            Ok(Response::SignedRecipient { recipient }) => Some(recipient),
            _ => None,
        }
    }

    pub(crate) fn open_signed(
        &self,
        repository: &str,
        reference: &str,
        sealed: &[u8],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        let request = Request::OpenSigned {
            repository: repository.to_owned(),
            reference: reference.to_owned(),
            sealed: encode_chunk(sealed),
        };
        match self.call_until(&request, deadline) {
            Ok(Response::Opened { plaintext }) => decode_chunk(&plaintext).ok(),
            _ => None,
        }
    }

    pub(crate) fn batch_candidates(
        &self,
        queries: &[CandidateQuery],
        deadline: Option<Instant>,
    ) -> Result<Vec<BatchResult>, BatchError> {
        #[derive(Serialize)]
        struct BatchRequest<'a> {
            op: &'static str,
            queries: &'a [CandidateQuery],
            deadline_ms: u64,
        }
        // Reject extra fields on these envelopes without tightening the
        // older, extensible response types (in particular flush snapshots).
        #[derive(Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
        enum Reply {
            BatchCandidates { results: Vec<BatchResult> },
            Error { code: String, message: String },
        }

        if !valid_queries(queries) {
            return Err(BatchError::Call(invalid_response()));
        }
        // The planner, not this transport, can narrow a refused batch to the
        // demanded key. Account for the connection before sending its budget.
        let start = Instant::now();
        let limit = start + CALL_TIMEOUT;
        let end = deadline.map_or(limit, |d| d.min(limit));
        if end <= start {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        let mut stream = connect_until(&self.socket, end)?;
        let deadline_ms = end.saturating_duration_since(Instant::now()).as_millis() as u64;
        if deadline_ms == 0 {
            return Err(io::Error::from(io::ErrorKind::TimedOut).into());
        }
        let request = BatchRequest {
            op: "batch_candidates",
            queries,
            deadline_ms,
        };
        write_frame_until(&mut stream, &request, end)?;
        let reply = read_frame_or_eof(&mut DeadlineStream {
            stream: &mut stream,
            deadline: end,
        })?;
        match reply {
            None => Err(BatchError::Unsupported(Unsupported::LegacyEof)),
            Some(Reply::Error { code, message }) if code == "unsupported" => {
                Err(BatchError::Unsupported(if message == BATCH_UNSUPPORTED {
                    Unsupported::Service
                } else {
                    Unsupported::Relay
                }))
            }
            Some(Reply::Error { code, .. })
                if matches!(
                    code.as_str(),
                    "unauthenticated"
                        | "invalid"
                        | "unavailable"
                        | "admission_limited"
                        | "rate_limited"
                        | "too_large"
                ) =>
            {
                Err(BatchError::Call(CallError {
                    code,
                    message: "batch candidate lookup failed".into(),
                }))
            }
            Some(Reply::BatchCandidates { results }) if valid_batch(queries, &results) => {
                Ok(results)
            }
            _ => Err(BatchError::Call(invalid_response())),
        }
    }

    pub(crate) fn preflight(
        &self,
        key: &str,
        deadline: Option<Instant>,
    ) -> Result<CandidatePage, CallError> {
        CandidateRead::Lookup.page(deadline, |end| self.candidate_page(key, None, end))
    }

    #[allow(dead_code)] // Used by the shared-pass consumer in the companion core change.
    pub(crate) fn candidates(
        &self,
        key: &str,
        deadline: Option<Instant>,
    ) -> Result<Vec<Candidate>, CallError> {
        self.candidates_from(key, self.preflight(key, deadline)?, deadline)
    }

    pub(crate) fn candidates_from(
        &self,
        key: &str,
        first: CandidatePage,
        deadline: Option<Instant>,
    ) -> Result<Vec<Candidate>, CallError> {
        self.scan_candidates(key, first, deadline, CandidateRead::Lookup)
    }

    // The watcher already polls. A throttle should shed this poll's work.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn watch_candidates(
        &self,
        key: &str,
        deadline: Instant,
    ) -> Result<Vec<Candidate>, CallError> {
        let first =
            CandidateRead::Watch.page(Some(deadline), |end| self.candidate_page(key, None, end))?;
        self.scan_candidates(key, first, Some(deadline), CandidateRead::Watch)
    }

    fn scan_candidates(
        &self,
        key: &str,
        first: CandidatePage,
        deadline: Option<Instant>,
        read: CandidateRead,
    ) -> Result<Vec<Candidate>, CallError> {
        // Page one already passed the same cursor and row checks as every
        // continuation. Count it against the cap, including an empty page.
        let mut all = first.candidates;
        let mut cursor = first.next_cursor;
        for _ in 1..MAX_CANDIDATE_PAGES {
            let Some(after) = cursor else {
                return Ok(all);
            };
            let page = read.page(deadline, |end| self.candidate_page(key, Some(&after), end))?;
            all.extend(page.candidates);
            cursor = page.next_cursor;
        }
        if cursor.is_none() {
            return Ok(all);
        }
        Err(CallError {
            code: "too_large".into(),
            message: "pass candidate page limit exceeded".into(),
        })
    }

    pub(crate) fn find(
        &self,
        key: &str,
        probes: Vec<Probe>,
        deadline: Option<std::time::Instant>,
    ) -> Result<Vec<Pass>, CallError> {
        #[derive(Serialize)]
        struct FindPage<'a> {
            op: &'static str,
            key: &'a str,
            probes: &'a [Probe],
        }
        if probes.len() > MAX_PATHSETS_PER_PAGE * MAX_PATHSET_PAGES {
            return Err(invalid_response());
        }
        let mut all = Vec::new();
        for page in probes.chunks(MAX_PATHSETS_PER_PAGE) {
            let request = FindPage {
                op: "find",
                key,
                probes: page,
            };
            match self.call(&request, deadline)? {
                Response::Found { passes } if passes.iter().all(Pass::valid) => {
                    if passes.len() > MAX_FIND_CANDIDATES - all.len() {
                        return Err(CallError {
                            code: "too_large".into(),
                            message: "pass candidate limit exceeded".into(),
                        });
                    }
                    all.extend(passes);
                }
                _ => return Err(invalid_response()),
            }
        }
        Ok(all)
    }

    pub(crate) fn publish(
        &self,
        envelope: Envelope,
        required_blobs: Vec<String>,
        deadline: Option<std::time::Instant>,
    ) -> Result<String, CallError> {
        use ring::rand::SecureRandom;
        use std::fmt::Write as _;
        #[derive(Serialize)]
        struct Page<'a> {
            op: &'static str,
            publication_id: &'a str,
            envelope: &'a Envelope,
            offset: u32,
            total: u32,
            required_blobs: &'a [String],
        }
        if required_blobs.is_empty()
            || required_blobs.len() > MAX_PUBLISH_HASHES_PER_PAGE * MAX_PUBLISH_PAGES
            || required_blobs.iter().any(|hash| !valid_hash(hash))
            || required_blobs.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(CallError {
                code: "too_large".into(),
                message: "invalid or oversized publish dependency list".into(),
            });
        }
        let mut random = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| CallError {
                code: "unavailable".into(),
                message: "cannot create publication ID".into(),
            })?;
        let mut publication_id = String::with_capacity(32);
        for byte in random {
            write!(&mut publication_id, "{byte:02x}").expect("writing to a string succeeds");
        }
        let total = required_blobs.len() as u32;
        for (number, page) in required_blobs
            .chunks(MAX_PUBLISH_HASHES_PER_PAGE)
            .enumerate()
        {
            let offset = number * MAX_PUBLISH_HASHES_PER_PAGE;
            let request = Page {
                op: "publish",
                publication_id: &publication_id,
                envelope: &envelope,
                offset: offset as u32,
                total,
                required_blobs: page,
            };
            match self.call(&request, deadline)? {
                Response::Ok if offset + page.len() < total as usize => {}
                Response::Queued { instance_id }
                    if offset + page.len() == total as usize && valid_instance(&instance_id) =>
                {
                    return Ok(instance_id);
                }
                _ => return Err(invalid_response()),
            }
        }
        Err(invalid_response())
    }

    /// Best effort: only wait for the local relay to accept the notice.
    pub(crate) fn record_use(
        &self,
        key: &str,
        signature: &str,
        proof_hash: &str,
    ) -> Result<(), CallError> {
        self.notify_use(key, signature, proof_hash, false, None)
            .map(|_| ())
    }

    pub(crate) fn record_use_with_environment(
        &self,
        key: &str,
        signature: &str,
        proof_hash: &str,
        environment: Option<String>,
    ) -> Result<(), CallError> {
        self.notify_use(key, signature, proof_hash, false, environment)
            .map(|_| ())
    }

    /// True only when the relay explicitly accepted a replay notification.
    #[cfg(test)]
    pub(crate) fn record_replay(
        &self,
        key: &str,
        signature: &str,
        proof_hash: &str,
    ) -> Result<bool, CallError> {
        self.notify_use(key, signature, proof_hash, true, None)
    }

    pub(crate) fn record_replay_with_environment(
        &self,
        key: &str,
        signature: &str,
        proof_hash: &str,
        environment: Option<String>,
    ) -> Result<bool, CallError> {
        self.notify_use(key, signature, proof_hash, true, environment)
    }

    fn notify_use(
        &self,
        key: &str,
        signature: &str,
        proof_hash: &str,
        replay: bool,
        environment: Option<String>,
    ) -> Result<bool, CallError> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(100);
        match self.call(
            &Request::Use {
                key: key.into(),
                signature: signature.into(),
                proof_hash: proof_hash.into(),
                replay,
                environment,
            },
            Some(deadline),
        )? {
            Response::Ok => Ok(false),
            Response::Queued { instance_id } if valid_instance(&instance_id) => Ok(false),
            Response::ReplayQueued { instance_id } if replay && valid_instance(&instance_id) => {
                Ok(true)
            }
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
            Response::Queued { instance_id } if valid_instance(&instance_id) => Ok(()),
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
        deadline: Option<std::time::Instant>,
    ) -> Result<(), CallError> {
        if !valid_hash(hash) {
            return Err(CallError {
                code: "invalid".into(),
                message: "invalid shared object hash".into(),
            });
        }
        if size > MAX_BLOB_SIZE {
            return Err(CallError {
                code: "too_large".into(),
                message: "shared object exceeds 64 MiB and is not shared yet".into(),
            });
        }
        let mut offset = 0u64;
        let mut buffer = vec![0; size.min(MAX_BLOB_CHUNK as u64) as usize];
        loop {
            let count = (size - offset).min(MAX_BLOB_CHUNK as u64) as usize;
            input.read_exact(&mut buffer[..count])?;
            let request = Request::BlobPut {
                hash: hash.into(),
                offset,
                total: size,
                data: encode_chunk(&buffer[..count]),
            };
            if !matches!(self.call(&request, deadline)?, Response::Ok) {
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
pub(crate) fn exchange<T: Serialize>(
    socket: &std::path::Path,
    request: &T,
    deadline: std::time::Instant,
) -> io::Result<Response> {
    let mut stream = connect_until(socket, deadline)?;
    write_frame_until(&mut stream, request, deadline)?;
    read_frame_until(&mut stream, deadline)
}

#[cfg(unix)]
pub(crate) fn read_frame_until<T: DeserializeOwned>(
    stream: &mut std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
) -> io::Result<T> {
    stream.set_nonblocking(true)?;
    read_frame(&mut DeadlineStream { stream, deadline })
}

#[cfg(unix)]
pub(crate) fn write_frame_until<T: Serialize>(
    stream: &mut std::os::unix::net::UnixStream,
    value: &T,
    deadline: std::time::Instant,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    write_frame(&mut DeadlineStream { stream, deadline }, value)
}

#[cfg(unix)]
struct DeadlineStream<'a> {
    stream: &'a mut std::os::unix::net::UnixStream,
    deadline: std::time::Instant,
}

#[cfg(unix)]
impl DeadlineStream<'_> {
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
impl Read for DeadlineStream<'_> {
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
impl Write for DeadlineStream<'_> {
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
#[derive(Clone, Copy, Debug)]
pub(crate) struct PeerCredentials {
    pub same_uid: bool,
    #[allow(dead_code)] // The relay uses this as staging metadata, never for authorization.
    pub pid: Option<i32>,
}

#[cfg(target_os = "linux")]
pub(crate) fn peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> io::Result<PeerCredentials> {
    use std::os::fd::AsRawFd;
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the descriptor, output storage and length are valid for getsockopt.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid relay peer credentials",
        ));
    }
    // SAFETY: getsockopt initialized the full credential structure.
    let credentials = unsafe { credentials.assume_init() };
    Ok(PeerCredentials {
        // SAFETY: geteuid reads the current process identity.
        same_uid: credentials.uid == unsafe { libc::geteuid() },
        pid: (credentials.pid > 0).then_some(credentials.pid),
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn peer_credentials(
    stream: &std::os::unix::net::UnixStream,
) -> io::Result<PeerCredentials> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    // SAFETY: the descriptor and output pointers are valid for getpeereid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: the descriptor, PID storage and length are valid for getsockopt.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut length,
        )
    };
    Ok(PeerCredentials {
        // SAFETY: geteuid reads the current process identity.
        same_uid: uid == unsafe { libc::geteuid() },
        pid: (result == 0 && length as usize == std::mem::size_of::<libc::pid_t>() && pid > 0)
            .then_some(pid),
    })
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub(crate) fn peer_credentials(
    _stream: &std::os::unix::net::UnixStream,
) -> io::Result<PeerCredentials> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "relay peer credentials are unavailable",
    ))
}

#[cfg(unix)]
fn require_same_uid(peer: PeerCredentials) -> io::Result<()> {
    if peer.same_uid {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "relay peer belongs to another user",
        ))
    }
}

/// Where the socket named by `path` really is. A Unix socket path holds about 100 bytes, which a
/// job directory under macOS's `TMPDIR` can pass, so a longer one is served from a short
/// directory in `/tmp` named for the long path's directory. The relay and its clients agree on
/// it from the path alone.
#[cfg(unix)]
pub(crate) fn socket_location(path: &std::path::Path) -> std::borrow::Cow<'_, std::path::Path> {
    use std::borrow::Cow;
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: zero is a valid initial representation of sockaddr_un.
    let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.as_os_str().len() < address.sun_path.len() {
        return Cow::Borrowed(path);
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Cow::Borrowed(path);
    };
    // Two spellings of one directory, as with macOS's `/var`, have one socket.
    let parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let hash = blake3::hash(parent.as_os_str().as_bytes()).to_hex();
    Cow::Owned(std::path::PathBuf::from(format!("/tmp/stoop-{uid}-s{}", &hash[..16])).join(name))
}

/// Whether `directory` is this user's own, closed to everyone else.
#[cfg(unix)]
pub(crate) fn private_to_this_user(directory: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(directory).is_ok_and(|meta| {
        // SAFETY: geteuid has no preconditions.
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0
    })
}

#[cfg(unix)]
pub(crate) fn connect_until(
    path: &std::path::Path,
    deadline: std::time::Instant,
) -> io::Result<std::os::unix::net::UnixStream> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixStream;
    let location = socket_location(path);
    // `/tmp` is everyone's: a short directory someone else made is not the relay's.
    if location.as_ref() != path && !location.parent().is_some_and(private_to_this_user) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no relay serves this socket path",
        ));
    }
    let bytes = location.as_os_str().as_bytes();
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
    require_same_uid(peer_credentials(&stream)?)?;
    Ok(stream)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[cfg(unix)]
    fn candidate_json(number: u64) -> serde_json::Value {
        let hash = format!("{number:064x}");
        serde_json::json!({
            "signature": format!("s-{hash}"),
            "proof_hash": hash,
            "origin": {"run_id": "42", "run_attempt": 1},
            "contested_by": null,
            "pathset": {"id": format!("ps-{hash}"), "blob_hash": hash},
            "content": format!("c-{hash}")
        })
    }

    #[cfg(unix)]
    #[test]
    fn receipt_selects_only_its_own_producers_under_one_contest() {
        let mut value = candidate_json(1);
        let hash = "b".repeat(64);
        value["pr_checkout"] = serde_json::json!({"sha":"a".repeat(40),"job_id":"1"});
        value["producers"] = serde_json::json!([
            {"origin":{"run_id":"43","run_attempt":2},"proof_hash":hash,
             "pr_checkout":{"sha":"b".repeat(40),"job_id":"2"}},
            {"origin":{"run_id":"43","run_attempt":2},"proof_hash":hash}
        ]);
        let mut row: Candidate = serde_json::from_value(value).unwrap();
        let valid = |row: &Candidate| valid_candidate_page(std::slice::from_ref(row), None, None);
        assert!(valid(&row));
        let primary = row.evidence_for("42", 1).next().unwrap();
        assert_eq!(primary.0, row.pass.proof_hash);
        assert_eq!(primary.1.unwrap().sha, "a".repeat(40));
        let alternate: Vec<_> = row.evidence_for("43", 2).collect();
        assert_eq!(alternate.len(), 2);
        assert_eq!(alternate[0].0, hash);
        assert_eq!(alternate[0].1.unwrap().job_id, "2");
        assert_eq!(alternate[1], (hash.as_str(), None));
        assert_eq!(row.evidence_for("43", 1).next(), None);
        row.pass.contested_by = Some(row.pass.origin.clone());
        assert_eq!(row.evidence_for("42", 1).next(), None);
        assert_eq!(row.evidence_for("43", 2).next(), None);
        row.producers[0].origin.run_attempt = 0;
        assert!(!valid(&row));
        row.producers[0].origin.run_attempt = 2;
        row.producers = vec![row.producers[0].clone(); 8];
        assert!(!valid(&row));
    }

    #[cfg(unix)]
    #[test]
    fn reuse_witnesses_are_bounded_and_bound_to_the_winning_record() {
        let mut row = candidate_json(1);
        let checkout = serde_json::json!({"sha": "a".repeat(40), "job_id": "10"});
        row["recorded_checkout"] = checkout.clone();
        row["reuses"] = serde_json::json!([{
            "origin": {"run_id": "43", "run_attempt": 2},
            "proof_hash": format!("{:064x}", 1),
            "checkout": {"sha": "b".repeat(40), "job_id": "11"}
        }]);
        let valid = |value| {
            serde_json::from_value::<Candidate>(value)
                .is_ok_and(|candidate| valid_candidate_page(&[candidate], None, None))
        };
        assert!(valid(row.clone()));
        let mut pr = row.clone();
        pr["pr_checkout"] = checkout;
        assert!(valid(pr.clone()));
        pr["pr_checkout"]["job_id"] = serde_json::json!("12");
        assert!(!valid(pr));
        let mut missing = row.clone();
        missing.as_object_mut().unwrap().remove("recorded_checkout");
        assert!(!valid(missing));
        let mut null = row.clone();
        null["recorded_checkout"] = serde_json::Value::Null;
        assert!(!valid(null));
        let mut wrong_hash = row.clone();
        wrong_hash["reuses"][0]["proof_hash"] = serde_json::json!("f".repeat(64));
        assert!(!valid(wrong_hash));
        let mut wrong_origin = row.clone();
        wrong_origin["reuses"][0]["origin"]["run_id"] =
            serde_json::json!("12345678-1234-1234-1234-123456789abc");
        assert!(!valid(wrong_origin));
        let mut duplicate = row.clone();
        duplicate["reuses"]
            .as_array_mut()
            .unwrap()
            .push(row["reuses"][0].clone());
        assert!(!valid(duplicate));
        let mut overflow = row.clone();
        overflow["reuses"] = serde_json::json!((1..=17)
            .map(|job| serde_json::json!({
                "origin": {"run_id": "43", "run_attempt": 2},
                "proof_hash": format!("{:064x}", 1),
                "checkout": {"sha": "b".repeat(40), "job_id": job.to_string()}
            }))
            .collect::<Vec<_>>());
        assert!(!valid(overflow));
        let mut legacy = row;
        legacy.as_object_mut().unwrap().remove("recorded_checkout");
        legacy.as_object_mut().unwrap().remove("reuses");
        assert!(valid(legacy));
    }

    #[cfg(unix)]
    #[test]
    fn checkout_metadata_requires_canonical_sha_and_job_id_on_each_producer() {
        let checkout = serde_json::json!({"sha":"a".repeat(40),"job_id":"18446744073709551615"});
        let mut row = candidate_json(1);
        row["pr_checkout"] = checkout.clone();
        row["producers"] = serde_json::json!([
            {"origin":{"run_id":"43","run_attempt":2},"proof_hash":"b".repeat(64),"pr_checkout":checkout}
        ]);
        let parse = |value| serde_json::from_value::<Candidate>(value);
        let candidate = parse(row.clone()).unwrap();
        assert!(valid_candidate_page(
            std::slice::from_ref(&candidate),
            None,
            None
        ));
        assert_eq!(serde_json::to_value(candidate).unwrap(), row);

        for invalid in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({"sha":"A".repeat(40),"job_id":"1"}),
            serde_json::json!({"sha":"a".repeat(39),"job_id":"1"}),
            serde_json::json!({"sha":"g".repeat(40),"job_id":"1"}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":1}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":""}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":"0"}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":"01"}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":"+1"}),
            serde_json::json!({"sha":"a".repeat(40),"job_id":"18446744073709551616"}),
        ] {
            for alternate in [false, true] {
                let mut value = row.clone();
                if alternate {
                    value["producers"][0]["pr_checkout"] = invalid.clone();
                } else {
                    value["pr_checkout"] = invalid.clone();
                }
                assert!(
                    parse(value).map_or(true, |candidate| !valid_candidate_page(
                        &[candidate],
                        None,
                        None
                    )),
                    "accepted {invalid} on alternate={alternate}"
                );
            }
        }
        let legacy = parse(candidate_json(1)).unwrap();
        assert!(valid_candidate_page(
            std::slice::from_ref(&legacy),
            None,
            None
        ));
        assert_eq!(legacy.evidence_for("42", 1).next().unwrap().1, None);
        assert!(serde_json::to_value(legacy)
            .unwrap()
            .get("pr_checkout")
            .is_none());
    }

    #[test]
    fn publish_request_does_not_carry_client_checkout_metadata() {
        let checkout = serde_json::json!({"sha":"a".repeat(40),"job_id":"1"});
        let request: Request = serde_json::from_value(serde_json::json!({
            "op":"publish",
            "publication_id":"id",
            "envelope":{
                "key":"key", "signature":"signature",
                "pathset":{"id":"id","blob_hash":"hash"},
                "content":"content", "proof_hash":"proof", "created":1,
                "duration_ms":null, "pr_checkout":checkout
            },
            "offset":0, "total":0, "required_blobs":[],
            "pr_checkout":checkout
        }))
        .unwrap();
        let serialized = serde_json::to_value(request).unwrap();
        assert!(serialized.get("pr_checkout").is_none());
        assert!(serialized["envelope"].get("pr_checkout").is_none());
    }

    #[cfg(unix)]
    fn candidate_page_server(
        name: &str,
        pages: Vec<serde_json::Value>,
    ) -> (
        Client,
        std::thread::JoinHandle<Vec<Request>>,
        std::path::PathBuf,
    ) {
        use std::os::unix::net::UnixListener;
        let root =
            std::env::temp_dir().join(format!("stoop-candidate-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for page in pages {
                let end = std::time::Instant::now() + std::time::Duration::from_secs(3);
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(client) => break client,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < end =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                        Err(error) => panic!("relay accept: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                requests.push(read_frame::<Request>(&mut stream).unwrap());
                write_frame(&mut stream, &page).unwrap();
            }
            requests
        });
        (Client { socket: path }, server, root)
    }

    #[cfg(unix)]
    #[test]
    fn receipt_batch_binds_every_result_to_its_job_and_attempt() {
        use serde_json::json;
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../collector/schema/job-receipt-vectors.json"))
                .unwrap();
        let ids = &vectors["get"]["jobs"];
        let jobs: Vec<ReceiptId> = serde_json::from_value(ids.clone()).unwrap();
        let found = json!({
            "id":ids[0],
            "state":{"status":"found", "receipt":{
                "v":1, "sha":"a".repeat(40), "job":"test", "leg":null,
                "outcomes":[{"how":"recorded", "key":format!("sh-{}", "2".repeat(20)),
                              "proof":format!("p-{}", "c".repeat(32))}],
                "sources":[]
            }}
        });
        let absent = json!({"id":ids[1],"state":{"status":"absent"}});
        let batch = |results| json!({"type":"receipts","results":results});
        let valid = batch(json!([found, absent]));
        let mut pages = vec![
            valid.clone(),
            batch(json!([found])),
            batch(json!([absent, found])),
            batch(json!([found, found])),
        ];
        for (ptr, replacement) in [
            ("/id/run_attempt", json!(2)),
            ("/state/receipt/v", json!(0)),
            ("/state/receipt/leg", json!("not-a-digest")),
            ("/state/receipt/outcomes/0/proof", json!("p-bad")),
            (
                "/state/receipt/outcomes/0/key",
                json!("not-a-shell-command"),
            ),
            ("/state/receipt/sources", json!([[9, [11, 11]]])),
            ("/state/receipt/outcomes", json!([])),
        ] {
            let mut bad = found.clone();
            *bad.pointer_mut(ptr).unwrap() = replacement;
            pages.push(batch(json!([bad, absent])));
        }
        let count = pages.len();
        let (client, server, root) = candidate_page_server("receipt-batch", pages);
        let read = || client.receipts(&jobs, Instant::now() + CALL_TIMEOUT);
        let rows = read().unwrap();
        assert_eq!(serde_json::to_value(rows).unwrap(), valid["results"]);
        for i in 1..count {
            assert!(read().is_err(), "returned a partial or misbound batch {i}");
        }
        let sent = server.join().unwrap();
        assert_eq!(sent.len(), count);
        for request in sent {
            assert!(
                matches!(request, Request::Receipts {jobs: ref j, deadline_ms: 1..=5000} if *j == jobs)
            );
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn receipt_lookup_rejects_ambiguous_ids_before_contacting_the_relay() {
        let client = Client::for_test(std::path::PathBuf::new());
        let id = ReceiptId {
            run_id: "9".into(),
            job_id: "11".into(),
            run_attempt: 1,
        };
        let bad = |jobs: &[ReceiptId]| {
            let error = client
                .receipts(jobs, Instant::now() + CALL_TIMEOUT)
                .unwrap_err();
            assert_eq!(error.code, "invalid");
        };
        bad(&[]);
        bad(&[id.clone(), id.clone()]);
        for run_id in ["", "0", "09", "+9", "18446744073709551616"] {
            bad(&[ReceiptId {
                run_id: run_id.into(),
                ..id.clone()
            }]);
        }
        bad(&[ReceiptId {
            run_attempt: 0,
            ..id.clone()
        }]);
        let mut many = Vec::new();
        for n in 1..=MAX_RECEIPT_JOBS + 1 {
            many.push(ReceiptId {
                job_id: n.to_string(),
                ..id.clone()
            });
        }
        assert!(valid_receipt_ids(&many[..MAX_RECEIPT_JOBS]));
        bad(&many);
        let err = client.receipts(&[id], Instant::now()).unwrap_err();
        assert_eq!(err.code, "unavailable");
    }

    // Feed the same valid and mutated documents to both transport boundaries.
    #[cfg(unix)]
    pub(crate) fn batch_cases() -> (
        Vec<CandidateQuery>,
        serde_json::Value,
        Vec<serde_json::Value>,
    ) {
        use serde_json::{json, Value};
        let before = format!("s-{:064x}", 1);
        let queries = vec![
            CandidateQuery {
                key: "a".into(),
                cursor: None,
                environment: None,
            },
            CandidateQuery {
                key: "b".into(),
                cursor: Some(before.clone()),
                environment: None,
            },
        ];
        let reply = json!({"results":[
            {"key":"a","cursor":null,"refusal":"unavailable"},
            {"key":"b","cursor":before,"page":{
                "candidates":[candidate_json(2),candidate_json(3)],"next_cursor":null
            }}
        ]});
        let mut bad = Vec::new();
        let mut change = |mutate: &dyn Fn(&mut Value)| {
            let mut value = reply.clone();
            mutate(&mut value);
            bad.push(value);
        };
        change(&|v| {
            v["results"].as_array_mut().unwrap().pop();
        });
        change(&|v| v["results"].as_array_mut().unwrap().reverse());
        change(&|v| v["results"][1]["key"] = json!("a"));
        change(&|v| v["results"][0]["cursor"] = json!(before));
        change(&|v| v["results"][1]["cursor"] = Value::Null);
        change(&|v| {
            v["results"][0].as_object_mut().unwrap().remove("cursor");
        });
        change(&|v| v["results"][1]["refusal"] = json!("invalid"));
        change(&|v| v["results"][0]["page"] = Value::Null);
        change(&|v| v["results"][1]["refusal"] = Value::Null);
        change(&|v| {
            v["results"][0].as_object_mut().unwrap().remove("refusal");
        });
        change(&|v| v["results"][0]["refusal"] = json!("unknown"));
        change(&|v| v["extra"] = json!(true));
        change(&|v| v["results"][1]["extra"] = json!(true));
        change(&|v| v["results"][1]["page"]["extra"] = json!(true));
        change(&|v| {
            v["results"][1]["page"]
                .as_object_mut()
                .unwrap()
                .remove("next_cursor");
        });
        change(&|v| v["results"][1]["page"]["next_cursor"] = json!(before));
        change(&|v| v["results"][1]["page"]["candidates"][0] = candidate_json(1));
        change(&|v| {
            v["results"][1]["page"]["candidates"]
                .as_array_mut()
                .unwrap()
                .reverse()
        });
        change(&|v| {
            v["results"][1]["page"]["candidates"] =
                Value::Array((2..=18).map(candidate_json).collect())
        });
        (queries, reply, bad)
    }

    #[cfg(unix)]
    #[test]
    fn batch_client_checks_each_echo_and_page_before_returning_any_rows() {
        let (queries, valid, invalid) = batch_cases();
        let count = invalid.len() + 1;
        let pages = std::iter::once(valid.clone())
            .chain(invalid)
            .map(|mut v| {
                v["type"] = serde_json::json!("batch_candidates");
                v
            })
            .collect();
        let (client, server, root) = candidate_page_server("batch-replies", pages);
        let rows = client.batch_candidates(&queries, None).unwrap();
        assert_eq!(serde_json::to_value(rows).unwrap(), valid["results"]);
        for i in 1..count {
            assert!(
                matches!(
                    client.batch_candidates(&queries, None),
                    Err(BatchError::Call(e)) if e.code == "invalid"
                ),
                "mutation {i}"
            );
        }
        let sent = server.join().unwrap();
        assert_eq!(sent.len(), count);
        for request in sent {
            assert!(matches!(
                request,
                Request::BatchCandidates { queries: sent, deadline_ms: 1..=5000 } if sent == queries
            ));
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn batch_query_bounds_are_checked_before_connecting() {
        let client = Client::for_test(std::path::PathBuf::new());
        let q = |i: usize| CandidateQuery {
            key: i.to_string(),
            cursor: None,
            environment: None,
        };
        assert!(valid_queries(
            &(0..MAX_BATCH_KEYS).map(q).collect::<Vec<_>>()
        ));
        for invalid in [
            vec![],
            vec![CandidateQuery {
                key: String::new(),
                cursor: None,
                environment: None,
            }],
            vec![CandidateQuery {
                cursor: Some("bad".into()),
                ..q(1)
            }],
            vec![q(1), q(1)],
            (0..=MAX_BATCH_KEYS).map(q).collect(),
        ] {
            assert!(matches!(
                client.batch_candidates(&invalid, None),
                Err(BatchError::Call(e)) if e.code == "invalid"
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn batch_deadline_travels_to_the_relay_and_expired_calls_do_not_connect() {
        use std::os::unix::net::UnixListener;
        let q = [CandidateQuery {
            key: "k".into(),
            cursor: None,
            environment: None,
        }];
        let (client, server, root) = candidate_page_server(
            "budget",
            vec![serde_json::json!({"type":"error","code":"rate_limited","message":""})],
        );
        let end = Instant::now() + Duration::from_millis(750);
        assert!(matches!(
            client.batch_candidates(&q, Some(end)),
            Err(BatchError::Call(error)) if error.code == "rate_limited"
        ));
        assert!(matches!(
            server.join().unwrap().as_slice(),
            [Request::BatchCandidates {
                deadline_ms: 1..=750,
                ..
            }]
        ));
        let socket = root.join("expired.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::for_test(socket);
        assert!(matches!(
            client.batch_candidates(&q, Some(Instant::now())),
            Err(BatchError::Call(_))
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let now = Instant::now();
        assert!(!pause_for_batch_retry(now, now));
        assert!(!pause_for_batch_retry(
            now - CALL_TIMEOUT,
            now + CALL_TIMEOUT
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn batch_fallback_requires_explicit_unsupported_or_a_clean_close() {
        use serde_json::json;
        use std::os::unix::net::UnixListener;

        let q = [CandidateQuery {
            key: "k".into(),
            cursor: None,
            environment: None,
        }];
        let (client, server, root) = candidate_page_server(
            "batch-errors",
            vec![
                json!({"type":"error","code":"unsupported","message":BATCH_UNSUPPORTED}),
                json!({"type":"error","code":"unsupported","message":UNSUPPORTED_REQUEST}),
                json!({"type":"error","code":"unavailable","message":BATCH_UNSUPPORTED}),
                json!({"type":"error","code":"unsupported","message":"","extra":true}),
                json!({"type":"error","code":"admission_limited","message":""}),
                json!({"type":"error","code":"rate_limited","message":""}),
                json!({"type":"batch_candidates","results":[
                    {"key":"k","cursor":null,"page":{"candidates":[],"next_cursor":null}}
                ]}),
            ],
        );
        for source in [Unsupported::Service, Unsupported::Relay] {
            assert!(matches!(
                client.batch_candidates(&q, None),
                Err(BatchError::Unsupported(by)) if by == source
            ));
        }
        for code in [
            "unavailable",
            "invalid",
            "admission_limited",
            "rate_limited",
        ] {
            // Even with a full retry budget, neither throttle is replayed here.
            assert!(matches!(
                client.batch_candidates(&q, None),
                Err(BatchError::Call(e)) if e.code == code
            ));
        }
        let next = client.batch_candidates(&q, None).unwrap();
        assert!(next[0].page.as_ref().unwrap().candidates.is_empty());
        assert_eq!(server.join().unwrap().len(), 7);
        // Make the connection failure independent of the OS closing the last
        // listener descriptor. The next fixture tests an accepted, empty reply.
        std::fs::remove_file(root.join("relay.sock")).unwrap();
        assert!(matches!(
            client.batch_candidates(&q, None),
            Err(BatchError::Call(_))
        ));

        let socket = root.join("old.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let client = Client::for_test(socket);
        let (done, wait) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || {
            for partial in [b"".as_slice(), b"\0\0", b"\0\0\0\x08{"] {
                let (mut stream, _) = listener.accept().unwrap();
                assert!(matches!(
                    read_frame(&mut stream),
                    Ok(Request::BatchCandidates { .. })
                ));
                stream.write_all(partial).unwrap();
            }
            let (mut stream, _) = listener.accept().unwrap();
            let _: Request = read_frame(&mut stream).unwrap();
            wait.recv_timeout(Duration::from_secs(2)).unwrap();
        });
        assert!(matches!(
            client.batch_candidates(&q, None),
            Err(BatchError::Unsupported(Unsupported::LegacyEof))
        ));
        for _ in 0..2 {
            assert!(matches!(
                client.batch_candidates(&q, None),
                Err(BatchError::Call(_))
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(50);
        assert!(matches!(
            client.batch_candidates(&q, Some(deadline)),
            Err(BatchError::Call(_))
        ));
        done.send(()).unwrap();
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn find_caps_candidates_across_all_probe_pages_without_partial_results() {
        for (name, sizes, expected) in [
            ("find-exact", vec![255, 1], true),
            ("find-total-overflow", vec![256, 1], false),
            ("find-page-overflow", vec![257], false),
        ] {
            let pages = sizes
                .iter()
                .map(|size| {
                    serde_json::json!({
                        "type":"found",
                        "passes":(1..=*size).map(candidate_json).collect::<Vec<_>>()
                    })
                })
                .collect();
            let (client, server, root) = candidate_page_server(name, pages);
            let probe = Probe {
                pathset: format!("ps-{:064x}", 1),
                content: format!("c-{:064x}", 1),
            };
            let count = if sizes.len() == 1 {
                1
            } else {
                MAX_PATHSETS_PER_PAGE + 1
            };
            let result = client.find("command-key", vec![probe; count], None);
            if expected {
                assert_eq!(result.unwrap().len(), MAX_FIND_CANDIDATES);
            } else {
                assert_eq!(result.unwrap_err().code, "too_large");
            }
            assert_eq!(server.join().unwrap().len(), sizes.len());
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn candidate_preflight_checks_one_page_and_refuses_invalid_replies() {
        let (client, server, root) = candidate_page_server(
            "preflight",
            vec![serde_json::json!({
                "type":"candidates",
                "candidates":[candidate_json(1)],
                "next_cursor":format!("s-{:064x}", 1)
            })],
        );
        assert!(client.preflight("command-key", None).is_ok());
        assert_eq!(
            server.join().unwrap(),
            vec![Request::Candidates {
                key: "command-key".into(),
                cursor: None
            }]
        );
        std::fs::remove_dir_all(root).unwrap();

        for (name, response) in [
            (
                "denied",
                serde_json::json!({"type":"error","code":"unavailable","message":"denied"}),
            ),
            (
                "bad-preflight",
                serde_json::json!({"type":"candidates","candidates":[],"next_cursor":"bad"}),
            ),
            ("old-relay", serde_json::json!({"type":"found","passes":[]})),
        ] {
            let (client, server, root) = candidate_page_server(name, vec![response]);
            assert!(client.preflight("command-key", None).is_err());
            assert_eq!(server.join().unwrap().len(), 1);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn only_a_foreground_throttle_can_retry_within_the_original_deadline() {
        let refused = |code: &str| CallError {
            code: code.into(),
            message: "denied".into(),
        };
        for (kind, code, remaining) in [
            (
                CandidateRead::Lookup,
                "rate_limited",
                Duration::from_millis(50),
            ),
            (CandidateRead::Watch, "rate_limited", CALL_TIMEOUT),
            (CandidateRead::Lookup, "unauthenticated", CALL_TIMEOUT),
            (CandidateRead::Lookup, "invalid", CALL_TIMEOUT),
            (CandidateRead::Lookup, "too_large", CALL_TIMEOUT),
            (CandidateRead::Lookup, "unavailable", CALL_TIMEOUT),
        ] {
            let mut calls = 0;
            let Err(err) = kind.page::<()>(Some(Instant::now() + remaining), |_| {
                calls += 1;
                Err(refused(code))
            }) else {
                panic!("unexpected successful page")
            };
            assert_eq!((err.code.as_str(), calls), (code, 1));
        }

        for next in ["rate_limited", "unavailable", "unauthenticated"] {
            let mut deadlines = Vec::new();
            let start = Instant::now();
            let Err(err) = CandidateRead::Lookup.page::<()>(None, |end| {
                deadlines.push(end);
                assert!(deadlines.len() <= 2);
                Err(refused(if deadlines.len() == 1 {
                    "rate_limited"
                } else {
                    next
                }))
            }) else {
                panic!("unexpected successful retry")
            };
            assert_eq!(deadlines.len(), 2);
            assert_eq!(deadlines[0], deadlines[1]);
            assert!(start.elapsed() >= Duration::from_millis(100));
            assert_eq!(
                err.code,
                if next == "unauthenticated" {
                    next
                } else {
                    "rate_limited"
                }
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn throttled_candidate_reads_resume_at_the_same_cursor() {
        let cursor = format!("s-{:064x}", 1);
        let limited =
            serde_json::json!({"type":"error","code":"rate_limited","message":"slow down"});
        let (client, server, root) = candidate_page_server(
            "retry",
            vec![
                limited.clone(),
                serde_json::json!({"type":"candidates","candidates":[],"next_cursor":null}),
                serde_json::json!({"type":"candidates","candidates":[candidate_json(1)],"next_cursor":cursor}),
                limited,
                serde_json::json!({"type":"candidates","candidates":[candidate_json(2)],"next_cursor":null}),
            ],
        );
        client.preflight("command-key", None).unwrap();
        let found = client.candidates("command-key", None).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].pass.signature, cursor);
        assert_eq!(found[1].pass.signature, format!("s-{:064x}", 2));
        let requests = server.join().unwrap();
        assert_eq!(
            requests,
            [None, None, None, Some(cursor.clone()), Some(cursor)].map(|cursor| {
                Request::Candidates {
                    key: "command-key".into(),
                    cursor,
                }
            })
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn watcher_defers_a_throttled_page_until_its_next_poll() {
        let (client, server, root) = candidate_page_server(
            "watch",
            vec![
                serde_json::json!({"type":"error","code":"rate_limited","message":"slow down"}),
                serde_json::json!({"type":"candidates","candidates":[],"next_cursor":null}),
            ],
        );
        let end = Instant::now() + CALL_TIMEOUT;
        assert_eq!(
            client
                .watch_candidates("command-key", end)
                .unwrap_err()
                .code,
            "rate_limited"
        );
        assert!(client
            .watch_candidates("command-key", end)
            .unwrap()
            .is_empty());
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn candidates_follow_empty_scanned_pages_and_use_only_key_and_cursor() {
        let cursor = format!("s-{:064x}", 1);
        let (client, server, root) = candidate_page_server(
            "empty-page",
            vec![
                serde_json::json!({"type":"candidates","candidates":[],"next_cursor":cursor}),
                serde_json::json!({"type":"candidates","candidates":[candidate_json(2)],"next_cursor":null}),
            ],
        );
        let found = client.candidates("command-key", None).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].pass.signature, format!("s-{:064x}", 2));
        let requests = server.join().unwrap();
        assert_eq!(
            requests,
            vec![
                Request::Candidates {
                    key: "command-key".into(),
                    cursor: None
                },
                Request::Candidates {
                    key: "command-key".into(),
                    cursor: Some(cursor)
                },
            ]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn candidates_refuse_a_continuation_at_the_page_limit() {
        let pages = (1..=MAX_CANDIDATE_PAGES)
            .map(|number| {
                serde_json::json!({
                    "type":"candidates",
                    "candidates":[],
                    "next_cursor":format!("s-{number:064x}")
                })
            })
            .collect();
        let (client, server, root) = candidate_page_server("page-limit", pages);
        let error = client.candidates("command-key", None).unwrap_err();
        assert_eq!(error.code, "too_large");
        assert_eq!(server.join().unwrap().len(), MAX_CANDIDATE_PAGES);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn candidates_require_explicit_contest_and_cursor_fields() {
        let mut candidate = candidate_json(1);
        candidate.as_object_mut().unwrap().remove("contested_by");
        assert!(serde_json::from_value::<Candidate>(candidate).is_err());
        assert!(serde_json::from_value::<Response>(
            serde_json::json!({"type":"candidates","candidates":[]})
        )
        .is_err());
        assert!(serde_json::from_value::<Response>(
            serde_json::json!({"type":"candidates","candidates":[],"next_cursor":null})
        )
        .is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn origin_accepts_numeric_and_canonical_uuid_only() {
        for id in [
            "1",
            "18446744073709551615",
            "99999999999999999999",
            "a11ce000-1234-4567-89ab-0123456789ab",
        ] {
            assert!(
                Origin {
                    run_id: id.into(),
                    run_attempt: 1
                }
                .valid(),
                "{id}"
            );
        }
        for id in [
            "",
            "0",
            "000",
            "100000000000000000000",
            "A11CE000-1234-4567-89AB-0123456789AB",
            "a11ce0001234456789ab0123456789ab",
            "123e4567-e89b-12d3-a456-42661417400g",
        ] {
            assert!(
                !(Origin {
                    run_id: id.into(),
                    run_attempt: 1
                })
                .valid(),
                "{id}"
            );
        }
        assert!(!(Origin {
            run_id: "1".into(),
            run_attempt: 0
        })
        .valid());
    }

    #[test]
    fn legacy_flush_roundtrips_and_stage_failures_cannot_exceed_delivery_counts() {
        let old = format!(
            r#"{{"instance_id":"{}","publish_queued":1,"published":0,"publish_failed":1,"failed":1,"pending":0}}"#,
            "1".repeat(32)
        );
        let mut snapshot: FlushSnapshot = serde_json::from_str(&old).unwrap();
        assert!(snapshot.valid());
        assert_eq!(serde_json::to_string(&snapshot).unwrap(), old);
        snapshot.stages.publish.retried = 3;
        snapshot.stages.publish.failed = 1;
        assert!(snapshot.valid());
        snapshot.stages.missing.failed = 1;
        assert!(!snapshot.valid());
        snapshot.failed = 2;
        assert!(snapshot.valid());
        snapshot.stages.missing.failed = 0;
        snapshot.stages.publish.failed = 2;
        assert!(!snapshot.valid());
        snapshot.failed = u64::MAX;
        snapshot.stages.publish.failed = 1;
        snapshot.stages.upload.failed = u64::MAX;
        assert!(!snapshot.valid());
    }

    #[test]
    fn flush_reason_requires_a_failed_delivery() {
        let mut snapshot = FlushSnapshot {
            instance_id: "1".repeat(32),
            publish_queued: 1,
            published: 1,
            publish_failed: 0,
            failed: 0,
            pending: 0,
            failure_reason: Some(FailureReason::Quota),
            stages: Stages::default(),
        };
        assert!(!snapshot.valid());
        snapshot.failed = 1;
        assert!(snapshot.valid());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn peer_uid_is_enforced_and_pid_is_not_authority() {
        let (client, _server) = std::os::unix::net::UnixStream::pair().unwrap();
        let peer = peer_credentials(&client).unwrap();
        assert!(peer.same_uid);
        assert!(require_same_uid(PeerCredentials {
            same_uid: true,
            pid: None
        })
        .is_ok());
        let error = require_same_uid(PeerCredentials {
            same_uid: false,
            pid: Some(1),
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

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
        write_frame(
            &mut frame,
            &Request::Pathsets {
                key: "k".into(),
                cursor: None,
            },
        )
        .unwrap();
        assert!(
            matches!(read_frame::<Request>(&mut frame.as_slice()).unwrap(), Request::Pathsets { key, cursor: None } if key == "k")
        );
        assert!(read_frame::<Request>(&mut [0, 0, 0, 0].as_slice()).is_err());
        assert!(read_frame::<Request>(&mut u32::MAX.to_be_bytes().as_slice()).is_err());
        assert!(read_frame::<Request>(&mut [0, 0, 0, 1, b'{'].as_slice()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn legacy_relay_use_acknowledges_without_claiming_replay_support() {
        use std::os::unix::net::UnixListener;
        let root = std::env::temp_dir().join(format!("stoop-legacy-use-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let request: Request = read_frame(&mut stream).unwrap();
            assert!(matches!(request, Request::Use { replay: true, .. }));
            write_frame(
                &mut stream,
                &Response::Queued {
                    instance_id: "a".repeat(32),
                },
            )
            .unwrap();
        });
        let client = Client::for_test(path);
        assert!(!client
            .record_replay("sh-key", "s-signature", "hash")
            .unwrap());
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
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
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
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
        let mut socket = connect_until(&path, deadline).unwrap();
        receive.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut stream = DeadlineStream {
            stream: &mut socket,
            deadline,
        };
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
        let (mut client, _peer) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let start = Instant::now();
        let mut stream = DeadlineStream {
            stream: &mut client,
            deadline: start + Duration::from_millis(30),
        };
        let error = read_frame::<Response>(&mut stream).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[cfg(unix)]
    fn deadline_page_server(
        name: &str,
        final_response: Response,
    ) -> (
        Client,
        std::time::Instant,
        std::thread::JoinHandle<Vec<Request>>,
        std::path::PathBuf,
    ) {
        use std::os::unix::net::UnixListener;
        use std::time::{Duration, Instant};
        let root =
            std::env::temp_dir().join(format!("stoop-deadline-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for page in 0..2 {
                let (mut stream, _) = loop {
                    match listener.accept() {
                        Ok(client) => break client,
                        Err(error)
                            if error.kind() == io::ErrorKind::WouldBlock
                                && Instant::now() < deadline + Duration::from_secs(2) =>
                        {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("relay accept: {error}"),
                    }
                };
                stream.set_nonblocking(false).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                requests.push(read_frame::<Request>(&mut stream).unwrap());
                let response_at = if page == 0 {
                    deadline - Duration::from_secs(1)
                } else {
                    deadline + Duration::from_millis(200)
                };
                std::thread::sleep(response_at.saturating_duration_since(Instant::now()));
                let response = if page == 0 {
                    Response::Ok
                } else {
                    final_response.clone()
                };
                let _ = write_frame(&mut stream, &response);
            }
            requests
        });
        (Client { socket: path }, deadline, server, root)
    }

    #[cfg(unix)]
    #[test]
    fn put_blob_shares_one_absolute_deadline_across_chunks() {
        let (client, deadline, server, root) = deadline_page_server("blob", Response::Ok);
        let size = MAX_BLOB_CHUNK as u64 + 1;
        let mut input = std::io::repeat(0).take(size);
        let error = client
            .put_blob(&"0".repeat(64), size, &mut input, Some(deadline))
            .unwrap_err();
        assert_eq!(error.code, "unavailable");
        assert_eq!(error.message, "relay deadline elapsed");
        let requests = server.join().unwrap();
        assert!(matches!(&requests[0], Request::BlobPut { offset: 0, .. }));
        assert!(
            matches!(&requests[1], Request::BlobPut { offset, .. } if *offset == MAX_BLOB_CHUNK as u64)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn publish_shares_one_absolute_deadline_across_pages() {
        let (client, deadline, server, root) = deadline_page_server(
            "publish",
            Response::Queued {
                instance_id: "1".repeat(32),
            },
        );
        let hashes: Vec<String> = (0..=MAX_PUBLISH_HASHES_PER_PAGE)
            .map(|n| format!("{n:064x}"))
            .collect();
        let path_hash = hashes[1].clone();
        let envelope = Envelope {
            key: "key".into(),
            signature: format!("s-{}", hashes[0]),
            pathset: PathsetRef {
                id: format!("ps-{path_hash}"),
                blob_hash: path_hash,
            },
            content: format!("c-{}", hashes[0]),
            proof_hash: hashes[0].clone(),
            created: 1,
            duration_ms: None,
            repair_logless: false,
            environment: None,
        };
        let error = client
            .publish(envelope, hashes, Some(deadline))
            .unwrap_err();
        assert_eq!(error.code, "unavailable");
        assert_eq!(error.message, "relay deadline elapsed");
        let requests = server.join().unwrap();
        assert!(matches!(&requests[0], Request::Publish { offset: 0, .. }));
        assert!(
            matches!(&requests[1], Request::Publish { offset, .. } if *offset == MAX_PUBLISH_HASHES_PER_PAGE as u32)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn publish_splits_required_hashes_across_frames() {
        use std::os::unix::net::UnixListener;
        let root = std::env::temp_dir().join(format!("stoop-publish-pages-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let mut first_id = String::new();
            for page in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let Request::Publish {
                    publication_id,
                    offset,
                    total,
                    required_blobs,
                    ..
                } = read_frame::<Request>(&mut stream).unwrap()
                else {
                    panic!("expected publish page")
                };
                if page == 0 {
                    first_id = publication_id.clone();
                }
                assert_eq!(publication_id, first_id);
                assert_eq!(offset as usize, page * MAX_PUBLISH_HASHES_PER_PAGE);
                assert_eq!(total as usize, MAX_PUBLISH_HASHES_PER_PAGE + 1);
                assert_eq!(
                    required_blobs.len(),
                    if page == 0 {
                        MAX_PUBLISH_HASHES_PER_PAGE
                    } else {
                        1
                    }
                );
                let response = if page == 0 {
                    Response::Ok
                } else {
                    Response::Queued {
                        instance_id: "1".repeat(32),
                    }
                };
                write_frame(&mut stream, &response).unwrap();
            }
        });
        let client = Client { socket: path };
        let hashes: Vec<String> = (0..=MAX_PUBLISH_HASHES_PER_PAGE)
            .map(|n| format!("{n:064x}"))
            .collect();
        let path_hash = hashes[1].clone();
        let envelope = Envelope {
            key: "key".into(),
            signature: format!("s-{}", hashes[0]),
            pathset: PathsetRef {
                id: format!("ps-{path_hash}"),
                blob_hash: path_hash,
            },
            content: format!("c-{}", hashes[0]),
            proof_hash: hashes[0].clone(),
            created: 1,
            duration_ms: None,
            repair_logless: false,
            environment: None,
        };
        assert_eq!(
            client.publish(envelope, hashes, None).unwrap(),
            "1".repeat(32)
        );
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pathset_blobs_on_both_sides_of_frame_limit_are_chunked() {
        use std::os::unix::net::UnixListener;
        fn pathset_bytes(target: usize) -> Vec<u8> {
            let tail = "x".repeat(80);
            let sample = PathEntry {
                path: format!("src/{:06}/{tail}", 0),
                listed: false,
                presence: false,
            };
            let unit = serde_json::to_vec(&sample).unwrap().len() + 1;
            let count = (target - 1) / unit;
            let mut paths: Vec<_> = (0..count)
                .map(|n| PathEntry {
                    path: format!("src/{n:06}/{tail}"),
                    listed: false,
                    presence: false,
                })
                .collect();
            let remaining = target - (1 + count * unit);
            paths
                .last_mut()
                .unwrap()
                .path
                .push_str(&"x".repeat(remaining));
            let bytes = serde_json::to_vec(&paths).unwrap();
            assert_eq!(bytes.len(), target);
            bytes
        }
        let root = std::env::temp_dir().join(format!("stoop-pathset-pages-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("relay.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let sizes = [MAX_FRAME - 1, MAX_FRAME + 1];
        let server = std::thread::spawn(move || {
            for size in sizes {
                let mut received = Vec::with_capacity(size);
                let mut expected_hash = None;
                while received.len() < size {
                    let (mut stream, _) = listener.accept().unwrap();
                    let Request::BlobPut {
                        hash,
                        offset,
                        total,
                        data,
                    } = read_frame::<Request>(&mut stream).unwrap()
                    else {
                        panic!("expected blob chunk")
                    };
                    assert_eq!(offset as usize, received.len());
                    assert_eq!(total as usize, size);
                    if let Some(expected) = &expected_hash {
                        assert_eq!(expected, &hash);
                    }
                    expected_hash = Some(hash);
                    received.extend_from_slice(&decode_chunk(&data).unwrap());
                    write_frame(&mut stream, &Response::Ok).unwrap();
                }
                assert_eq!(
                    blake3::hash(&received).to_hex().as_str(),
                    expected_hash.unwrap()
                );
            }
        });
        let client = Client { socket: path };
        for size in sizes {
            let bytes = pathset_bytes(size);
            let hash = blake3::hash(&bytes).to_hex().to_string();
            client
                .put_blob(&hash, bytes.len() as u64, &mut bytes.as_slice(), None)
                .unwrap();
        }
        server.join().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}

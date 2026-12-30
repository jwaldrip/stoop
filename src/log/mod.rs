//! The log of a recorded run: what its command wrote to stdout and stderr, kept as an output.
//!
//! A step that printed something is skipped only if that output can be replayed, so the log is a
//! required output. The proof names it, the outputs store (or the outputs relay) holds it, and a
//! skip that cannot read it runs the command instead.
//!
//! It is its own object, never part of a bundle of captured files. A log carries timings and
//! paths that differ on every run; inside the bundle it would give each recording a new bundle
//! digest, and the cache would save a new copy of every captured file each time. Kept apart, a
//! rebuild that changes no file is still the same bundle, and the log is a few kilobytes.
//!
//! This module is the data model that capture (`tee`), storage (`outputs`) and replay (`replay`)
//! share. The decisions behind it are in `docs/plans/outputs/log-replay.md`.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{Read, Write};
use std::time::Duration;

pub(crate) mod replay;
#[cfg(unix)]
pub(crate) mod tee;

/// Bytes kept from the start of the output.
pub(crate) const HEAD: usize = 1 << 20;
/// Bytes kept from the end. Larger than the head because a successful run ends with its summary.
pub(crate) const TAIL: usize = 3 << 20;
/// The most a stored log may take, compressed. Four MiB of kept bytes cannot compress larger.
pub(crate) const MAX_STORED: usize = 8 << 20;
/// How long the end of a run waits for the command's output to reach end of file. A process the
/// command started and left behind can hold the pipe open; the log is then not stored.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const DRAIN: Duration = Duration::from_secs(2);
/// Why a proof with a log is not planned. A planned job skip starts no step, so it cannot replay.
pub(crate) const LOG_UNPLANNABLE: &str =
    "its log is replayed on a skip, which a planned job skip cannot do";
/// The path the secret guard and `STOOP_CAPTURE_ALLOW` know a log by.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const LOG_PATH: &str = "stoop:log";
/// Consecutive writes to one stream are joined up to this size while recording, so trimming the
/// front of the tail never moves more than this.
const CHUNK: usize = 64 * 1024;
/// Every record costs five bytes of framing, so the inflated size of a log is bounded by this many
/// times its kept bytes plus a little for the header and the elision.
const FRAMING_FACTOR: usize = 6;

const MAGIC: &[u8] = b"stoop.log/1\n";
/// Record kind of the elision marker. Kinds 1 to 3 are streams.
const KIND_ELIDED: u8 = 0;

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// What a proof records about its log.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct LogRef {
    pub v: u32,
    /// When the log was recorded, in seconds since the epoch.
    pub created: u64,
    /// BLAKE3 of the stored file, 64 lowercase hex digits. `None` means the command printed
    /// nothing, which needs no object and no fetch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Stored (compressed) bytes.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub size: u64,
    /// Bytes of output kept, both streams together.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub bytes: u64,
    /// Bytes left out between the head and the tail.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub elided: u64,
}

fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl LogRef {
    /// The log of a command that printed nothing.
    pub(crate) fn empty(created: u64) -> LogRef {
        LogRef {
            v: 1,
            created,
            object: None,
            size: 0,
            bytes: 0,
            elided: 0,
        }
    }

    /// Whether this is a reference stoop could have written. A proof file comes from a store that
    /// a sync remote or another machine may have written, so it is checked before it is trusted.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let fail = |reason: &str| Err(format!("its log record is invalid: {reason}"));
        if self.v != 1 {
            return fail("unknown version");
        }
        if self.size > MAX_STORED as u64 {
            return fail("stored size over the limit");
        }
        if self.bytes > (HEAD + TAIL) as u64 {
            return fail("kept bytes over the limit");
        }
        match &self.object {
            None if self.bytes == 0 && self.size == 0 && self.elided == 0 => Ok(()),
            None => fail("a size without an object"),
            Some(object) if !is_digest(object) => fail("object is not a digest"),
            Some(_) if self.bytes == 0 || self.size == 0 => fail("an object with no bytes"),
            Some(_) => Ok(()),
        }
    }

    /// The digest that names the log's cache entry, kept apart from the digest of an output set.
    /// `None` for a command that printed nothing.
    pub(crate) fn content(&self) -> Option<String> {
        self.object.as_deref().map(object_content)
    }
}

/// The digest that names the cache entry holding the log object with this digest. A different
/// preimage from an output set's, so the two kinds of entry cannot share a name.
pub(crate) fn object_content(object: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"stoop.outputs.log/1\0");
    hasher.update(object.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Which stream a record came from. `Both` means stdout and stderr were the same file or pipe
/// when the run started, so their order is exact and the replay writes it to stdout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stream {
    Out = 1,
    Err = 2,
    Both = 3,
}

impl Stream {
    fn from_kind(kind: u8) -> Option<Stream> {
        match kind {
            1 => Some(Stream::Out),
            2 => Some(Stream::Err),
            3 => Some(Stream::Both),
            _ => None,
        }
    }

    /// An index for per-stream state, 0 to 2.
    pub(crate) fn slot(self) -> usize {
        self as usize - 1
    }
}

/// What a command wrote, in the order the recorder saw it, with the gap if the head and the tail
/// do not touch.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct Body {
    pub(crate) records: Vec<(Stream, Vec<u8>)>,
    /// Bytes left out, and the index of the record they came before.
    pub(crate) elided_at: Option<(usize, u64)>,
}

impl Body {
    /// Bytes kept, not counting the ones left out.
    pub(crate) fn bytes(&self) -> u64 {
        self.records.iter().map(|(_, data)| data.len() as u64).sum()
    }

    pub(crate) fn elided(&self) -> u64 {
        self.elided_at.map_or(0, |(_, count)| count)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty() && self.elided_at.is_none()
    }

    /// The bytes stored: deflate of a header followed by one framed record per run of writes to a
    /// stream, with the elision marker where bytes were left out.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::with_capacity(self.bytes() as usize + MAGIC.len() + 64);
        raw.extend_from_slice(MAGIC);
        let mut frame = |kind: u8, payload: &[u8]| {
            raw.push(kind);
            raw.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            raw.extend_from_slice(payload);
        };
        for (index, (stream, data)) in self.records.iter().enumerate() {
            if let Some((_, count)) = self.elided_at.filter(|(at, _)| *at == index) {
                frame(KIND_ELIDED, &count.to_be_bytes());
            }
            frame(*stream as u8, data);
        }
        if let Some((_, count)) = self.elided_at.filter(|(at, _)| *at >= self.records.len()) {
            frame(KIND_ELIDED, &count.to_be_bytes());
        }
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&raw).expect("writing to memory");
        encoder.finish().expect("finishing in memory")
    }

    /// Reads what `encode` wrote and checks it against the reference the proof holds: the kept
    /// and left-out totals must match, and nothing may be larger than a log can be. The caller has
    /// already checked the stored bytes against the object digest.
    pub(crate) fn decode(stored: &[u8], reference: &LogRef) -> Result<Body, String> {
        reference.validate()?;
        let invalid = |reason: &str| Err(format!("the stored log is invalid: {reason}"));
        let limit = (HEAD + TAIL) * FRAMING_FACTOR + 4096;
        let mut raw = Vec::new();
        let read = flate2::read::DeflateDecoder::new(stored)
            .take(limit as u64 + 1)
            .read_to_end(&mut raw);
        if read.is_err() {
            return invalid("it does not inflate");
        }
        if raw.len() > limit {
            return invalid("it inflates to more than a log can hold");
        }
        let Some(mut rest) = raw.strip_prefix(MAGIC) else {
            return invalid("unknown format");
        };
        let mut body = Body::default();
        while !rest.is_empty() {
            if rest.len() < 5 {
                return invalid("a record is cut short");
            }
            let kind = rest[0];
            let length = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
            rest = &rest[5..];
            if length > rest.len() {
                return invalid("a record is cut short");
            }
            let (payload, after) = rest.split_at(length);
            rest = after;
            if kind == KIND_ELIDED {
                let Ok(count) = <[u8; 8]>::try_from(payload) else {
                    return invalid("the elision record is malformed");
                };
                if body.elided_at.is_some() {
                    return invalid("more than one elision record");
                }
                body.elided_at = Some((body.records.len(), u64::from_be_bytes(count)));
            } else {
                let Some(stream) = Stream::from_kind(kind) else {
                    return invalid("unknown record kind");
                };
                body.records.push((stream, payload.to_vec()));
            }
        }
        if body.bytes() != reference.bytes || body.elided() != reference.elided {
            return invalid("its totals do not match the proof");
        }
        Ok(body)
    }

    /// The reference a proof holds for this body once it is stored as `stored`.
    pub(crate) fn reference(&self, created: u64, stored: &[u8]) -> LogRef {
        if self.is_empty() {
            return LogRef::empty(created);
        }
        LogRef {
            v: 1,
            created,
            object: Some(blake3::hash(stored).to_hex().to_string()),
            size: stored.len() as u64,
            bytes: self.bytes(),
            elided: self.elided(),
        }
    }

    /// Why this log must not be stored, if it holds what the secret guard refuses in a file: the
    /// value of a secret environment variable, or the shape of a credential. Each stream is
    /// scanned in its own order, the head and the tail apart, because a secret cut by the elision
    /// is not in what is stored. `STOOP_CAPTURE_ALLOW` can allow the log by the path `stoop:log`.
    #[cfg(unix)]
    pub(crate) fn secret_reason(
        &self,
        guard: &std::sync::Arc<crate::capture_guard::Guard>,
    ) -> Option<String> {
        let split = self
            .elided_at
            .map_or(self.records.len(), |(at, _)| at.min(self.records.len()));
        for part in [&self.records[..split], &self.records[split..]] {
            let mut scanners: [Option<crate::capture_guard::Scanner>; 3] =
                std::array::from_fn(|_| guard.scanner(LOG_PATH));
            for (stream, data) in part {
                if let Some(scanner) = scanners[stream.slot()].as_mut() {
                    if let Some(reason) = scanner.feed(data) {
                        return Some(reason);
                    }
                }
            }
        }
        None
    }
}

/// Whether stoop can capture this process's stdout and stderr: both exist and neither is a
/// terminal somebody is watching. A terminal run keeps its colors and progress bars and records no
/// log; its proof is not skippable by a run that requires one.
///
/// CircleCI and Buildkite run a job's commands under a pseudo-terminal nobody watches, so those
/// are captured like the pipes other CI services give.
pub(crate) fn capturable() -> bool {
    #[cfg(unix)]
    {
        use std::io::IsTerminal;
        let open = |fd: libc::c_int| {
            // SAFETY: fstat only writes into the buffer it is given.
            unsafe {
                let mut stat: libc::stat = std::mem::zeroed();
                libc::fstat(fd, &mut stat) == 0
            }
        };
        let ci_terminal = ["CIRCLECI", "BUILDKITE"]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| value == "true"));
        open(1)
            && open(2)
            && (ci_terminal
                || (!std::io::stdout().is_terminal() && !std::io::stderr().is_terminal()))
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Whether a character is whitespace to the GitHub Actions runner, which trims a line with .NET
/// `TrimStart` before it looks for a workflow command. That is the Unicode White_Space set.
pub(crate) fn is_runner_space(character: char) -> bool {
    character.is_whitespace()
}

/// What the recorder found out about everything the command wrote, not only the part it kept.
#[derive(Debug)]
pub(crate) struct Recorded {
    pub(crate) body: Body,
    /// Why the log must not be stored, or `None`.
    pub(crate) refusal: Option<&'static str>,
}

/// Collects what a command writes, keeping the first `head` and the last `tail` bytes.
pub(crate) struct Recorder {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<(Stream, Vec<u8>)>,
    head_len: usize,
    tail: VecDeque<(Stream, Vec<u8>)>,
    tail_len: usize,
    elided: u64,
    nul: bool,
    add_mask: bool,
    carry: [Vec<u8>; 3],
}

/// Spellings of the workflow command that registers a mask. A replay drops commands, so a log
/// that holds one could print a masked value later with nothing to hide it.
const MASK_MARKERS: [&[u8]; 2] = [b"::add-mask::", b"##[add-mask]"];

/// Looks for a mask command anywhere, in either case, across the end of the previous write.
fn mentions_mask(carry: &mut Vec<u8>, data: &[u8]) -> bool {
    let mut window = Vec::with_capacity(carry.len() + data.len());
    window.extend_from_slice(carry);
    window.extend_from_slice(data);
    let found = window.iter().enumerate().any(|(index, byte)| {
        (*byte == b':' || *byte == b'#')
            && MASK_MARKERS.iter().any(|marker| {
                window
                    .get(index..index + marker.len())
                    .is_some_and(|slice| slice.eq_ignore_ascii_case(marker))
            })
    });
    let keep = window.len().min(MASK_MARKERS[0].len() - 1);
    *carry = window[window.len() - keep..].to_vec();
    found
}

fn append(into: &mut Vec<(Stream, Vec<u8>)>, stream: Stream, data: &[u8]) {
    match into.last_mut() {
        Some((last, bytes)) if *last == stream && bytes.len() < CHUNK => {
            bytes.extend_from_slice(data)
        }
        _ => into.push((stream, data.to_vec())),
    }
}

/// Joins neighbours that are the same stream, so one run of writes is one record.
fn coalesce(records: impl IntoIterator<Item = (Stream, Vec<u8>)>) -> Vec<(Stream, Vec<u8>)> {
    let mut out: Vec<(Stream, Vec<u8>)> = Vec::new();
    for (stream, data) in records {
        match out.last_mut() {
            Some((last, bytes)) if *last == stream => bytes.extend_from_slice(&data),
            _ => out.push((stream, data)),
        }
    }
    out
}

/// How many bytes at the end of `bytes` begin a UTF-8 character that the bytes do not finish.
fn incomplete_suffix(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let byte = bytes[bytes.len() - back];
        let expected = match byte {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            0x80..=0xBF => continue,
            _ => return 0,
        };
        return if back < expected { back } else { 0 };
    }
    0
}

/// How many bytes at the start of `bytes` are the tail of a character that began before them.
fn orphan_prefix(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .take(3)
        .take_while(|byte| (0x80..=0xBF).contains(*byte))
        .count()
}

impl Recorder {
    pub(crate) fn new(head: usize, tail: usize) -> Recorder {
        Recorder {
            head_cap: head,
            tail_cap: tail,
            head: Vec::new(),
            head_len: 0,
            tail: VecDeque::new(),
            tail_len: 0,
            elided: 0,
            nul: false,
            add_mask: false,
            carry: [Vec::new(), Vec::new(), Vec::new()],
        }
    }

    /// Adds what the command wrote to one stream, in the order the caller saw it.
    pub(crate) fn push(&mut self, stream: Stream, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.nul |= data.contains(&0);
        if !self.add_mask {
            self.add_mask = mentions_mask(&mut self.carry[stream.slot()], data);
        }
        let mut data = data;
        if self.tail.is_empty() && self.head_len < self.head_cap {
            let take = data.len().min(self.head_cap - self.head_len);
            append(&mut self.head, stream, &data[..take]);
            self.head_len += take;
            data = &data[take..];
        }
        if data.is_empty() {
            return;
        }
        match self.tail.back_mut() {
            Some((last, bytes)) if *last == stream && bytes.len() < CHUNK => {
                bytes.extend_from_slice(data)
            }
            _ => self.tail.push_back((stream, data.to_vec())),
        }
        self.tail_len += data.len();
        while self.tail_len > self.tail_cap {
            let over = self.tail_len - self.tail_cap;
            let front = self.tail.front_mut().expect("kept bytes are in a record");
            if front.1.len() <= over {
                let gone = front.1.len();
                self.tail.pop_front();
                self.tail_len -= gone;
                self.elided += gone as u64;
            } else {
                front.1.drain(..over);
                self.tail_len -= over;
                self.elided += over as u64;
            }
        }
    }

    pub(crate) fn finish(self) -> Recorded {
        let refusal = if self.nul {
            Some("it holds a NUL byte, so it is data rather than a log")
        } else if self.add_mask {
            Some("it holds a workflow add-mask command, which a replay cannot honor")
        } else {
            None
        };
        let mut elided = self.elided;
        let tail: Vec<(Stream, Vec<u8>)> = self.tail.into();
        if elided == 0 {
            let records = coalesce(self.head.into_iter().chain(tail));
            return Recorded {
                body: Body {
                    records,
                    elided_at: None,
                },
                refusal,
            };
        }
        let mut head = coalesce(self.head);
        let mut tail = coalesce(tail);
        // The cut falls on a character: what a cut split is left out with the rest.
        if let Some((_, data)) = head.last_mut() {
            let cut = incomplete_suffix(data);
            data.truncate(data.len() - cut);
            elided += cut as u64;
        }
        if let Some((_, data)) = tail.first_mut() {
            let cut = orphan_prefix(data);
            data.drain(..cut);
            elided += cut as u64;
        }
        head.retain(|(_, data)| !data.is_empty());
        tail.retain(|(_, data)| !data.is_empty());
        let at = head.len();
        head.extend(tail);
        Recorded {
            body: Body {
                records: head,
                elided_at: Some((at, elided)),
            },
            refusal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(chunks: &[(Stream, &[u8])], head: usize, tail: usize) -> Recorded {
        let mut recorder = Recorder::new(head, tail);
        for (stream, data) in chunks {
            recorder.push(*stream, data);
        }
        recorder.finish()
    }

    fn text(body: &Body) -> String {
        body.records
            .iter()
            .map(|(stream, data)| format!("{}:{}", *stream as u8, String::from_utf8_lossy(data)))
            .collect::<Vec<_>>()
            .join("|")
    }

    #[test]
    fn a_log_under_the_cap_is_kept_whole_with_runs_of_one_stream_joined() {
        let recorded = record(
            &[
                (Stream::Out, b"one "),
                (Stream::Out, b"two\n"),
                (Stream::Err, b"warn\n"),
                (Stream::Out, b"three\n"),
            ],
            64,
            64,
        );
        assert_eq!(recorded.refusal, None);
        assert_eq!(recorded.body.elided_at, None);
        assert_eq!(text(&recorded.body), "1:one two\n|2:warn\n|1:three\n");
        assert_eq!(recorded.body.bytes(), 19);
    }

    #[test]
    fn over_the_cap_the_head_and_the_tail_are_kept_and_the_middle_is_counted() {
        let chunks: Vec<(Stream, &[u8])> = vec![
            (Stream::Out, b"aaaa"),
            (Stream::Out, b"bbbb"),
            (Stream::Out, b"cccc"),
            (Stream::Out, b"dddd"),
            (Stream::Out, b"eeee"),
        ];
        let body = record(&chunks, 4, 4).body;
        assert_eq!(text(&body), "1:aaaa|1:eeee");
        assert_eq!(body.elided_at, Some((1, 12)));
        assert_eq!(body.bytes() + body.elided(), 20);
        // The control: with room for all of it nothing is left out.
        let all = record(&chunks, 8, 12).body;
        assert_eq!(all.elided_at, None);
        assert_eq!(all.bytes(), 20);
    }

    #[test]
    fn a_cut_never_splits_a_character() {
        // Each "é" is two bytes. A head of 5 ends in the middle of the third one.
        let line = "ééééééé".as_bytes();
        let body = record(&[(Stream::Out, line)], 5, 5).body;
        for (_, data) in &body.records {
            assert!(std::str::from_utf8(data).is_ok(), "{data:?}");
        }
        let (at, count) = body.elided_at.unwrap();
        assert_eq!(at, 1);
        assert_eq!(body.bytes() + count, line.len() as u64);
        // The control: the same bytes cut at a boundary lose nothing extra.
        let aligned = record(&[(Stream::Out, line)], 4, 4).body;
        assert_eq!(aligned.bytes(), 8);
    }

    #[test]
    fn the_flags_see_what_was_left_out_too() {
        let mut recorder = Recorder::new(4, 4);
        recorder.push(Stream::Out, b"head");
        recorder.push(Stream::Out, b"::add-");
        recorder.push(Stream::Out, b"mask::value\nxxxxxxxxxxxxxxxx");
        recorder.push(Stream::Out, b"tail");
        let recorded = recorder.finish();
        assert!(recorded.refusal.unwrap().contains("add-mask"));
        assert_eq!(text(&recorded.body), "1:head|1:tail");

        let mut upper = Recorder::new(64, 64);
        upper.push(Stream::Err, b"x ##[ADD-MASK]secret");
        assert!(upper.finish().refusal.is_some());

        let mut binary = Recorder::new(64, 64);
        binary.push(Stream::Out, b"ok\0ok");
        assert!(binary.finish().refusal.unwrap().contains("NUL"));

        // The controls: the words alone, and a mask command split across two streams, are text.
        let mut calm = Recorder::new(64, 64);
        calm.push(Stream::Out, b"add-mask is a command; ::add");
        calm.push(Stream::Err, b"-mask:: is not one here");
        assert_eq!(calm.finish().refusal, None);
    }

    #[test]
    fn a_log_round_trips_through_its_stored_form() {
        let body = record(
            &[
                (Stream::Out, b"build\n"),
                (Stream::Err, b"warning: x\n"),
                (Stream::Out, b"done\n"),
            ],
            6,
            12,
        )
        .body;
        let stored = body.encode();
        let reference = body.reference(7, &stored);
        reference.validate().unwrap();
        assert_eq!(reference.object.as_deref().map(str::len), Some(64));
        assert_eq!(Body::decode(&stored, &reference).unwrap(), body);

        let whole = record(&[(Stream::Both, b"all\n")], 64, 64).body;
        let stored = whole.encode();
        let reference = whole.reference(7, &stored);
        assert_eq!(Body::decode(&stored, &reference).unwrap(), whole);
    }

    #[test]
    fn a_stored_log_that_is_not_what_the_proof_says_is_refused() {
        let body = record(&[(Stream::Out, b"hello\n")], 64, 64).body;
        let stored = body.encode();
        let reference = body.reference(7, &stored);

        let mut longer = reference.clone();
        longer.bytes += 1;
        assert!(Body::decode(&stored, &longer)
            .unwrap_err()
            .contains("totals"));
        let mut elided = reference.clone();
        elided.elided = 3;
        assert!(Body::decode(&stored, &elided)
            .unwrap_err()
            .contains("totals"));
        assert!(Body::decode(b"not deflate", &reference).is_err());

        let mut plain = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        plain.write_all(b"other format\n").unwrap();
        let other = plain.finish().unwrap();
        assert!(Body::decode(&other, &reference)
            .unwrap_err()
            .contains("unknown format"));

        let mut cut = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
        cut.write_all(MAGIC).unwrap();
        cut.write_all(&[1, 0, 0, 0, 9, b'x']).unwrap();
        let cut = cut.finish().unwrap();
        assert!(Body::decode(&cut, &reference)
            .unwrap_err()
            .contains("cut short"));

        // Larger than a log can be: a long run of zeros deflates to almost nothing.
        let mut bomb = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
        bomb.write_all(MAGIC).unwrap();
        bomb.write_all(&vec![0u8; (HEAD + TAIL) * FRAMING_FACTOR + 8192])
            .unwrap();
        let bomb = bomb.finish().unwrap();
        assert!(bomb.len() < 100_000);
        assert!(Body::decode(&bomb, &reference)
            .unwrap_err()
            .contains("more than a log"));
    }

    #[test]
    fn the_reference_is_validated_and_the_empty_log_needs_no_object() {
        let empty = LogRef::empty(1);
        empty.validate().unwrap();
        assert_eq!(empty.content(), None);
        let json = serde_json::to_string(&empty).unwrap();
        assert_eq!(json, r#"{"v":1,"created":1}"#);

        let object = "a".repeat(64);
        let good = LogRef {
            v: 1,
            created: 1,
            object: Some(object.clone()),
            size: 10,
            bytes: 20,
            elided: 0,
        };
        good.validate().unwrap();
        let content = good.content().unwrap();
        assert_eq!(content.len(), 64);
        assert_ne!(content, object);
        let mut bad = vec![good.clone(); 8];
        bad[0].v = 2;
        bad[1].object = Some("A".repeat(64));
        bad[2].object = Some("a".repeat(63));
        bad[3].size = MAX_STORED as u64 + 1;
        bad[4].bytes = (HEAD + TAIL) as u64 + 1;
        bad[5].object = None;
        bad[6].bytes = 0;
        bad[7].size = 0;
        for (index, reference) in bad.iter().enumerate() {
            assert!(reference.validate().is_err(), "case {index}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_secret_in_what_is_kept_refuses_the_log_and_the_allow_path_names_it() {
        use crate::capture_guard::Guard;
        use std::sync::Arc;
        let guard = |allow: Option<&str>| {
            Arc::new(
                Guard::new(
                    [("DEPLOY_TOKEN".to_owned(), b"hunter2hunter2".to_vec())],
                    allow,
                    None,
                )
                .unwrap(),
            )
        };
        let body = record(
            &[
                (Stream::Out, b"deploying with hunter2hunter2 now\n"),
                (Stream::Err, b"fine\n"),
            ],
            64,
            64,
        )
        .body;
        let reason = body.secret_reason(&guard(None)).unwrap();
        assert!(reason.contains("$DEPLOY_TOKEN"), "{reason}");
        assert!(!reason.contains("hunter2"), "{reason}");
        // The control: the same log, allowed by its path, and a log without the value.
        assert_eq!(body.secret_reason(&guard(Some(LOG_PATH))), None);
        let clean = record(&[(Stream::Out, b"fine\n")], 64, 64).body;
        assert_eq!(clean.secret_reason(&guard(None)), None);
        // A value cut by the elision is not stored, so it is not a reason.
        let cut = record(
            &[
                (Stream::Out, b"head\n"),
                (
                    Stream::Out,
                    b"hunter2hunter2 in the middle of a long line......",
                ),
                (Stream::Out, b"tail\n"),
            ],
            5,
            5,
        )
        .body;
        assert_eq!(cut.secret_reason(&guard(None)), None);
    }
}

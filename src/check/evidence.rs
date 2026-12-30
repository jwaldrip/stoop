//! A Git ref locates a record, never authorizes it. The wire layout is a
//! big-endian u32 length, that many signed JSON bytes, a 64-byte Ed25519
//! signature, the combined log, then the outputs tar. Sizes and BLAKE3
//! digests of both objects are inside the signature, including empty logs.
use super::{
    outputs,
    policy::{key_id, Check},
    Capture, MAX_LOG, MAX_OUTPUTS,
};
use crate::{capture_guard::Guard, pass, sync::Remote};
use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    fs::{DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

// v2 fixes the guest UID/GID and carries status and files on a separate pipe.
const SCHEMA: &str = "stoop.check/2";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const BILLION: u64 = 1_000_000_000;

#[cfg(test)]
mod tests;

fn key_path(root: &Path, create: bool) -> Result<PathBuf, String> {
    let config = env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".config"))
        })
        .filter(|p| p.is_absolute())
        .ok_or("need an absolute XDG_CONFIG_HOME or HOME")?;
    let dir = config.join("stoop");
    if create {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)
            .map_err(|e| e.to_string())?;
    }
    let meta = dir
        .symlink_metadata()
        .map_err(|_| "no signing key directory; run stoop check keygen")?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o022 != 0 {
        return Err("signing key directory must be owned by you and not writable by others".into());
    }
    let dir = dir.canonicalize().map_err(|e| e.to_string())?;
    if root.join(".git").exists() && dir.starts_with(root) {
        return Err("the signing key must be outside the repository".into());
    }
    Ok(dir.join("check-key"))
}

pub(crate) fn keygen(root: &Path) -> Result<(), String> {
    println!("{}", create_key(&key_path(root, true)?)?);
    Ok(())
}

/// This machine's key, created when it has none. A key that exists and cannot be
/// used is an error, never replaced.
pub(crate) fn signing_key_or_new(root: &Path) -> Result<Ed25519KeyPair, String> {
    let path = key_path(root, true)?;
    if path
        .symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        eprintln!("stoop: created your signing key {}", create_key(&path)?);
    }
    signing_key(root)
}

/// Writes a new key at `path` and returns its public key.
fn create_key(path: &Path) -> Result<String, String> {
    let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| "cannot generate signing key")?;
    let pair = Ed25519KeyPair::from_pkcs8(der.as_ref()).map_err(|_| "cannot load new key")?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create signing key: {e}"))?;
    file.write_all(der.as_ref())
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "ed25519:{}",
        pass::encode_chunk(pair.public_key().as_ref())
    ))
}

pub(crate) fn signing_key(root: &Path) -> Result<Ed25519KeyPair, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(key_path(root, false)?)
        .map_err(|_| "cannot open signing key; run stoop check keygen")?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
    {
        return Err("signing key must be a private regular file owned by you (mode 0600)".into());
    }
    let mut bytes = Vec::new();
    file.take(1024)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| "invalid signing key".into())
}

pub(super) fn clock() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|t| t.as_nanos().try_into().ok())
        .ok_or_else(|| "invalid system time".into())
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Object {
    size: usize,
    blake3: String,
}

impl Object {
    fn of(bytes: &[u8]) -> Self {
        Self {
            size: bytes.len(),
            blake3: blake3::hash(bytes).to_hex().to_string(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement<'a> {
    schema: &'a str,
    stoop: &'a str,
    repository: &'a str,
    check: &'a str,
    identity: String,
    tree: &'a str,
    engine: &'a str,
    started_ns: u64,
    finished_ns: u64,
    exit: i32,
    log: Object,
    outputs: Object,
}

impl Statement<'_> {
    fn seal(&self, key: &Ed25519KeyPair, log: &[u8], outputs: &[u8]) -> (String, Vec<u8>) {
        let json = serde_json::to_vec(self).expect("serializable check statement");
        let sig = key.sign(&json);
        let mut bytes = Vec::with_capacity(4 + json.len() + 64 + log.len() + outputs.len());
        bytes.extend_from_slice(&(json.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&json);
        bytes.extend_from_slice(sig.as_ref());
        bytes.extend_from_slice(log);
        bytes.extend_from_slice(outputs);
        let leaf = leaf_name(key.public_key().as_ref(), self.finished_ns, sig.as_ref());
        (leaf, bytes)
    }
}

fn leaf_name(key: &[u8], finished: u64, signature: &[u8]) -> String {
    format!(
        "{}-{}-{}",
        key_id(key),
        finished / BILLION,
        &blake3::hash(signature).to_hex()[..16]
    )
}

fn shareable(capture: &Capture, check: &Check) -> Result<(), String> {
    let log = capture.log.as_ref().ok_or("log exceeds 1 MiB")?;
    let guard = Arc::new(Guard::from_process_env()?);
    if let Some(reason) = guard
        .scanner("log")
        .and_then(|mut scanner| scanner.feed(log))
    {
        return Err(format!("cannot share log: {reason}"));
    }
    outputs::shareable(&capture.outputs, &check.spec.outputs, &guard)
}

pub(super) fn publish(
    remote: &Remote,
    key: &Ed25519KeyPair,
    check: &Check,
    tree: &str,
    engine: &str,
    started_ns: u64,
    capture: &Capture,
) -> Result<(), String> {
    // A later failure must supersede a pass, but never upload the failed
    // process's partial artifacts or diagnostics. Withhold unsafe successes too.
    let mut exit = capture.status;
    if exit == 0 {
        if let Err(e) = shareable(capture, check) {
            eprintln!("stoop: withholding result: {}", crate::run::safe(&e));
            exit = 1;
        }
    }
    let (log, outputs) = if exit == 0 {
        (
            capture.log.as_deref().expect("checked log"),
            capture.outputs.as_slice(),
        )
    } else {
        (&[][..], &[][..])
    };
    let statement = Statement {
        schema: SCHEMA,
        stoop: VERSION,
        repository: &check.repository,
        check: &check.name,
        identity: check.identity(),
        tree,
        engine,
        started_ns,
        finished_ns: clock()?,
        exit,
        log: Object::of(log),
        outputs: Object::of(outputs),
    };
    let (leaf, bytes) = statement.seal(key, log, outputs);
    remote.publish_check(tree, &check.name, &leaf, &bytes)?;
    eprintln!(
        "stoop: published signed {} for {} ({leaf})",
        if exit == 0 { "pass" } else { "refusal" },
        check.name
    );
    Ok(())
}

pub(super) struct Replay {
    pub signer: String,
    pub finished: u64,
    pub log: Vec<u8>,
    pub outputs: Vec<u8>,
}

struct Verified<'a> {
    finished: u64,
    passed: bool,
    log: &'a [u8],
    outputs: &'a [u8],
}

fn open<'a>(
    bytes: &'a [u8],
    leaf: &str,
    key: &[u8; 32],
    tree: &str,
    identity: &str,
    version: &str,
    (oldest, now): (u64, u64),
) -> Result<Verified<'a>, String> {
    let len = u32::from_be_bytes(
        bytes
            .get(..4)
            .ok_or("missing check statement")?
            .try_into()
            .unwrap(),
    ) as usize;
    if len > 4096 || bytes.len() < 4 + len + 64 {
        return Err("invalid check statement length".into());
    }
    let (json, rest) = bytes[4..].split_at(len);
    let (sig, payload) = rest.split_at(64);
    UnparsedPublicKey::new(&ED25519, key)
        .verify(json, sig)
        .map_err(|_| "invalid check signature")?;
    let s: Statement<'_> = serde_json::from_slice(json).map_err(|_| "invalid signed statement")?;
    if s.schema != SCHEMA
        || s.stoop != version
        || s.tree != tree
        || s.identity != identity
        || !matches!(s.engine, "docker" | "container")
        || leaf != leaf_name(key, s.finished_ns, sig)
    {
        return Err("signed result does not match the tree, check, version or ref".into());
    }
    if s.finished_ns < oldest {
        return Err("signed check expired".into());
    }
    if s.finished_ns < s.started_ns || s.finished_ns > now.saturating_add(300 * BILLION) {
        return Err("invalid check timestamps".into());
    }
    if s.log.size > MAX_LOG
        || s.outputs.size > MAX_OUTPUTS
        || s.log.size + s.outputs.size != payload.len()
    {
        return Err("missing or oversized log or outputs".into());
    }
    let (log, outputs) = payload.split_at(s.log.size);
    if s.log != Object::of(log) || s.outputs != Object::of(outputs) {
        return Err("log or output digest mismatch".into());
    }
    Ok(Verified {
        finished: s.finished_ns,
        passed: s.exit == 0,
        log,
        outputs,
    })
}

pub(super) fn fresh(finished: u64, max_age: u64, now: u64) -> Result<(), String> {
    if finished < now.saturating_sub(max_age * BILLION) {
        return Err("signed check expired".into());
    }
    Ok(())
}

pub(super) fn lookup(remote: &Remote, check: &Check, tree: &str) -> Result<Replay, String> {
    if check.keys.is_empty() {
        return Err("no trusted signing key for this check".into());
    }
    let now = clock()?;
    let oldest = now.saturating_sub(check.max_age * BILLION);
    let snapshot = remote.check_snapshot(tree, &check.name, |leaf| {
        let mut parts = leaf.split('-');
        parts.next().is_some_and(|id| check.keys.contains_key(id))
            && parts
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .is_some_and(|t| t >= oldest / BILLION)
    })?;
    let identity = check.identity();
    // Names are hints only. An unrelated writer never gets to vote. Conflicting
    // results at the same signed instant favour the failure.
    // Each selected ref must match the signed time and signature below.
    // Read all ties in the newest second per key, not days of old artifacts.
    let mut latest = BTreeMap::<&str, (u64, Vec<String>)>::new();
    for name in snapshot.names() {
        let mut parts = name.rsplit('/').next().unwrap().split('-');
        let id = parts.next().unwrap();
        let Some(time) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        let (last, refs) = latest.entry(id).or_default();
        if time > *last {
            *last = time;
            refs.clear();
        }
        if time == *last {
            refs.push(name.to_owned());
        }
    }
    let names: Vec<_> = latest.into_values().flat_map(|(_, refs)| refs).collect();
    let mut newest = BTreeMap::<String, (u64, bool)>::new();
    let mut selected: Option<(u64, Replay)> = None;
    snapshot.fetch(&names, |name, bytes| {
        let leaf = name.rsplit('/').next().unwrap();
        let id = leaf.split('-').next().unwrap();
        let record = open(
            bytes,
            leaf,
            &check.keys[id],
            tree,
            &identity,
            VERSION,
            (oldest, now),
        )?;
        let slot = newest.entry(id.to_owned()).or_insert((0, true));
        if record.finished > slot.0 || (record.finished == slot.0 && !record.passed) {
            *slot = (record.finished, record.passed);
        }
        if record.passed
            && selected
                .as_ref()
                .is_none_or(|(time, _)| record.finished > *time)
        {
            selected = Some((
                record.finished,
                Replay {
                    signer: id.to_owned(),
                    finished: record.finished,
                    log: record.log.to_vec(),
                    outputs: record.outputs.to_vec(),
                },
            ));
        }
        Ok(())
    })?;
    if newest.values().any(|(_, passed)| !passed) {
        return Err("a trusted signer reported failure".into());
    }
    selected
        .map(|(_, record)| record)
        .ok_or_else(|| "no current signed pass".into())
}

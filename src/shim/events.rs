//! Bounded reader for the runtime hook newline-delimited JSON protocol.

use super::Evidence;
use serde_json::Value;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

const MAX_FILES: usize = 100_000;
const MAX_LINE_BYTES: usize = 65_536;
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Limits {
    files: usize,
    line: usize,
    file: u64,
    total: u64,
}

const LIMITS: Limits = Limits {
    files: MAX_FILES,
    line: MAX_LINE_BYTES,
    file: MAX_FILE_BYTES,
    total: MAX_TOTAL_BYTES,
};

/// A runtime is resolved by the registry, which supplies stable diagnostic strings.
#[derive(Clone, Copy)]
pub(crate) struct Runtime {
    pub id: &'static str,
    pub reason: &'static str,
}

#[derive(Debug)]
pub(crate) enum FilePath {
    Utf8(PathBuf),
    Raw(String),
}

#[derive(Debug)]
pub(crate) struct FileEvent {
    pub runtime: &'static str,
    pub op: String,
    pub path: FilePath,
    pub ok: bool,
}

#[derive(Default)]
pub(crate) struct Collected {
    pub evidence: Evidence,
    pub files: Vec<FileEvent>,
    /// These are prefixed when applied to a trace.
    pub problems: Vec<String>,
}

/// Read each event file once. Any damaged or unreadable evidence refuses a proof.
pub(crate) fn read(
    directory: &Path,
    token: &str,
    runtime: impl Fn(&str) -> Option<Runtime>,
) -> Collected {
    read_with_limits(directory, token, runtime, LIMITS)
}

/// Read through the directory opened before launch, rather than reopening its name.
#[cfg(unix)]
pub(crate) fn read_pinned(
    directory: &File,
    token: &str,
    runtime: impl Fn(&str) -> Option<Runtime>,
) -> (Collected, std::collections::HashMap<OsString, (u64, u64)>) {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::os::unix::fs::MetadataExt;

    let mut result = Collected::default();
    let mut streams = std::collections::HashMap::new();
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        result.problems.push(format!(
            "cannot open events directory: {}",
            io::Error::last_os_error()
        ));
        return (result, streams);
    }
    let dir = unsafe { libc::fdopendir(fd) };
    if dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        result
            .problems
            .push(format!("cannot read events directory: {error}"));
        return (result, streams);
    }
    let mut names = Vec::new();
    loop {
        #[cfg(target_os = "linux")]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(target_os = "macos")]
        unsafe {
            *libc::__error() = 0;
        }
        let entry = unsafe { libc::readdir(dir) };
        if entry.is_null() {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                result
                    .problems
                    .push(format!("cannot read events directory: {error}"));
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if names.len() == LIMITS.files {
            result
                .problems
                .push("event file count exceeds limit".into());
            break;
        }
        names.push(OsString::from_vec(name.to_vec()));
    }
    unsafe { libc::closedir(dir) };
    if !result.problems.is_empty() {
        return (result, streams);
    }
    names.sort_unstable();
    let mut identities = HashSet::new();
    let mut total = 0u64;
    for name in names {
        let Some((pid, inst)) = event_name(Path::new(&name)) else {
            result
                .problems
                .push("unexpected entry in events directory".into());
            break;
        };
        if !identities.insert((pid, inst.trim_start_matches('0').to_ascii_lowercase())) {
            result
                .problems
                .push("duplicate event instance identity".into());
            break;
        }
        let Ok(cname) = std::ffi::CString::new(name.as_bytes()) else {
            result.problems.push("invalid event file name".into());
            break;
        };
        let open = || {
            let fd = unsafe {
                libc::openat(
                    directory.as_raw_fd(),
                    cname.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(unsafe { File::from_raw_fd(fd) })
            }
        };
        let file = match open() {
            Ok(file) => file,
            Err(error) => {
                result
                    .problems
                    .push(format!("cannot open event file: {error}"));
                break;
            }
        };
        let before = match file.metadata() {
            Ok(metadata) if metadata.is_file() => metadata,
            _ => {
                result
                    .problems
                    .push("event entry is not a regular file".into());
                break;
            }
        };
        if before.nlink() != 1 {
            result.problems.push("event file has multiple links".into());
            break;
        }
        if before.len() > LIMITS.file || total.saturating_add(before.len()) > LIMITS.total {
            result.problems.push("event bytes exceed size limit".into());
            break;
        }
        if let Err(problem) = read_file(
            file,
            token,
            (pid, &inst),
            &runtime,
            &mut total,
            &mut result,
            Limits {
                file: before.len(),
                ..LIMITS
            },
        ) {
            result.problems.push(problem);
            break;
        }
        let unchanged = open().and_then(|file| file.metadata()).is_ok_and(|after| {
            after.is_file()
                && after.nlink() == 1
                && (
                    before.dev(),
                    before.ino(),
                    before.len(),
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                ) == (
                    after.dev(),
                    after.ino(),
                    after.len(),
                    after.mtime(),
                    after.mtime_nsec(),
                    after.ctime(),
                    after.ctime_nsec(),
                )
        });
        if !unchanged {
            result
                .problems
                .push("event file changed during collection".into());
            break;
        }
        streams.insert(name, (before.dev(), before.ino()));
    }
    (result, streams)
}

fn read_with_limits(
    directory: &Path,
    token: &str,
    runtime: impl Fn(&str) -> Option<Runtime>,
    limits: Limits,
) -> Collected {
    let mut result = Collected::default();
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => {
            result
                .problems
                .push(format!("cannot read events directory: {error}"));
            return result;
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        if paths.len() == limits.files {
            result
                .problems
                .push("event file count exceeds limit".into());
            return result;
        }
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(error) => {
                result
                    .problems
                    .push(format!("cannot read event directory entry: {error}"));
                return result;
            }
        }
    }
    paths.sort_unstable();
    let mut identities = HashSet::new();
    let mut total = 0u64;
    for path in paths {
        let Some((pid, inst)) = event_name(&path) else {
            result
                .problems
                .push("unexpected entry in events directory".into());
            break;
        };
        let identity = (pid, inst.trim_start_matches('0').to_ascii_lowercase());
        if !identities.insert(identity) {
            result
                .problems
                .push("duplicate event instance identity".into());
            break;
        }
        let file = match open_file(&path) {
            Ok(file) => file,
            Err(error) => {
                result
                    .problems
                    .push(format!("cannot open event file: {error}"));
                break;
            }
        };
        let length = match file.metadata() {
            Ok(metadata) if metadata.is_file() => metadata.len(),
            Ok(_) => {
                result
                    .problems
                    .push("event entry is not a regular file".into());
                break;
            }
            Err(error) => {
                result
                    .problems
                    .push(format!("cannot inspect event file: {error}"));
                break;
            }
        };
        if length > limits.file {
            result.problems.push("event file exceeds size limit".into());
            break;
        }
        if total.saturating_add(length) > limits.total {
            result
                .problems
                .push("total event bytes exceed limit".into());
            break;
        }
        if let Err(problem) = read_file(
            file,
            token,
            (pid, &inst),
            &runtime,
            &mut total,
            &mut result,
            Limits {
                file: length,
                ..limits
            },
        ) {
            result.problems.push(problem);
            break;
        }
    }
    result
}

fn event_name(path: &Path) -> Option<(u64, String)> {
    let name = path.file_name()?.to_str()?.strip_suffix(".ndjson")?;
    let (pid, inst) = name.split_once('-')?;
    if pid.is_empty()
        || !pid.bytes().all(|b| b.is_ascii_digit())
        || inst.len() < 16
        || !inst.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    Some((pid.parse().ok()?, inst.to_owned()))
}

fn open_file(path: &Path) -> io::Result<File> {
    // A FIFO or a symlink is not an event file. Nonblocking prevents a substituted
    // FIFO from holding up collection between the metadata check and open.
    if !fs::symlink_metadata(path)?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT keeps an entry swap from following a link.
        options.custom_flags(0x0020_0000);
    }
    options.open(path)
}

fn read_file(
    file: File,
    token: &str,
    filename: (u64, &str),
    runtime: &impl Fn(&str) -> Option<Runtime>,
    total: &mut u64,
    result: &mut Collected,
    limits: Limits,
) -> Result<(), String> {
    let mut reader = BufReader::new(file);
    let mut file_bytes = 0u64;
    let mut line = Vec::new();
    let mut seen = HashSet::new();
    let mut highest = 0u64;
    let mut instance = None;
    let mut sync = true;
    let mut version = 1;
    let mut bye = false;
    loop {
        line.clear();
        let n = Read::take(&mut reader, (limits.line + 1) as u64)
            .read_until(b'\n', &mut line)
            .map_err(|error| format!("cannot read event file: {error}"))?;
        if n == 0 {
            break;
        }
        if bye {
            return Err(format!(
                "the event stream of process {} continues after bye",
                filename.0
            ));
        }
        file_bytes = file_bytes.saturating_add(n as u64);
        *total = total.saturating_add(n as u64);
        if file_bytes > limits.file {
            return Err("event file exceeds size limit".into());
        }
        if *total > limits.total {
            return Err("total event bytes exceed limit".into());
        }
        if n > limits.line {
            return Err("event line exceeds size limit".into());
        }
        if !line.ends_with(b"\n") {
            return Err("event file ends without a newline".into());
        }
        let event = serde_json::from_slice::<UniqueValue>(&line)
            .map_err(|error| format!("event line is not a JSON object: {error}"))?
            .0;
        if !event.is_object() {
            return Err("event line is not a JSON object".into());
        }
        let seq = event
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| "event sequence is missing or invalid".to_string())?;
        // A contiguous sequence ending at seq requires at least seq + 1
        // records, and each record requires at least one byte of this file.
        if seq >= limits.file {
            return Err("event sequence exceeds limit".into());
        }
        if version == 2 && seq != seen.len() as u64 {
            return Err("event sequence is out of order".into());
        }
        if !seen.insert(seq) {
            return Err("event sequence is duplicated".into());
        }
        highest = highest.max(seq);
        let kind = string(&event, "t")?;
        if instance.is_none() {
            if kind != "hello" || seq != 0 {
                return Err("first event is not hello sequence zero".into());
            }
            version = event
                .get("v")
                .and_then(Value::as_u64)
                .filter(|version| matches!(version, 1 | 2))
                .ok_or_else(|| "unsupported event protocol version".to_string())?;
            if string(&event, "run")? != token {
                return Err("event run token does not match".into());
            }
            let id = string(&event, "rt")?;
            let found = runtime(id).ok_or_else(|| "unknown event runtime".to_string())?;
            string(&event, "rtv")?;
            let pid = unsigned(&event, "pid")?;
            unsigned(&event, "ppid")?;
            let inst = string(&event, "inst")?;
            if pid != filename.0 || inst != filename.1 {
                return Err("hello does not match event filename".into());
            }
            sync = event
                .get("sync")
                .and_then(Value::as_bool)
                .ok_or_else(|| "hello sync is missing or invalid".to_string())?;
            let count = result.evidence.hellos.entry(found.id).or_insert(0);
            *count = count.saturating_add(1);
            instance = Some(found);
            continue;
        }
        let runtime = instance.expect("hello established the runtime");
        match kind {
            "env" => {
                let op = string(&event, "op")?;
                match op {
                    "enum" => {
                        if event.get("name").is_some() || event.get("namex").is_some() {
                            return Err("environment enumeration has a name".into());
                        }
                        result.evidence.enumerated.get_or_insert(runtime.reason);
                    }
                    "get" | "has" | "set" | "unset" => {
                        let name = env_name(&event)?;
                        if matches!(op, "get" | "has") && !is_shim_name(&name) {
                            result.evidence.env.entry(name).or_insert(runtime.reason);
                        }
                    }
                    _ => return Err("unknown environment operation".into()),
                }
            }
            "file" => {
                let op = string(&event, "op")?;
                if !matches!(
                    op,
                    "open" | "stat" | "lstat" | "access" | "readlink" | "readdir" | "realpath"
                ) {
                    return Err("unknown file operation".into());
                }
                let path = match (event.get("p"), event.get("px")) {
                    (Some(Value::String(path)), None) => {
                        let path = PathBuf::from(path);
                        if !path.is_absolute() || path.as_os_str().as_encoded_bytes().contains(&0) {
                            return Err("file event path is not an absolute path".into());
                        }
                        FilePath::Utf8(path)
                    }
                    (None, Some(Value::String(hex)))
                        if hex.len().is_multiple_of(2)
                            && hex.bytes().all(|b| b.is_ascii_hexdigit()) =>
                    {
                        FilePath::Raw(hex.clone())
                    }
                    _ => return Err("file event path is missing or invalid".into()),
                };
                let ok = event
                    .get("ok")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| "file event result is missing or invalid".to_string())?;
                result.evidence.file_events = result.evidence.file_events.saturating_add(1);
                result.files.push(FileEvent {
                    runtime: runtime.id,
                    op: op.to_owned(),
                    path,
                    ok,
                });
            }
            "spawn" => {
                string(&event, "exe")?;
            }
            "cap" => {
                if string(&event, "what")? != "file" {
                    return Err("unknown event cap".into());
                }
                result.evidence.capped = true;
            }
            "lost" | "fault" => {
                let why = string(&event, "why")?;
                return Err(format!("{kind}: {why}"));
            }
            "bye" => bye = true,
            _ => return Err("unknown event type".into()),
        }
    }
    if seen.is_empty() {
        return Err(format!(
            "the event stream of process {} has no opening record",
            filename.0
        ));
    }
    if highest != (seen.len() - 1) as u64 {
        return Err("event sequence has a gap".into());
    }
    if !sync && !bye {
        return Err("asynchronous event file has no bye".into());
    }
    Ok(())
}

// serde_json::Value keeps the last occurrence of a member. Detect duplicates
// while decoding, including in ignored extension values, before dispatch.
struct UniqueValue(Value);

impl<'de> serde::Deserialize<'de> for UniqueValue {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueVisitor {
            type Value = UniqueValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("JSON without duplicate object members")
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Bool(value)))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(value)))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::from(value)))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<Self::Value, E> {
                serde_json::Number::from_f64(value)
                    .map(|number| UniqueValue(Value::Number(number)))
                    .ok_or_else(|| E::custom("invalid JSON number"))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value.to_owned())))
            }

            fn visit_string<E: serde::de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::String(value)))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(UniqueValue(Value::Null))
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut sequence: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(UniqueValue(value)) = sequence.next_element()? {
                    values.push(value);
                }
                Ok(UniqueValue(Value::Array(values)))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut entries: A,
            ) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some(key) = entries.next_key::<String>()? {
                    if values.contains_key(&key) {
                        return Err(serde::de::Error::custom("duplicate JSON member"));
                    }
                    values.insert(key, entries.next_value::<UniqueValue>()?.0);
                }
                Ok(UniqueValue(Value::Object(values)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

fn string<'a>(event: &'a Value, key: &str) -> Result<&'a str, String> {
    event
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("event {key} is missing or invalid"))
}

fn unsigned(event: &Value, key: &str) -> Result<u64, String> {
    event
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("event {key} is missing or invalid"))
}

pub(crate) fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |b: u8| (b as char).to_digit(16).map(|n| n as u8);
            Some((digit(pair[0])? << 4) | digit(pair[1])?)
        })
        .collect()
}

fn env_name(event: &Value) -> Result<String, String> {
    let name: OsString = match (event.get("name"), event.get("namex")) {
        (Some(Value::String(name)), None) => OsString::from(name),
        (None, Some(Value::String(hex))) => {
            let bytes =
                decode_hex(hex).ok_or_else(|| "environment name hex is invalid".to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                OsString::from_vec(bytes)
            }
            #[cfg(not(unix))]
            {
                OsString::from(
                    String::from_utf8(bytes)
                        .map_err(|_| "environment name is not UTF-8".to_string())?,
                )
            }
        }
        _ => return Err("environment name is missing or ambiguous".into()),
    };
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&b'=') {
        return Err("environment name is invalid".into());
    }
    Ok(crate::run::env_key(OsStr::new(&name)))
}

fn is_shim_name(name: &str) -> bool {
    crate::env_relevance::reserved_shim_name(name)
}

pub(crate) fn refusal_for_display(reason: &str, redact_paths: bool) -> String {
    // Hook reasons can contain paths in free-form fault text as well as file
    // events, so do not try to extract a path from an untrusted string.
    if redact_paths && reason.starts_with("runtime hook evidence:") {
        "runtime hook evidence: [details redacted]".into()
    } else {
        crate::run::safe(reason)
    }
}

#[cfg(test)]
#[path = "events_tests.rs"]
mod tests;

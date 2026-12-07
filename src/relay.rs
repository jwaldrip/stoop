//! Per-job pass relay. Credentials enter the daemon through a pipe, never its
//! arguments or environment. The socket protocol is shared with `pass`.

use crate::http::{self, Body};
use crate::metrics::send::{self, Credentials};
use crate::pass::{self, Envelope, Pathset, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FLUSH_MS: u64 = 120_000;
const QUEUE_LIMIT: usize = 256;
const MAX_CLIENTS: usize = 64;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Startup {
    service_url: String,
    request_url: Option<String>,
    request_token: Option<String>,
}

pub(crate) fn command(args: &[OsString]) -> i32 {
    let result = match args.first().and_then(|v| v.to_str()) {
        Some("start") if args.len() == 3 && args[1] == "--url" => start(args[2].as_os_str()),
        Some("flush") if args.len() == 1 => control(
            Request::Flush {
                deadline_ms: 30_000,
            },
            Duration::from_secs(31),
        ),
        Some("flush") if args.len() == 3 && args[1] == "--deadline-ms" => {
            match args[2].to_str().and_then(|v| v.parse::<u64>().ok()) {
                Some(ms) if ms <= MAX_FLUSH_MS => control(
                    Request::Flush { deadline_ms: ms },
                    Duration::from_millis(ms.saturating_add(1000)),
                ),
                _ => Err("invalid flush deadline".into()),
            }
        }
        Some("stop") if args.len() == 1 => control(Request::Stop, CALL_TIMEOUT),
        Some("serve") if args.len() == 1 => return serve_child(),
        _ => {
            eprintln!("usage: stoop relay start --url ORIGIN | flush [--deadline-ms N] | stop");
            return 2;
        }
    };
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("stoop: relay: {error}");
            1
        }
    }
}

fn socket_path() -> Result<PathBuf, String> {
    let root = std::env::var_os("RUNNER_TEMP").ok_or("RUNNER_TEMP is not set")?;
    Ok(PathBuf::from(root).join("stoop/relay.sock"))
}

fn start(url: &OsStr) -> Result<(), String> {
    let url = url
        .to_str()
        .ok_or("invalid service origin")?
        .trim_end_matches('/');
    http::service_origin(url).ok_or("invalid service origin")?;
    let startup = Startup {
        service_url: url.to_owned(),
        request_url: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_URL"),
        request_token: crate::run::id_token_string("ACTIONS_ID_TOKEN_REQUEST_TOKEN"),
    };
    let executable = std::env::current_exe().map_err(|_| "cannot locate stoop")?;
    let mut command = Command::new(executable);
    command
        .args(["relay", "serve"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // The service address may also have been supplied in a workflow input.
    // Do not leave it, or either OIDC request value, in the daemon environment.
    for (key, value) in std::env::vars_os() {
        let bytes = value.as_os_str().as_bytes();
        if contains(bytes, url.as_bytes())
            || startup
                .request_url
                .as_ref()
                .is_some_and(|v| contains(bytes, v.as_bytes()))
            || startup
                .request_token
                .as_ref()
                .is_some_and(|v| contains(bytes, v.as_bytes()))
        {
            command.env_remove(key);
        }
    }
    let mut child = command.spawn().map_err(|_| "cannot start relay")?;
    let result = (|| {
        let mut input = child.stdin.take().ok_or("cannot start relay")?;
        pass::write_frame(&mut input, &startup).map_err(|_| "cannot start relay")?;
        drop(input);
        let output = child.stdout.take().ok_or("cannot start relay")?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::spawn(move || {
            let mut output = output;
            let _ = tx.send(pass::read_frame::<Response>(&mut output));
        });
        match rx.recv_timeout(CALL_TIMEOUT) {
            Ok(Ok(Response::Ok)) => Ok(()),
            Ok(Ok(Response::Error { message, .. })) => Err(message),
            _ => Err("relay did not start".into()),
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn control(request: Request, timeout: Duration) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    match pass::exchange(&socket_path()?, &request, deadline)
        .map_err(|error| format!("relay unavailable: {error}"))?
    {
        Response::Ok => Ok(()),
        Response::Flushed {
            published,
            failed: 0,
        } => {
            println!("stoop: relay: published {published} passes");
            Ok(())
        }
        Response::Flushed { published, failed } => Err(format!(
            "published {published} passes; {failed} deliveries failed"
        )),
        Response::Error { message, .. } => Err(message),
        _ => Err("invalid relay response".into()),
    }
}

fn serve_child() -> i32 {
    let startup: Startup = match pass::read_frame(&mut std::io::stdin().lock()) {
        Ok(startup) => startup,
        Err(_) => return 1,
    };
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = serve(startup, &ready_tx);
        if let Err(error) = result {
            let _ = ready_tx.try_send(Err(error));
        }
    });
    let ready = match ready_rx.recv_timeout(CALL_TIMEOUT) {
        Ok(Ok(())) => Response::Ok,
        Ok(Err(message)) => failure("unavailable", &message),
        Err(_) => failure("unavailable", "relay failed to start"),
    };
    let ok = matches!(ready, Response::Ok);
    {
        let mut output = std::io::stdout().lock();
        if pass::write_frame(&mut output, &ready).is_err() || output.flush().is_err() || !ok {
            return 1;
        }
    }
    // The server thread owns the listener and queue; keep this process alive.
    loop {
        match ready_rx.recv() {
            Err(_) | Ok(Err(_)) => return 0,
            Ok(Ok(())) => {}
        }
    }
}

fn serve(startup: Startup, ready: &mpsc::SyncSender<Result<(), String>>) -> Result<(), String> {
    let origin = http::service_origin(&startup.service_url)
        .ok_or("invalid service origin")?
        .to_owned();
    let credentials = match (startup.request_url, startup.request_token) {
        (Some(url), Some(token)) => Some(Credentials::from_parts(url, token)),
        _ => None,
    };
    let state = crate::journal::JobState::open()?;
    let guard = state.lock()?;
    let path = socket_path()?;
    let executable = executable_identity()?;
    remove_stale_socket(&path)?;
    let listener = UnixListener::bind(&path).map_err(|_| "cannot bind relay socket")?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(|_| "cannot secure relay socket")?;
    let socket_id =
        identity(&fs::symlink_metadata(&path).map_err(|_| "cannot inspect relay socket")?);
    listener
        .set_nonblocking(true)
        .map_err(|_| "cannot start relay socket")?;
    drop(guard);

    let service = Arc::new(Service {
        origin,
        credentials,
        token: Mutex::new(None),
    });
    let (tx, rx) = mpsc::sync_channel(QUEUE_LIMIT);
    let progress = Arc::new(Progress::default());
    let worker_service = Arc::clone(&service);
    let worker_progress = Arc::clone(&progress);
    std::thread::spawn(move || work_queue(rx, worker_service, worker_progress));
    let server = Arc::new(Server {
        service,
        queue: tx,
        progress,
        executable,
        pathsets: Mutex::new(HashMap::new()),
        uploads: Mutex::new(HashMap::new()),
        blobs: Mutex::new(HashMap::new()),
        stopped: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
    });
    ready.send(Ok(())).map_err(|_| "startup receiver closed")?;
    while !server.stopped.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                if server.clients.fetch_add(1, Ordering::AcqRel) >= MAX_CLIENTS {
                    server.clients.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let server = Arc::clone(&server);
                std::thread::spawn(move || {
                    handle(stream, &server);
                    server.clients.fetch_sub(1, Ordering::AcqRel);
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10))
            }
            Err(_) => break,
        }
    }
    if let Ok(_guard) = state.lock() {
        if fs::symlink_metadata(&path)
            .ok()
            .is_some_and(|meta| meta.file_type().is_socket() && identity(&meta) == socket_id)
        {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn remove_stale_socket(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("cannot inspect relay socket".into()),
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
                return Err("relay socket path is occupied".into());
            }
            match UnixStream::connect(path) {
                Ok(_) => Err("relay is already running".into()),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).map_err(|_| "cannot remove stale relay socket".into())
                }
                Err(_) => Err("cannot check existing relay socket".into()),
            }
        }
    }
}

fn identity(metadata: &fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

#[cfg(target_os = "linux")]
fn executable_identity() -> Result<(u64, u64), String> {
    fs::metadata("/proc/self/exe")
        .map(|meta| identity(&meta))
        .map_err(|_| "cannot identify relay executable".into())
}

#[cfg(target_os = "macos")]
fn executable_identity() -> Result<(u64, u64), String> {
    std::env::current_exe()
        .and_then(fs::metadata)
        .map(|meta| identity(&meta))
        .map_err(|_| "cannot identify relay executable".into())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn executable_identity() -> Result<(u64, u64), String> {
    Err("relay peer identity is not supported on this platform".into())
}

#[cfg(target_os = "linux")]
fn peer(stream: &UnixStream, expected: (u64, u64)) -> Option<(bool, i32)> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the socket, output buffer and length are valid for getsockopt.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<libc::ucred>()
    {
        return None;
    }
    let credentials = unsafe { credentials.assume_init() };
    if credentials.uid != unsafe { libc::geteuid() } || credentials.pid <= 0 {
        return None;
    }
    let executable = fs::metadata(format!("/proc/{}/exe", credentials.pid)).ok()?;
    Some((identity(&executable) == expected, credentials.pid))
}

#[cfg(target_os = "macos")]
fn peer(stream: &UnixStream, expected: (u64, u64)) -> Option<(bool, i32)> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: the socket and output pointers are valid.
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0
        || uid != unsafe { libc::geteuid() }
    {
        return None;
    }
    let mut pid: libc::pid_t = 0;
    let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: the socket, PID buffer and length are valid for getsockopt.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<libc::pid_t>()
        || pid <= 0
    {
        return None;
    }
    let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: path is a writable buffer of the supplied size.
    let count = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if count <= 0 {
        return None;
    }
    let path = OsStr::from_bytes(&path[..count as usize]);
    let metadata = fs::metadata(path).ok()?;
    Some((identity(&metadata) == expected, pid))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer(_stream: &UnixStream, _expected: (u64, u64)) -> Option<(bool, i32)> {
    None
}

struct Service {
    origin: String,
    credentials: Option<Credentials>,
    token: Mutex<Option<(String, Instant)>>,
}

impl Service {
    fn bearer(&self, deadline: Instant, refresh: bool) -> Result<String, &'static str> {
        let credentials = self.credentials.as_ref().ok_or("unauthenticated")?;
        let mut token = self.token.lock().map_err(|_| "unavailable")?;
        if !refresh {
            if let Some((value, until)) = token.as_ref() {
                if *until > Instant::now() {
                    return Ok(value.clone());
                }
            }
        }
        let value = send::token(credentials, &self.origin, deadline).map_err(|_| "unavailable")?;
        *token = Some((value.clone(), Instant::now() + Duration::from_secs(180)));
        Ok(value)
    }

    fn api(
        &self,
        method: &str,
        endpoint: &str,
        body: &Value,
        deadline: Instant,
    ) -> Result<(u16, Value), &'static str> {
        let body = serde_json::to_string(body).map_err(|_| "invalid request")?;
        let url = format!("{}{endpoint}", self.origin);
        for refresh in [false, true] {
            let bearer = self.bearer(deadline, refresh)?;
            let authorization = format!("Bearer {bearer}");
            let headers = [
                ("Authorization", authorization.as_str()),
                ("Content-Type", "application/json"),
            ];
            let mut response = Vec::new();
            let status = http::request(
                http::Request {
                    method,
                    url: &url,
                    headers: &headers,
                    body: Body::Json(&body),
                    max_response: pass::MAX_FRAME as u64,
                    deadline,
                },
                &mut response,
            )
            .map_err(|_| "unavailable")?;
            if status == 401 && !refresh {
                continue;
            }
            if status == 204 {
                return Ok((status, Value::Null));
            }
            if !(200..300).contains(&status) {
                return Ok((status, Value::Null));
            }
            let document =
                serde_json::from_slice(&response).map_err(|_| "invalid service response")?;
            return Ok((status, document));
        }
        Err("unauthenticated")
    }

    fn upload(&self, hash: &str, size: u64, file: &mut File) -> Result<(), &'static str> {
        let deadline = Instant::now() + TRANSFER_TIMEOUT;
        let (status, answer) = self.api(
            "POST",
            "/v1/blobs:missing",
            &json!({"hash": hash, "size": size}),
            deadline,
        )?;
        if status != 200 {
            return Err("blob reservation failed");
        }
        if answer.get("exists").and_then(Value::as_bool) == Some(true) {
            return Ok(());
        }
        let url = answer
            .get("url")
            .and_then(Value::as_str)
            .ok_or("invalid upload response")?;
        let headers = signed_headers(&answer)?;
        let borrowed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        file.seek(SeekFrom::Start(0))
            .map_err(|_| "cannot read blob")?;
        let status = http::request(
            http::Request {
                method: "PUT",
                url,
                headers: &borrowed,
                body: Body::File(file),
                max_response: 4096,
                deadline,
            },
            &mut std::io::sink(),
        )
        .map_err(|_| "blob upload failed")?;
        if !(200..300).contains(&status) && status != 412 {
            return Err("blob upload failed");
        }
        let (status, _) = self.api(
            "POST",
            "/v1/blobs:finalize",
            &json!({"hash": hash}),
            deadline,
        )?;
        if status == 204 {
            Ok(())
        } else {
            Err("blob verification failed")
        }
    }

    fn download(&self, hash: &str, mut file: File) -> Result<File, &'static str> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        let (status, answer) =
            self.api("POST", "/v1/blobs:get", &json!({"hash": hash}), deadline)?;
        if status != 200 {
            return Err("blob unavailable");
        }
        let url = answer
            .get("url")
            .and_then(Value::as_str)
            .ok_or("invalid download response")?;
        let headers = signed_headers(&answer)?;
        let borrowed: Vec<(&str, &str)> = headers
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let status = http::request(
            http::Request {
                method: "GET",
                url,
                headers: &borrowed,
                body: Body::Empty,
                max_response: pass::MAX_BLOB_SIZE,
                deadline,
            },
            &mut file,
        )
        .map_err(|_| "blob download failed")?;
        if status != 200 {
            return Err("blob download failed");
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|_| "cannot verify blob")?;
        let mut hasher = blake3::Hasher::new();
        std::io::copy(&mut file, &mut hasher).map_err(|_| "cannot verify blob")?;
        if hasher.finalize().to_hex().as_str() != hash {
            return Err("blob hash mismatch");
        }
        Ok(file)
    }
}

fn signed_headers(answer: &Value) -> Result<Vec<(String, String)>, &'static str> {
    let headers = answer
        .get("headers")
        .and_then(Value::as_object)
        .ok_or("invalid signed headers")?;
    if headers.len() > 32 {
        return Err("invalid signed headers");
    }
    headers
        .iter()
        .map(|(k, v)| {
            Ok((
                k.clone(),
                v.as_str().ok_or("invalid signed headers")?.to_owned(),
            ))
        })
        .collect()
}

type Blob = Arc<Mutex<File>>;
struct Upload {
    file: File,
    expected: u64,
    received: u64,
    hasher: blake3::Hasher,
}
struct Server {
    service: Arc<Service>,
    queue: mpsc::SyncSender<Work>,
    progress: Arc<Progress>,
    executable: (u64, u64),
    pathsets: Mutex<HashMap<String, (Instant, Vec<Pathset>)>>,
    uploads: Mutex<HashMap<(i32, String), Upload>>,
    blobs: Mutex<HashMap<String, Blob>>,
    stopped: AtomicBool,
    clients: AtomicUsize,
}

enum Work {
    Blob {
        owner: i32,
        hash: String,
        size: u64,
        file: Blob,
    },
    Publish {
        owner: i32,
        envelope: Envelope,
    },
    Contradict {
        key: String,
        signature: String,
    },
}
#[derive(Default)]
struct Counts {
    queued: u64,
    done: u64,
    published: u64,
    failed: u64,
    stopping: bool,
}
#[derive(Default)]
struct Progress {
    counts: Mutex<Counts>,
    changed: Condvar,
}

fn enqueue(server: &Server, work: Work) -> Response {
    let Ok(mut counts) = server.progress.counts.lock() else {
        return failure("unavailable", "publish queue unavailable");
    };
    if counts.stopping {
        return failure("unavailable", "relay is stopping");
    }
    match server.queue.try_send(work) {
        Ok(()) => {
            counts.queued += 1;
            Response::Queued
        }
        Err(_) => failure("unavailable", "publish queue is full or unavailable"),
    }
}

fn work_queue(rx: mpsc::Receiver<Work>, service: Arc<Service>, progress: Arc<Progress>) {
    let mut failed_blobs: HashMap<i32, HashSet<String>> = HashMap::new();
    while let Ok(work) = rx.recv() {
        let mut published = false;
        let result = match work {
            Work::Blob {
                owner,
                hash,
                size,
                file,
            } => {
                let result = file
                    .lock()
                    .map_err(|_| "blob unavailable")
                    .and_then(|mut file| service.upload(&hash, size, &mut file));
                if result.is_ok() {
                    if let Some(failed) = failed_blobs.get_mut(&owner) {
                        failed.remove(&hash);
                    }
                } else {
                    failed_blobs.entry(owner).or_default().insert(hash);
                }
                result
            }
            Work::Publish { owner, envelope } => {
                if failed_blobs
                    .remove(&owner)
                    .is_some_and(|failed| !failed.is_empty())
                {
                    Err("an earlier blob failed")
                } else {
                    let result = service.api(
                        "PUT",
                        "/v1/passes",
                        &serde_json::to_value(envelope).unwrap_or(Value::Null),
                        Instant::now() + TRANSFER_TIMEOUT,
                    );
                    match result {
                        Ok((204, _)) => {
                            published = true;
                            Ok(())
                        }
                        _ => Err("pass publication failed"),
                    }
                }
            }
            Work::Contradict { key, signature } => match service.api(
                "POST",
                "/v1/contradictions",
                &json!({"key":key,"signature":signature}),
                Instant::now() + TRANSFER_TIMEOUT,
            ) {
                Ok((204, _)) => Ok(()),
                _ => Err("contradiction failed"),
            },
        };
        if let Ok(mut counts) = progress.counts.lock() {
            counts.done += 1;
            counts.published += u64::from(published);
            counts.failed += u64::from(result.is_err());
            progress.changed.notify_all();
        }
    }
}

fn flush(server: &Server, ms: u64) -> Response {
    if ms > MAX_FLUSH_MS {
        return failure("invalid", "flush deadline exceeds limit");
    }
    let deadline = Instant::now() + Duration::from_millis(ms);
    let Ok(mut counts) = server.progress.counts.lock() else {
        return failure("unavailable", "publish queue unavailable");
    };
    let target = counts.queued;
    while counts.done < target {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return failure("timeout", "publish queue did not flush before the deadline");
        }
        let Ok((next, _)) = server.progress.changed.wait_timeout(counts, remaining) else {
            return failure("unavailable", "publish queue unavailable");
        };
        counts = next;
    }
    Response::Flushed {
        published: counts.published,
        failed: counts.failed,
    }
}

fn handle(mut stream: UnixStream, server: &Arc<Server>) {
    let Some((trusted, owner)) = peer(&stream, server.executable) else {
        return;
    };
    let _ = stream.set_read_timeout(Some(CALL_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CALL_TIMEOUT));
    let request = match pass::read_frame::<Request>(&mut stream) {
        Ok(request) => request,
        Err(_) => return,
    };
    let mut stop_after_reply = false;
    let response = match request {
        Request::Flush { deadline_ms } => {
            if !trusted {
                failure("forbidden", "untrusted peer")
            } else {
                flush(server, deadline_ms)
            }
        }
        Request::Stop => {
            if !trusted {
                failure("forbidden", "untrusted peer")
            } else {
                match server.progress.counts.lock() {
                    Ok(mut counts) if counts.done == counts.queued => {
                        counts.stopping = true;
                        stop_after_reply = true;
                        Response::Ok
                    }
                    Ok(_) => failure("unavailable", "flush the publish queue before stopping"),
                    Err(_) => failure("unavailable", "publish queue unavailable"),
                }
            }
        }
        _ if server.service.credentials.is_none() => {
            failure("unauthenticated", "no OIDC request credentials")
        }
        Request::Publish { envelope } => {
            if !trusted {
                failure("forbidden", "untrusted peer")
            } else if !server
                .blobs
                .lock()
                .ok()
                .is_some_and(|blobs| blobs.contains_key(&envelope.proof_hash))
            {
                failure("invalid", "proof blob is not present")
            } else {
                if let Ok(mut cache) = server.pathsets.lock() {
                    cache.remove(&envelope.key);
                }
                enqueue(server, Work::Publish { owner, envelope })
            }
        }
        Request::Contradict { key, signature } => {
            if !trusted {
                failure("forbidden", "untrusted peer")
            } else {
                if let Ok(mut cache) = server.pathsets.lock() {
                    cache.remove(&key);
                }
                enqueue(server, Work::Contradict { key, signature })
            }
        }
        Request::BlobPut {
            hash,
            offset,
            total,
            data,
        } => {
            if !trusted {
                failure("forbidden", "untrusted peer")
            } else {
                blob_put(server, owner, hash, offset, total, &data)
            }
        }
        Request::BlobGet {
            hash,
            offset,
            length,
        } => blob_get(server, &hash, offset, length),
        Request::Pathsets { key } => pathsets(server, key),
        Request::Find { key, probes } => {
            match server.service.api(
                "POST",
                "/v1/passes:find",
                &json!({"key":key,"probes":probes}),
                Instant::now() + CALL_TIMEOUT,
            ) {
                Ok((200, value)) => match serde_json::from_value(
                    value.get("passes").cloned().unwrap_or(Value::Null),
                ) {
                    Ok(passes) => Response::Found { passes },
                    _ => failure("unavailable", "invalid service response"),
                },
                Ok((404, _)) => Response::Found { passes: Vec::new() },
                _ => failure("unavailable", "pass service unavailable"),
            }
        }
        Request::Watch { .. } | Request::Unwatch { .. } => {
            failure("unsupported", "watch is not available")
        }
    };
    let _ = pass::write_frame(&mut stream, &response);
    if stop_after_reply {
        server.stopped.store(true, Ordering::Release);
    }
}

fn pathsets(server: &Server, key: String) -> Response {
    if let Ok(cache) = server.pathsets.lock() {
        if let Some((expires, pathsets)) = cache.get(&key) {
            if *expires > Instant::now() {
                return Response::Pathsets {
                    pathsets: pathsets.clone(),
                };
            }
        }
    }
    match server.service.api(
        "POST",
        "/v1/pathsets",
        &json!({"key":key}),
        Instant::now() + CALL_TIMEOUT,
    ) {
        Ok((200, value)) => match serde_json::from_value::<Vec<Pathset>>(
            value.get("pathsets").cloned().unwrap_or(Value::Null),
        ) {
            Ok(pathsets) if pathsets.len() <= 16 => {
                if let Ok(mut cache) = server.pathsets.lock() {
                    if cache.len() >= 256 {
                        cache.clear();
                    }
                    cache.insert(
                        key,
                        (Instant::now() + Duration::from_secs(1), pathsets.clone()),
                    );
                }
                Response::Pathsets { pathsets }
            }
            _ => failure("unavailable", "invalid service response"),
        },
        Ok((404, _)) => Response::Pathsets {
            pathsets: Vec::new(),
        },
        _ => failure("unavailable", "pass service unavailable"),
    }
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn temporary_file() -> Result<File, &'static str> {
    let directory = socket_path()
        .map_err(|_| "missing runner directory")?
        .parent()
        .ok_or("missing runner directory")?
        .to_path_buf();
    for _ in 0..16 {
        let name = format!(
            ".relay-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        );
        let path = directory.join(name);
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => {
                fs::remove_file(path).map_err(|_| "cannot unlink temporary blob")?;
                return Ok(file);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err("cannot create temporary blob"),
        }
    }
    Err("cannot create temporary blob")
}

fn blob_put(
    server: &Server,
    owner: i32,
    hash: String,
    offset: u64,
    total: u64,
    encoded: &str,
) -> Response {
    if !valid_hash(&hash) || total > pass::MAX_BLOB_SIZE {
        return failure("invalid", "invalid blob identity or size");
    }
    let data = match pass::decode_chunk(encoded) {
        Ok(data) => data,
        Err(_) => return failure("invalid", "invalid blob chunk"),
    };
    if offset
        .checked_add(data.len() as u64)
        .is_none_or(|end| end > total)
        || (data.is_empty() && offset < total)
    {
        return failure("invalid", "invalid blob chunk range");
    }
    let Ok(mut uploads) = server.uploads.lock() else {
        return failure("unavailable", "blob cache unavailable");
    };
    let upload_key = (owner, hash.clone());
    if offset == 0 {
        if uploads.len() >= 256 {
            return failure("unavailable", "too many in-progress blobs");
        }
        let file = match temporary_file() {
            Ok(file) => file,
            Err(message) => return failure("unavailable", message),
        };
        if uploads.contains_key(&upload_key) {
            return failure("invalid", "blob upload already in progress");
        }
        uploads.insert(
            upload_key.clone(),
            Upload {
                file,
                expected: total,
                received: 0,
                hasher: blake3::Hasher::new(),
            },
        );
    }
    let Some(upload) = uploads.get_mut(&upload_key) else {
        return failure("invalid", "blob upload not started");
    };
    if upload.received != offset || upload.expected != total {
        return failure("invalid", "blob chunks are out of order");
    }
    if upload.file.write_all(&data).is_err() {
        uploads.remove(&upload_key);
        return failure("unavailable", "cannot store blob");
    }
    upload.hasher.update(&data);
    upload.received += data.len() as u64;
    if upload.received != total {
        return Response::Ok;
    }
    let Some(upload) = uploads.remove(&upload_key) else {
        return failure("unavailable", "blob upload disappeared");
    };
    if upload.hasher.finalize().to_hex().as_str() != hash {
        return failure("invalid", "blob hash mismatch");
    }
    let file = Arc::new(Mutex::new(upload.file));
    let result = enqueue(
        server,
        Work::Blob {
            owner,
            hash: hash.clone(),
            size: total,
            file: Arc::clone(&file),
        },
    );
    if !matches!(result, Response::Queued) {
        return result;
    }
    if let Ok(mut blobs) = server.blobs.lock() {
        blobs.insert(hash, file);
        Response::Ok
    } else {
        failure("unavailable", "blob cache unavailable")
    }
}

fn blob_get(server: &Server, hash: &str, offset: u64, length: u32) -> Response {
    if !valid_hash(hash) || length as usize > pass::MAX_BLOB_CHUNK {
        return failure("invalid", "invalid blob request");
    }
    let existing = server
        .blobs
        .lock()
        .ok()
        .and_then(|blobs| blobs.get(hash).cloned());
    let file = match existing {
        Some(file) => file,
        None => {
            let file = match temporary_file().and_then(|file| server.service.download(hash, file)) {
                Ok(file) => Arc::new(Mutex::new(file)),
                Err(message) => return failure("unavailable", message),
            };
            if let Ok(mut blobs) = server.blobs.lock() {
                blobs.insert(hash.to_owned(), Arc::clone(&file));
            }
            file
        }
    };
    let Ok(mut file) = file.lock() else {
        return failure("unavailable", "blob cache unavailable");
    };
    let Ok(total) = file.metadata().map(|m| m.len()) else {
        return failure("unavailable", "cannot inspect blob");
    };
    if offset > total {
        return failure("invalid", "invalid blob offset");
    }
    let size = (total - offset).min(u64::from(length)) as usize;
    let mut data = vec![0; size];
    if file
        .seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut data))
        .is_err()
    {
        return failure("unavailable", "cannot read blob");
    }
    Response::Blob {
        hash: hash.to_owned(),
        offset,
        total,
        data: pass::encode_chunk(&data),
    }
}

fn failure(code: &str, message: &str) -> Response {
    Response::Error {
        code: code.into(),
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn read_request(stream: &mut TcpStream) -> Vec<u8> {
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
            if let Some(at) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                break at + 4;
            }
        };
        let headers = String::from_utf8_lossy(&bytes[..header_end]);
        let length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while bytes.len() - header_end < length {
            let n = stream.read(&mut buffer).unwrap();
            assert!(n > 0);
            bytes.extend_from_slice(&buffer[..n]);
        }
        bytes
    }

    fn fake_service(status: u16, delay: Duration) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let bytes = read_request(&mut stream);
            std::thread::sleep(delay);
            write!(
                stream,
                "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            bytes
        });
        (origin, thread)
    }

    fn fixture(origin: String) -> Server {
        let service = Arc::new(Service {
            origin,
            credentials: Some(Credentials::from_parts(
                "fixture-url".into(),
                "fixture-token".into(),
            )),
            token: Mutex::new(Some((
                "header.payload.signature".into(),
                Instant::now() + Duration::from_secs(60),
            ))),
        });
        let (queue, rx) = mpsc::sync_channel(QUEUE_LIMIT);
        let progress = Arc::new(Progress::default());
        std::thread::spawn({
            let service = Arc::clone(&service);
            let progress = Arc::clone(&progress);
            move || work_queue(rx, service, progress)
        });
        Server {
            service,
            queue,
            progress,
            executable: (0, 0),
            pathsets: Mutex::new(HashMap::new()),
            uploads: Mutex::new(HashMap::new()),
            blobs: Mutex::new(HashMap::new()),
            stopped: AtomicBool::new(false),
            clients: AtomicUsize::new(0),
        }
    }

    fn envelope() -> Envelope {
        Envelope {
            key: "key".into(),
            signature: "s-signature".into(),
            pathset: Pathset {
                id: "ps-pathset".into(),
                paths: Vec::new(),
            },
            content: "c-content".into(),
            proof_hash: "0".repeat(64),
            created: 1,
            duration_ms: None,
        }
    }

    #[test]
    fn slow_publish_stays_queued_after_flush_timeout() {
        let (origin, service) = fake_service(204, Duration::from_millis(250));
        let server = fixture(origin);
        assert_eq!(
            enqueue(
                &server,
                Work::Publish {
                    owner: 1,
                    envelope: envelope()
                }
            ),
            Response::Queued
        );
        assert!(matches!(flush(&server, 20), Response::Error { code, .. } if code == "timeout"));
        assert_eq!(
            flush(&server, 3000),
            Response::Flushed {
                published: 1,
                failed: 0
            }
        );
        let request = service.join().unwrap();
        assert!(request.starts_with(b"PUT /v1/passes HTTP/1.1\r\n"));
    }

    #[test]
    fn absent_pathsets_are_a_cache_miss() {
        let (origin, service) = fake_service(404, Duration::ZERO);
        let server = fixture(origin);
        assert_eq!(
            pathsets(&server, "key".into()),
            Response::Pathsets {
                pathsets: Vec::new()
            }
        );
        service.join().unwrap();
    }

    #[test]
    fn blob_finalizes_before_its_pass_is_published() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let upload_url = format!("{origin}/signed-upload");
        let payload = b"output bytes";
        let hash = blake3::hash(payload).to_hex().to_string();
        let service = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for stage in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let request = read_request(&mut stream);
                let body = if stage == 0 {
                    json!({
                        "exists": false,
                        "url": upload_url,
                        "headers": {
                            "Content-Length": payload.len().to_string(),
                            "x-goog-if-generation-match": "0"
                        }
                    })
                    .to_string()
                } else {
                    String::new()
                };
                let status = if stage <= 1 { 200 } else { 204 };
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).unwrap();
                requests.push(request);
            }
            requests
        });
        let server = fixture(origin);
        let path = std::env::temp_dir().join(format!(
            "stoop-relay-order-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        fs::remove_file(path).unwrap();
        file.write_all(payload).unwrap();
        assert_eq!(
            enqueue(
                &server,
                Work::Blob {
                    owner: 1,
                    hash: hash.clone(),
                    size: payload.len() as u64,
                    file: Arc::new(Mutex::new(file))
                }
            ),
            Response::Queued
        );
        let mut proof = envelope();
        proof.proof_hash = hash;
        assert_eq!(
            enqueue(
                &server,
                Work::Publish {
                    owner: 1,
                    envelope: proof
                }
            ),
            Response::Queued
        );
        assert_eq!(
            flush(&server, 3000),
            Response::Flushed {
                published: 1,
                failed: 0
            }
        );
        let requests = service.join().unwrap();
        assert!(requests[0].starts_with(b"POST /v1/blobs:missing "));
        assert!(requests[1].starts_with(b"PUT /signed-upload "));
        assert!(requests[1].ends_with(payload));
        assert!(!String::from_utf8_lossy(&requests[1])
            .to_ascii_lowercase()
            .contains("authorization:"));
        assert!(requests[2].starts_with(b"POST /v1/blobs:finalize "));
        assert!(requests[3].starts_with(b"PUT /v1/passes "));
    }

    #[test]
    fn failed_blob_blocks_only_its_own_publication() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let service = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for status in [503, 204] {
                let (mut stream, _) = listener.accept().unwrap();
                requests.push(read_request(&mut stream));
                write!(
                    stream,
                    "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .unwrap();
            }
            requests
        });
        let server = fixture(origin);
        let path = std::env::temp_dir().join(format!(
            "stoop-relay-failed-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(
            enqueue(
                &server,
                Work::Blob {
                    owner: 1,
                    hash: "0".repeat(64),
                    size: 0,
                    file: Arc::new(Mutex::new(file))
                }
            ),
            Response::Queued
        );
        assert_eq!(
            enqueue(
                &server,
                Work::Publish {
                    owner: 1,
                    envelope: envelope()
                }
            ),
            Response::Queued
        );
        assert_eq!(
            enqueue(
                &server,
                Work::Publish {
                    owner: 2,
                    envelope: envelope()
                }
            ),
            Response::Queued
        );
        assert_eq!(
            flush(&server, 3000),
            Response::Flushed {
                published: 1,
                failed: 2
            }
        );
        let requests = service.join().unwrap();
        assert!(requests[0].starts_with(b"POST /v1/blobs:missing "));
        assert!(requests[1].starts_with(b"PUT /v1/passes "));
    }

    #[test]
    fn signed_upload_streams_the_open_file_and_headers() {
        let (origin, service) = fake_service(204, Duration::ZERO);
        let path = std::env::temp_dir().join(format!(
            "stoop-relay-upload-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        fs::remove_file(path).unwrap();
        let data = b"verified binary payload \0\xfe";
        file.write_all(data).unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let length = data.len().to_string();
        let headers = [
            ("Content-Length", length.as_str()),
            ("x-goog-if-generation-match", "0"),
        ];
        let code = http::request(
            http::Request {
                method: "PUT",
                url: &origin,
                headers: &headers,
                body: Body::File(&file),
                max_response: 4096,
                deadline: Instant::now() + CALL_TIMEOUT,
            },
            &mut std::io::sink(),
        )
        .unwrap();
        assert_eq!(code, 204);
        let request = service.join().unwrap();
        let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert_eq!(&request[header_end..], data);
        assert!(String::from_utf8_lossy(&request[..header_end])
            .to_ascii_lowercase()
            .contains("x-goog-if-generation-match: 0"));
    }

    #[test]
    fn token_request_uses_service_origin_as_audience() {
        const MARKER: &str = "STOOP_RELAY_TOKEN_CAPTURE";
        if std::env::var_os(MARKER).is_some() {
            let credentials = Credentials::from_parts(
                "https://pipelines.actions.githubusercontent.com/token".into(),
                "request-token".into(),
            );
            assert_eq!(
                send::token(
                    &credentials,
                    "https://passes.example.org",
                    Instant::now() + CALL_TIMEOUT,
                )
                .unwrap(),
                "header.payload.signature"
            );
            return;
        }
        let directory = std::env::temp_dir().join(format!(
            "stoop-relay-token-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).unwrap();
        let curl = directory.join("curl");
        let capture = directory.join("config");
        fs::write(
            &curl,
            "#!/bin/sh\n/bin/cat > \"$STOOP_RELAY_TOKEN_CAPTURE\"\nprintf '%s\\n200' '{\"value\":\"header.payload.signature\"}'\n",
        ).unwrap();
        fs::set_permissions(&curl, fs::Permissions::from_mode(0o700)).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "relay::tests::token_request_uses_service_origin_as_audience",
            ])
            .env(MARKER, &capture)
            .env("PATH", &directory)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config = fs::read_to_string(capture).unwrap();
        assert!(config.contains("audience=https%3A%2F%2Fpasses.example.org"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn service_origin_is_the_oidc_audience() {
        assert_eq!(
            http::service_origin("https://passes.example.org:443"),
            Some("https://passes.example.org:443")
        );
        assert_eq!(
            http::service_origin("https://passes.example.org/path"),
            None
        );
        assert_eq!(
            http::service_origin("https://user@passes.example.org"),
            None
        );
    }
}

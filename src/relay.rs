//! Per-job pass relay. Credentials enter the daemon through a pipe, never its
//! arguments or environment. The socket protocol is shared with `pass`.

use crate::http::{self, Body};
use crate::metrics::send::{self, Credentials};
use crate::pass::{self, Envelope, Pathset, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
#[cfg(test)]
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const CALL_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FLUSH_MS: u64 = 120_000;
const QUEUE_LIMIT: usize = 256;
const MAX_CLIENTS: usize = 64;
const MAX_BLOB_CACHE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_BLOB_CACHE_FILES: usize = 128;
const PARTIAL_IDLE: Duration = Duration::from_secs(60);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Deserialize)]
struct Startup {
    service_url: String,
    curl: PathBuf,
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
        curl: resolve_curl()?,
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

fn resolve_curl() -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;
    let search = std::env::var_os("PATH").ok_or("cannot find curl")?;
    for directory in std::env::split_paths(&search) {
        let Ok(path) = directory.join("curl").canonicalize() else {
            continue;
        };
        if path.is_absolute()
            && std::fs::metadata(&path)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        {
            return Ok(path);
        }
    }
    Err("cannot find curl".into())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn control(request: Request, timeout: Duration) -> Result<(), String> {
    let state = crate::journal::JobState::open()?;
    let _directory = state.relay_directory()?;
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
    if !startup.curl.is_absolute()
        || !std::fs::metadata(&startup.curl).is_ok_and(|meta| meta.is_file())
    {
        return Err("curl is unavailable".into());
    }
    let credentials = match (startup.request_url, startup.request_token) {
        (Some(url), Some(token)) => Some(Credentials::from_parts(url, token)),
        _ => None,
    };
    let state = crate::journal::JobState::open()?;
    let guard = state.lock()?;
    let directory = state.relay_directory()?;
    let (listener, socket_id) = bind_socket(&directory)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| "cannot start relay socket")?;
    drop(guard);

    let service = Arc::new(Service {
        origin,
        curl: startup.curl,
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
        directory,
        progress,
        pathsets: Mutex::new(HashMap::new()),
        uploads: Mutex::new(HashMap::new()),
        budget: Arc::new(Mutex::new(Budget::default())),
        blobs: Mutex::new(HashMap::new()),
        stopped: AtomicBool::new(false),
        clients: AtomicUsize::new(0),
    });
    ready.send(Ok(())).map_err(|_| "startup receiver closed")?;
    let mut cleanup_at = Instant::now() + Duration::from_secs(10);
    while !server.stopped.load(Ordering::Acquire) {
        if Instant::now() >= cleanup_at {
            expire_uploads(&server);
            cleanup_at = Instant::now() + Duration::from_secs(10);
        }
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
        if socket_stat(&server.directory)
            .ok()
            .flatten()
            .is_some_and(|stat| socket_identity(&stat) == socket_id && is_owned_socket(&stat))
        {
            // SAFETY: the directory descriptor and NUL-terminated name are valid.
            unsafe { libc::unlinkat(server.directory.as_raw_fd(), c"relay.sock".as_ptr(), 0) };
        }
    }
    Ok(())
}

fn bind_socket(directory: &File) -> Result<(UnixListener, (u64, u64)), String> {
    let original = File::open(".").map_err(|_| "cannot preserve relay working directory")?;
    // Startup occurs before the listener or worker threads exist in this daemon.
    // SAFETY: both descriptors refer to open directories.
    if unsafe { libc::fchdir(directory.as_raw_fd()) } != 0 {
        return Err("cannot enter job state directory".into());
    }
    let result = (|| {
        remove_stale_socket(directory)?;
        // This fresh daemon has not started workers; no other thread creates files here.
        // SAFETY: umask changes only this process's file creation mask.
        let previous = unsafe { libc::umask(0o177) };
        let listener = UnixListener::bind("relay.sock");
        unsafe { libc::umask(previous) };
        let listener = listener.map_err(|_| "cannot bind relay socket")?;
        let stat = socket_stat(directory)
            .map_err(|_| "cannot inspect relay socket")?
            .ok_or("relay socket disappeared")?;
        if !is_owned_socket(&stat) || stat.st_mode & 0o7777 != 0o600 {
            return Err("relay socket is not private".into());
        }
        Ok((listener, socket_identity(&stat)))
    })();
    // SAFETY: original remains open and points to the startup working directory.
    if unsafe { libc::fchdir(original.as_raw_fd()) } != 0 {
        return Err("cannot restore relay working directory".into());
    }
    result
}

fn socket_stat(directory: &File) -> std::io::Result<Option<libc::stat>> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the directory descriptor, name and output storage are valid.
    if unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            c"relay.sock".as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } == 0
    {
        return Ok(Some(unsafe { stat.assume_init() }));
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        Ok(None)
    } else {
        Err(error)
    }
}

fn is_owned_socket(stat: &libc::stat) -> bool {
    stat.st_mode & libc::S_IFMT == libc::S_IFSOCK && stat.st_uid == unsafe { libc::geteuid() }
}

#[allow(clippy::unnecessary_cast)]
fn socket_identity(stat: &libc::stat) -> (u64, u64) {
    (stat.st_dev as u64, stat.st_ino as u64)
}

fn remove_stale_socket(directory: &File) -> Result<(), String> {
    let Some(stat) = socket_stat(directory).map_err(|_| "cannot inspect relay socket")? else {
        return Ok(());
    };
    if !is_owned_socket(&stat) {
        return Err("relay socket path is occupied".into());
    }
    match UnixStream::connect("relay.sock") {
        Ok(_) => Err("relay is already running".into()),
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
            // SAFETY: the directory descriptor and NUL-terminated name are valid.
            if unsafe { libc::unlinkat(directory.as_raw_fd(), c"relay.sock".as_ptr(), 0) } == 0 {
                Ok(())
            } else {
                Err("cannot remove stale relay socket".into())
            }
        }
        Err(_) => Err("cannot check existing relay socket".into()),
    }
}

#[cfg(target_os = "linux")]
fn peer(stream: &UnixStream) -> Option<i32> {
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
    Some(credentials.pid)
}

#[cfg(target_os = "macos")]
fn peer(stream: &UnixStream) -> Option<i32> {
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
    Some(pid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer(_stream: &UnixStream) -> Option<i32> {
    None
}

struct Service {
    origin: String,
    curl: PathBuf,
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
        let value = send::token_with_curl(credentials, &self.origin, deadline, &self.curl)
            .map_err(|_| "unavailable")?;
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
                    executable: &self.curl,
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

    fn upload(&self, hash: &str, size: u64, file: &File) -> Result<(), &'static str> {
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
        let mut file = file.try_clone().map_err(|_| "cannot read blob")?;
        file.seek(SeekFrom::Start(0))
            .map_err(|_| "cannot read blob")?;
        let status = http::request(
            http::Request {
                executable: &self.curl,
                method: "PUT",
                url,
                headers: &borrowed,
                body: Body::File(&file),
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
                executable: &self.curl,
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

#[derive(Default)]
struct Budget {
    bytes: u64,
    files: usize,
}

struct Lease {
    budget: Arc<Mutex<Budget>>,
    bytes: u64,
}

impl Lease {
    fn shrink(&mut self, bytes: u64) {
        if bytes < self.bytes {
            if let Ok(mut budget) = self.budget.lock() {
                budget.bytes -= self.bytes - bytes;
                self.bytes = bytes;
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut budget) = self.budget.lock() {
            budget.bytes -= self.bytes;
            budget.files -= 1;
        }
    }
}

struct StoredBlob {
    file: File,
    _lease: Lease,
}

type Blob = Arc<StoredBlob>;
struct Upload {
    file: File,
    lease: Lease,
    expected: u64,
    received: u64,
    hasher: blake3::Hasher,
    touched: Instant,
}
struct Server {
    service: Arc<Service>,
    queue: mpsc::SyncSender<Work>,
    progress: Arc<Progress>,
    directory: File,
    pathsets: Mutex<HashMap<String, (Instant, Vec<Pathset>)>>,
    uploads: Mutex<HashMap<(i32, String), Upload>>,
    blobs: Mutex<HashMap<String, Blob>>,
    budget: Arc<Mutex<Budget>>,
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
                let result = service.upload(&hash, size, &file.file);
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
    let Some(owner) = peer(&stream) else {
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
        Request::Flush { deadline_ms } => flush(server, deadline_ms),
        Request::Stop => match server.progress.counts.lock() {
            Ok(mut counts) if counts.done == counts.queued => {
                counts.stopping = true;
                stop_after_reply = true;
                Response::Ok
            }
            Ok(_) => failure("unavailable", "flush the publish queue before stopping"),
            Err(_) => failure("unavailable", "publish queue unavailable"),
        },
        _ if server.service.credentials.is_none() => {
            failure("unauthenticated", "no OIDC request credentials")
        }
        Request::Publish { envelope } => {
            if !server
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
            if let Ok(mut cache) = server.pathsets.lock() {
                cache.remove(&key);
            }
            enqueue(server, Work::Contradict { key, signature })
        }
        Request::BlobPut {
            hash,
            offset,
            total,
            data,
        } => blob_put(server, owner, hash, offset, total, &data),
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

fn temporary_file(directory: &File) -> Result<File, &'static str> {
    use std::os::fd::FromRawFd;
    for _ in 0..16 {
        let name = std::ffi::CString::new(format!(
            ".relay-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ))
        .map_err(|_| "cannot name temporary blob")?;
        // SAFETY: the descriptor and name are valid; O_EXCL and O_NOFOLLOW
        // prevent a pre-existing path from redirecting this creation.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd >= 0 {
            // SAFETY: fd is a new descriptor and is owned by this File.
            let file = unsafe { File::from_raw_fd(fd) };
            // SAFETY: unlinkat operates relative to the pinned directory.
            if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
                return Err("cannot unlink temporary blob");
            }
            return Ok(file);
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::AlreadyExists {
            return Err("cannot create temporary blob");
        }
    }
    Err("cannot create temporary blob")
}

fn reserve_blob(server: &Server, bytes: u64) -> Option<Lease> {
    if bytes > MAX_BLOB_CACHE_BYTES {
        return None;
    }
    loop {
        {
            let mut budget = server.budget.lock().ok()?;
            if budget.files < MAX_BLOB_CACHE_FILES && budget.bytes <= MAX_BLOB_CACHE_BYTES - bytes {
                budget.files += 1;
                budget.bytes += bytes;
                return Some(Lease {
                    budget: Arc::clone(&server.budget),
                    bytes,
                });
            }
        }
        let mut blobs = server.blobs.lock().ok()?;
        let key = blobs
            .iter()
            .find(|(_, blob)| Arc::strong_count(blob) == 1)
            .map(|(key, _)| key.clone())?;
        blobs.remove(&key);
    }
}

fn expire_uploads(server: &Server) {
    if let Ok(mut uploads) = server.uploads.lock() {
        uploads.retain(|_, upload| upload.touched.elapsed() < PARTIAL_IDLE);
    }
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
    uploads.retain(|_, upload| upload.touched.elapsed() < PARTIAL_IDLE);
    let upload_key = (owner, hash.clone());
    if offset == 0 {
        uploads.remove(&upload_key);
        if uploads.len() >= 256 {
            return failure("unavailable", "too many in-progress blobs");
        }
        let Some(lease) = reserve_blob(server, total) else {
            return failure("unavailable", "blob cache is full");
        };
        let file = match temporary_file(&server.directory) {
            Ok(file) => file,
            Err(message) => return failure("unavailable", message),
        };
        uploads.insert(
            upload_key.clone(),
            Upload {
                file,
                lease,
                expected: total,
                received: 0,
                hasher: blake3::Hasher::new(),
                touched: Instant::now(),
            },
        );
    }
    let Some(upload) = uploads.get_mut(&upload_key) else {
        return failure("invalid", "blob upload not started");
    };
    if upload.received != offset || upload.expected != total {
        return failure("invalid", "blob chunks are out of order");
    }
    upload.touched = Instant::now();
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
    let file = Arc::new(StoredBlob {
        file: upload.file,
        _lease: upload.lease,
    });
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
            let Some(mut lease) = reserve_blob(server, pass::MAX_BLOB_SIZE) else {
                return failure("unavailable", "blob cache is full");
            };
            let file = match temporary_file(&server.directory)
                .and_then(|file| server.service.download(hash, file))
            {
                Ok(file) => file,
                Err(message) => return failure("unavailable", message),
            };
            let Ok(size) = file.metadata().map(|m| m.len()) else {
                return failure("unavailable", "cannot inspect blob");
            };
            lease.shrink(size);
            let file = Arc::new(StoredBlob {
                file,
                _lease: lease,
            });
            if let Ok(mut blobs) = server.blobs.lock() {
                blobs.insert(hash.to_owned(), Arc::clone(&file));
            }
            file
        }
    };
    let Ok(total) = file.file.metadata().map(|m| m.len()) else {
        return failure("unavailable", "cannot inspect blob");
    };
    if offset > total {
        return failure("invalid", "invalid blob offset");
    }
    let size = (total - offset).min(u64::from(length)) as usize;
    let mut data = vec![0; size];
    if file.file.read_exact_at(&mut data, offset).is_err() {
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
            curl: resolve_curl().unwrap(),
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
            directory: File::open(std::env::temp_dir()).unwrap(),
            pathsets: Mutex::new(HashMap::new()),
            uploads: Mutex::new(HashMap::new()),
            budget: Arc::new(Mutex::new(Budget::default())),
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
    fn partial_upload_restarts_and_expires_without_leaking_budget() {
        let server = fixture("http://127.0.0.1:1".into());
        let hash = "0".repeat(64);
        assert_eq!(
            blob_put(&server, 1, hash.clone(), 0, 10, &pass::encode_chunk(b"abc")),
            Response::Ok
        );
        assert_eq!(
            blob_put(&server, 1, hash.clone(), 3, 10, &pass::encode_chunk(b"de")),
            Response::Ok
        );
        assert_eq!(
            blob_put(&server, 1, hash.clone(), 0, 10, &pass::encode_chunk(b"x")),
            Response::Ok
        );
        {
            let mut uploads = server.uploads.lock().unwrap();
            assert_eq!(uploads.len(), 1);
            uploads.get_mut(&(1, hash)).unwrap().touched =
                Instant::now() - PARTIAL_IDLE - Duration::from_secs(1);
        }
        expire_uploads(&server);
        assert!(server.uploads.lock().unwrap().is_empty());
        let budget = server.budget.lock().unwrap();
        assert_eq!((budget.bytes, budget.files), (0, 0));
    }

    #[test]
    fn cache_budget_evicts_idle_blobs_but_not_active_ones() {
        let server = fixture("http://127.0.0.1:1".into());
        let lease = reserve_blob(&server, MAX_BLOB_CACHE_BYTES).unwrap();
        let active = Arc::new(StoredBlob {
            file: File::open(std::env::temp_dir()).unwrap(),
            _lease: lease,
        });
        server
            .blobs
            .lock()
            .unwrap()
            .insert("held".into(), Arc::clone(&active));
        assert!(reserve_blob(&server, 1).is_none());
        drop(active);
        let replacement = reserve_blob(&server, 1).unwrap();
        assert!(server.blobs.lock().unwrap().is_empty());
        assert_eq!(server.budget.lock().unwrap().bytes, 1);
        drop(replacement);
        assert_eq!(server.budget.lock().unwrap().bytes, 0);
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
                    file: Arc::new(StoredBlob {
                        file,
                        _lease: reserve_blob(&server, payload.len() as u64).unwrap(),
                    })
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
                    file: Arc::new(StoredBlob {
                        file,
                        _lease: reserve_blob(&server, 0).unwrap(),
                    })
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
                executable: &resolve_curl().unwrap(),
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
